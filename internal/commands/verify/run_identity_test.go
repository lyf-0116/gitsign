// Copyright 2026 The Sigstore Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package verify

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"io"
	"math/big"
	"strings"
	"testing"
	"time"

	gogit "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/sigstore/gitsign/internal/config"
	"github.com/sigstore/gitsign/internal/signature"
	"github.com/sigstore/gitsign/internal/sigstore/compat"
	"github.com/sigstore/sigstore-go/pkg/sign"
)

var oidcIssuerOIDRun = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}

type signIdentity struct {
	signature.Identity
	cert *x509.Certificate
	priv crypto.Signer
}

func (i *signIdentity) Certificate() (*x509.Certificate, error) { return i.cert, nil }
func (i *signIdentity) CertificateChain() ([]*x509.Certificate, error) {
	return []*x509.Certificate{i.cert}, nil
}
func (i *signIdentity) Signer() (crypto.Signer, error) { return i.priv, nil }
func (i *signIdentity) Keypair() (sign.Keypair, error) {
	return compat.NewKeypair(i.priv)
}

func runTestIdentity(t *testing.T) *signIdentity {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		EmailAddresses:        []string{"alice@example.com"},
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		ExtraExtensions: []pkix.Extension{{
			Id:    oidcIssuerOIDRun,
			Value: []byte("https://oauth2.sigstore.dev/auth"),
		}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return &signIdentity{cert: cert, priv: priv}
}

// signedCommit builds and stores a commit object whose gpgsig is a real CMS
// signature over its body, returning the repo and object hash.
func signedCommit(t *testing.T, repo *gogit.Repository) plumbing.Hash {
	t.Helper()

	body := "tree b333504b8cf3d9c314fed2cc242c5c38e89534a5\n" +
		"author Alice <alice@example.com> 1700000000 +0000\n" +
		"committer Alice <alice@example.com> 1700000000 +0000\n\n" +
		"hi\n"

	resp, err := signature.Sign(t.Context(), runTestIdentity(t), []byte(body), signature.SignOptions{
		Detached:     true,
		Armor:        true,
		IncludeCerts: 0,
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	var b strings.Builder
	pemLines := strings.Split(strings.TrimSpace(string(resp.Signature)), "\n")
	for i, line := range pemLines {
		if i == 0 {
			b.WriteString("gpgsig " + line + "\n")
		} else {
			b.WriteString(" " + line + "\n")
		}
	}
	// gpgsig is a header, so it goes after the committer line and before the
	// blank line that terminates the header section.
	raw := "tree b333504b8cf3d9c314fed2cc242c5c38e89534a5\n" +
		"author Alice <alice@example.com> 1700000000 +0000\n" +
		"committer Alice <alice@example.com> 1700000000 +0000\n" +
		b.String() +
		"\nhi\n"

	obj := repo.Storer.NewEncodedObject()
	obj.SetType(plumbing.CommitObject)
	w, err := obj.Writer()
	if err != nil {
		t.Fatalf("obj.Writer: %v", err)
	}
	if _, err := io.WriteString(w, raw); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	h, err := repo.Storer.SetEncodedObject(obj)
	if err != nil {
		t.Fatalf("SetEncodedObject: %v", err)
	}
	return h
}

// TestRunFailsWithoutTrustedIdentity confirms the verify command refuses to
// run when no identity flag and no gitsign.trustedIdentities allowlist are
// configured, instead of defaulting to the (attacker-controlled) committer
// email. The failure happens during identity resolution, before any network
// access.
func TestRunFailsWithoutTrustedIdentity(t *testing.T) {
	tmpDir := t.TempDir()
	repo, err := gogit.PlainInit(tmpDir, false)
	if err != nil {
		t.Fatalf("PlainInit: %v", err)
	}
	h := signedCommit(t, repo)
	t.Chdir(tmpDir)

	o := &options{Config: &config.Config{}}
	err = o.Run(io.Discard, []string{h.String()})
	if err == nil {
		t.Fatal("want error when no trusted identity is configured, got nil")
	}
	if !strings.Contains(err.Error(), "no trusted certificate identity configured") {
		t.Fatalf("error = %v, want a missing-identity error", err)
	}
}

// TestRunAllowlistResolvesIdentity confirms a matching gitsign.trustedIdentities
// entry gets past identity resolution. The run subsequently fails while
// constructing the network-backed verifier (no TUF/network in unit tests), but
// must not fail at the identity-resolution guard.
func TestRunAllowlistResolvesIdentity(t *testing.T) {
	tmpDir := t.TempDir()
	repo, err := gogit.PlainInit(tmpDir, false)
	if err != nil {
		t.Fatalf("PlainInit: %v", err)
	}
	h := signedCommit(t, repo)
	t.Chdir(tmpDir)

	o := &options{Config: &config.Config{
		TrustedIdentities: []config.TrustedIdentity{{
			// fakeca certs carry no email/URI SAN or issuer extension, so this
			// cannot match; use an identity + issuer pair that at least parses.
			Identity: "alice@example.com",
			Issuer:   "https://oauth2.sigstore.dev/auth",
		}},
	}}
	err = o.Run(io.Discard, []string{h.String()})
	if err == nil {
		t.Fatal("expected a downstream verifier error, got nil")
	}
	if strings.Contains(err.Error(), "no trusted certificate identity configured") {
		t.Fatalf("identity resolution should not fail for a configured allowlist, got %v", err)
	}
}
