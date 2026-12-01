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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"io"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"

	gogit "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	cosignopts "github.com/sigstore/cosign/v3/cmd/cosign/cli/options"
	"github.com/sigstore/gitsign/internal/config"
	"github.com/sigstore/gitsign/pkg/git"
)

// TestRun_RejectsUnsupportedSignatureType confirms the sentinel is wrapped
// so callers can errors.Is on it. End-to-end coverage of the GHSA
// trust-confusion attack lives in
// internal/gitsign/invalid_object_test.go::TestDuplicateTreeTrustConfusion.
func TestRun_RejectsUnsupportedSignatureType(t *testing.T) {
	tmpDir := t.TempDir()
	repo, err := gogit.PlainInit(tmpDir, false)
	if err != nil {
		t.Fatalf("PlainInit: %v", err)
	}

	// Well-formed commit but with a PGP SIGNATURE (not SIGNED MESSAGE) in gpgsig.
	raw := []byte(`tree b333504b8cf3d9c314fed2cc242c5c38e89534a5
author Alice <alice@example.com> 1700000000 +0000
committer Alice <alice@example.com> 1700000000 +0000
gpgsig -----BEGIN PGP SIGNATURE-----
 ZmFrZQ==
 -----END PGP SIGNATURE-----

hi
`)

	obj := repo.Storer.NewEncodedObject()
	obj.SetType(plumbing.CommitObject)
	w, err := obj.Writer()
	if err != nil {
		t.Fatalf("obj.Writer: %v", err)
	}
	if _, err := w.Write(raw); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	h, err := repo.Storer.SetEncodedObject(obj)
	if err != nil {
		t.Fatalf("SetEncodedObject: %v", err)
	}

	t.Chdir(tmpDir)

	opts := &options{}
	err = opts.Run(io.Discard, []string{h.String()})
	if !errors.Is(err, git.ErrUnsupportedSignatureType) {
		t.Fatalf("want error wrapping ErrUnsupportedSignatureType, got %v", err)
	}
}

// oidcIssuerOID is the Fulcio OIDC issuer extension
// (cosign.CertExtensionOIDCIssuer), inlined to avoid importing the constant.
var oidcIssuerOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}

func testCert(t *testing.T, emails, uris, dns []string, ips []net.IP, issuer string) *x509.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		EmailAddresses:        emails,
		DNSNames:              dns,
		IPAddresses:           ips,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	for _, u := range uris {
		parsed, err := url.Parse(u)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", u, err)
		}
		tmpl.URIs = append(tmpl.URIs, parsed)
	}
	if issuer != "" {
		tmpl.ExtraExtensions = []pkix.Extension{{
			Id:    oidcIssuerOID,
			Value: []byte(issuer),
		}}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return cert
}

// TestResolveCertIdentity covers the trust rules behind `gitsign verify`:
// the expected identity comes from explicit flags or the configured trusted
// allowlist, never from the commit's committer field, and identity + issuer
// are always required together.
func TestResolveCertIdentity(t *testing.T) {
	const (
		alice    = "alice@example.com"
		issuer   = "https://oauth2.sigstore.dev/auth"
		bob      = "bob@example.com"
		issuer2  = "https://token.actions.githubusercontent.com"
		workflow = "https://myorg/workflow"
	)
	emailCert := testCert(t, []string{alice}, nil, nil, nil, issuer)
	uriCert := testCert(t, nil, []string{workflow}, nil, nil, issuer2)

	t.Run("explicit identity and issuer are trusted as flags", func(t *testing.T) {
		opts := &cosignopts.CertVerifyOptions{CertIdentity: bob, CertOidcIssuer: issuer}
		source, err := ResolveCertIdentity(nil, opts, emailCert)
		if err != nil {
			t.Fatalf("ResolveCertIdentity: %v", err)
		}
		if source != IdentitySourceFlag {
			t.Errorf("source = %v, want IdentitySourceFlag", source)
		}
	})

	t.Run("regexp identity and regexp issuer are accepted as a pair", func(t *testing.T) {
		opts := &cosignopts.CertVerifyOptions{
			CertIdentityRegexp:   ".*@example.com",
			CertOidcIssuerRegexp: "https://.*",
		}
		source, err := ResolveCertIdentity(nil, opts, emailCert)
		if err != nil {
			t.Fatalf("ResolveCertIdentity: %v", err)
		}
		if source != IdentitySourceFlag {
			t.Errorf("source = %v, want IdentitySourceFlag", source)
		}
	})

	t.Run("identity without issuer is rejected", func(t *testing.T) {
		opts := &cosignopts.CertVerifyOptions{CertIdentity: bob}
		if _, err := ResolveCertIdentity(nil, opts, emailCert); err == nil {
			t.Fatal("want error when identity has no issuer, got nil")
		}
	})

	t.Run("issuer without identity is rejected", func(t *testing.T) {
		opts := &cosignopts.CertVerifyOptions{CertOidcIssuer: issuer}
		if _, err := ResolveCertIdentity(nil, opts, emailCert); err == nil {
			t.Fatal("want error when issuer has no identity, got nil")
		}
	})

	t.Run("no flags and no allowlist fails instead of trusting the committer", func(t *testing.T) {
		opts := &cosignopts.CertVerifyOptions{}
		_, err := ResolveCertIdentity(&config.Config{}, opts, emailCert)
		if err == nil {
			t.Fatal("want error with no trusted identity configured, got nil")
		}
		if opts.CertIdentity != "" {
			t.Errorf("CertIdentity = %q, want empty (must not default to the committer)", opts.CertIdentity)
		}
	})

	t.Run("nil config fails rather than failing open", func(t *testing.T) {
		opts := &cosignopts.CertVerifyOptions{}
		if _, err := ResolveCertIdentity(nil, opts, emailCert); err == nil {
			t.Fatal("want error with nil config, got nil")
		}
	})

	t.Run("allowlist pins a matching email identity and issuer", func(t *testing.T) {
		cfg := &config.Config{TrustedIdentities: []config.TrustedIdentity{
			{Identity: alice, Issuer: issuer},
		}}
		opts := &cosignopts.CertVerifyOptions{}
		source, err := ResolveCertIdentity(cfg, opts, emailCert)
		if err != nil {
			t.Fatalf("ResolveCertIdentity: %v", err)
		}
		if source != IdentitySourceAllowlist {
			t.Errorf("source = %v, want IdentitySourceAllowlist", source)
		}
		if opts.CertIdentity != alice || opts.CertOidcIssuer != issuer {
			t.Errorf("opts = %+v, want identity %q issuer %q", opts, alice, issuer)
		}
	})

	t.Run("matching identity from a different issuer is rejected", func(t *testing.T) {
		cfg := &config.Config{TrustedIdentities: []config.TrustedIdentity{
			{Identity: alice, Issuer: issuer},
		}}
		opts := &cosignopts.CertVerifyOptions{}
		cert := testCert(t, []string{alice}, nil, nil, nil, issuer2)
		if _, err := ResolveCertIdentity(cfg, opts, cert); err == nil {
			t.Fatal("want error when identity matches but issuer does not")
		}
	})

	t.Run("identity not on the allowlist is rejected", func(t *testing.T) {
		cfg := &config.Config{TrustedIdentities: []config.TrustedIdentity{
			{Identity: bob, Issuer: issuer},
		}}
		opts := &cosignopts.CertVerifyOptions{}
		if _, err := ResolveCertIdentity(cfg, opts, emailCert); err == nil {
			t.Fatal("want error for untrusted identity, got nil")
		}
	})

	t.Run("email: prefix matches an email SAN and strips the prefix", func(t *testing.T) {
		cfg := &config.Config{TrustedIdentities: []config.TrustedIdentity{
			{Identity: "email:" + alice, Issuer: issuer},
		}}
		opts := &cosignopts.CertVerifyOptions{}
		if _, err := ResolveCertIdentity(cfg, opts, emailCert); err != nil {
			t.Fatalf("ResolveCertIdentity: %v", err)
		}
		if opts.CertIdentity != alice {
			t.Errorf("CertIdentity = %q, want prefix-stripped %q", opts.CertIdentity, alice)
		}
	})

	t.Run("uri: prefix matches a URI SAN and strips the prefix", func(t *testing.T) {
		cfg := &config.Config{TrustedIdentities: []config.TrustedIdentity{
			{Identity: "uri:" + workflow, Issuer: issuer2},
		}}
		opts := &cosignopts.CertVerifyOptions{}
		if _, err := ResolveCertIdentity(cfg, opts, uriCert); err != nil {
			t.Fatalf("ResolveCertIdentity: %v", err)
		}
		if opts.CertIdentity != workflow {
			t.Errorf("CertIdentity = %q, want prefix-stripped %q", opts.CertIdentity, workflow)
		}
	})

	t.Run("uri: prefix does not match an email SAN", func(t *testing.T) {
		cfg := &config.Config{TrustedIdentities: []config.TrustedIdentity{
			{Identity: "uri:" + alice, Issuer: issuer},
		}}
		opts := &cosignopts.CertVerifyOptions{}
		if _, err := ResolveCertIdentity(cfg, opts, emailCert); err == nil {
			t.Fatal("want error when a uri: identity is matched against an email SAN")
		}
	})

	t.Run("email: prefix does not match a URI SAN", func(t *testing.T) {
		cfg := &config.Config{TrustedIdentities: []config.TrustedIdentity{
			{Identity: "email:" + workflow, Issuer: issuer2},
		}}
		opts := &cosignopts.CertVerifyOptions{}
		if _, err := ResolveCertIdentity(cfg, opts, uriCert); err == nil {
			t.Fatal("want error when an email: identity is matched against a URI SAN")
		}
	})

	t.Run("dns: prefix matches only a DNS SAN", func(t *testing.T) {
		dnsCert := testCert(t, nil, nil, []string{"example.com"}, nil, issuer)
		cfg := &config.Config{TrustedIdentities: []config.TrustedIdentity{
			{Identity: "dns:example.com", Issuer: issuer},
		}}
		opts := &cosignopts.CertVerifyOptions{}
		if _, err := ResolveCertIdentity(cfg, opts, dnsCert); err != nil {
			t.Fatalf("ResolveCertIdentity: %v", err)
		}
		if opts.CertIdentity != "example.com" {
			t.Errorf("CertIdentity = %q, want example.com", opts.CertIdentity)
		}
	})

	t.Run("ip: prefix matches only an IP SAN", func(t *testing.T) {
		ipCert := testCert(t, nil, nil, nil, []net.IP{net.ParseIP("10.0.0.1")}, issuer)
		cfg := &config.Config{TrustedIdentities: []config.TrustedIdentity{
			{Identity: "ip:10.0.0.1", Issuer: issuer},
		}}
		opts := &cosignopts.CertVerifyOptions{}
		if _, err := ResolveCertIdentity(cfg, opts, ipCert); err != nil {
			t.Fatalf("ResolveCertIdentity: %v", err)
		}
		if opts.CertIdentity != "10.0.0.1" {
			t.Errorf("CertIdentity = %q, want 10.0.0.1", opts.CertIdentity)
		}
	})

	t.Run("prefix-less identity matches an email SAN by value", func(t *testing.T) {
		cfg := &config.Config{TrustedIdentities: []config.TrustedIdentity{
			{Identity: alice, Issuer: issuer},
		}}
		opts := &cosignopts.CertVerifyOptions{}
		if _, err := ResolveCertIdentity(cfg, opts, emailCert); err != nil {
			t.Fatalf("ResolveCertIdentity: %v", err)
		}
		if opts.CertIdentity != alice {
			t.Errorf("CertIdentity = %q, want %q", opts.CertIdentity, alice)
		}
	})
}
