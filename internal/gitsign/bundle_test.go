//
// Copyright 2026 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package gitsign

import (
	"context"
	"errors"
	"testing"

	"github.com/sigstore/gitsign/internal/git/gittest"
	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

// TestVerifyBundleNoEmbeddedRekorEntry covers a legacy "online" signature, which
// embeds no Rekor transparency log entry (its entry lives in Rekor keyed on the
// commit SHA and is found via online search). The sigstore-go bundle path cannot
// verify these from the signature alone, so it must surface
// errNoEmbeddedRekorEntry, which Verify uses to fall back to the legacy path
// rather than failing verification outright.
func TestVerifyBundleNoEmbeddedRekorEntry(t *testing.T) {
	ctx := context.Background()

	commit := gittest.ParseCommit(t, "testdata/online.commit")
	body := gittest.MarshalCommitBody(t, commit)
	sig := []byte(commit.PGPSignature)

	// trustedMaterial is intentionally nil: the no-embedded-entry case is
	// detected and returned before any trust material is consulted.
	v := &Verifier{useBundle: true}

	_, err := v.verifyBundle(ctx, body, sig, true)
	if !errors.Is(err, errNoEmbeddedRekorEntry) {
		t.Fatalf("verifyBundle error = %v, want errNoEmbeddedRekorEntry", err)
	}
}

// TestIdentityPolicyOptsRequiresIdentity pins the fail-closed identity policy:
// a Verifier with no configured identities must return an error instead of
// verify.WithoutIdentitiesUnsafe, which would accept any OIDC principal.
func TestIdentityPolicyOptsRequiresIdentity(t *testing.T) {
	t.Run("no identities fails", func(t *testing.T) {
		v := &Verifier{useBundle: true}
		if _, err := v.identityPolicyOpts(); err == nil {
			t.Fatal("identityPolicyOpts with no identities: want error, got nil")
		}
	})

	t.Run("configured identities produce matching policies", func(t *testing.T) {
		san, err := verify.NewSANMatcher("alice@example.com", "")
		if err != nil {
			t.Fatalf("NewSANMatcher: %v", err)
		}
		issuer, err := verify.NewIssuerMatcher("https://issuer.example", "")
		if err != nil {
			t.Fatalf("NewIssuerMatcher: %v", err)
		}
		ci, err := verify.NewCertificateIdentity(san, issuer, certificate.Extensions{})
		if err != nil {
			t.Fatalf("NewCertificateIdentity: %v", err)
		}
		v := &Verifier{useBundle: true, identities: []verify.CertificateIdentity{ci}}
		opts, err := v.identityPolicyOpts()
		if err != nil {
			t.Fatalf("identityPolicyOpts: %v", err)
		}
		if len(opts) != 1 {
			t.Fatalf("got %d policy options, want 1", len(opts))
		}
	})
}
