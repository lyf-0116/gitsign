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

package git

import (
	"context"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/github/smimesign/fakeca"
	"github.com/sigstore/gitsign/internal/signature"
	"github.com/sigstore/gitsign/pkg/rekor"
	"github.com/sigstore/rekor/pkg/generated/models"
)

// stubRekor is a rekor.Verifier whose VerifyInclusion result is configurable.
// onlineCalls counts how many times the legacy online lookup (Verify) ran, so
// tests can assert it is only reached for a genuinely missing embedded entry.
type stubRekor struct {
	inclusion *models.LogEntryAnon
	inclErr   error
	online    *models.LogEntryAnon
	onlineErr error

	onlineCalls int
	searchCalls int
}

func (s *stubRekor) Verify(_ context.Context, _ string, _ *x509.Certificate) (*models.LogEntryAnon, error) {
	s.onlineCalls++
	return s.online, s.onlineErr
}

func (s *stubRekor) Search(_ context.Context, _ string, _ *x509.Certificate) (*models.LogEntryAnon, error) {
	s.searchCalls++
	return s.online, s.onlineErr
}

func (s *stubRekor) VerifyInclusion(_ context.Context, _ []byte, _ *x509.Certificate) (*models.LogEntryAnon, error) {
	return s.inclusion, s.inclErr
}

// signForVerify produces a detached CMS signature over data and the git
// Verifier that trusts its (self-signed) certificate.
func signForVerify(t *testing.T, data []byte) (Verifier, []byte, []byte) {
	t.Helper()
	ctx := context.Background()
	ca := fakeca.New()
	id := &identity{base: ca}

	resp, err := signature.Sign(ctx, id, data, signature.SignOptions{
		Detached:     true,
		Armor:        true,
		IncludeCerts: 0,
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(ca.Certificate)
	gv, err := NewCertVerifier(WithRootPool(roots))
	if err != nil {
		t.Fatalf("NewCertVerifier: %v", err)
	}
	return gv, data, resp.Signature
}

// TestVerifyEmbeddedEntryFailureFailsClosed ensures a present-but-invalid
// embedded Rekor entry is reported as a failure instead of silently retrying
// the legacy online lookup. Only a signature with no embedded entry at all
// (rekor.ErrNoEmbeddedRekorEntry) may fall back to the online search.
func TestVerifyEmbeddedEntryFailureFailsClosed(t *testing.T) {
	ctx := context.Background()
	// A commit-shaped body: the online fallback reconstructs the object hash
	// from body + signature and needs to recognize a commit.
	data := []byte("tree b333504b8cf3d9c314fed2cc242c5c38e89534a5\nauthor A <a@example.com> 1700000000 +0000\ncommitter A <a@example.com> 1700000000 +0000\n\ncommit body\n")
	gv, body, sig := signForVerify(t, data)

	embeddedErr := errors.New("inclusion proof verification failed")

	t.Run("invalid embedded entry fails without online fallback", func(t *testing.T) {
		tr := &stubRekor{
			inclErr:   embeddedErr,
			online:    &models.LogEntryAnon{},
			onlineErr: nil,
		}
		summary, err := Verify(ctx, gv, tr, body, sig, true)
		if err == nil {
			t.Fatal("want error for invalid embedded entry, got nil")
		}
		if !errors.Is(err, embeddedErr) {
			t.Fatalf("error = %v, want it to wrap the embedded-entry error", err)
		}
		if summary != nil {
			t.Errorf("summary = %+v, want nil on failure", summary)
		}
		if tr.onlineCalls != 0 {
			t.Errorf("online Verify called %d times, want 0 (no fallback for an invalid embedded entry)", tr.onlineCalls)
		}
	})

	t.Run("missing embedded entry falls back to the online lookup", func(t *testing.T) {
		tr := &stubRekor{
			inclErr: rekor.ErrNoEmbeddedRekorEntry,
			online:  &models.LogEntryAnon{},
		}
		summary, err := Verify(ctx, gv, tr, body, sig, true)
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if summary == nil {
			t.Fatal("summary = nil, want non-nil")
		}
		if tr.onlineCalls != 1 {
			t.Errorf("online Verify called %d times, want 1", tr.onlineCalls)
		}
	})

	t.Run("valid embedded entry never reaches the online lookup", func(t *testing.T) {
		tr := &stubRekor{
			inclusion: &models.LogEntryAnon{},
		}
		summary, err := Verify(ctx, gv, tr, body, sig, true)
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if summary == nil || summary.LogEntry == nil {
			t.Fatalf("summary = %+v, want populated log entry", summary)
		}
		if tr.onlineCalls != 0 {
			t.Errorf("online Verify called %d times, want 0", tr.onlineCalls)
		}
	})
}
