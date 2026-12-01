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

package rekor

import (
	"context"
	"errors"
	"testing"

	"github.com/sigstore/gitsign/internal/git/gittest"
	"github.com/sigstore/gitsign/internal/sigstore/compat"
)

// TestVerifyInclusionNoEmbeddedEntry confirms a legacy "online" signature that
// carries no embedded Rekor transparency log attribute surfaces
// ErrNoEmbeddedRekorEntry, the sentinel callers use to distinguish "no entry
// embedded" from "an embedded entry failed to verify".
func TestVerifyInclusionNoEmbeddedEntry(t *testing.T) {
	commit := gittest.ParseCommit(t, "../../internal/gitsign/testdata/online.commit")
	sig := []byte(commit.PGPSignature)

	sd, err := compat.ParseSignaturePEM(sig)
	if err != nil {
		t.Fatalf("ParseSignaturePEM: %v", err)
	}
	certs, err := sd.GetCertificates()
	if err != nil {
		t.Fatalf("GetCertificates: %v", err)
	}

	c := &Client{}
	_, err = c.VerifyInclusion(context.Background(), sig, certs[0])
	if !errors.Is(err, ErrNoEmbeddedRekorEntry) {
		t.Fatalf("VerifyInclusion error = %v, want ErrNoEmbeddedRekorEntry", err)
	}
}
