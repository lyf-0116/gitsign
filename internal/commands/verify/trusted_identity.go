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
	"crypto/x509"
	"fmt"

	cosignopts "github.com/sigstore/cosign/v3/cmd/cosign/cli/options"
	"github.com/sigstore/cosign/v3/pkg/cosign"
	"github.com/sigstore/gitsign/internal/config"
	"github.com/sigstore/gitsign/internal/sigstore/compat"
)

// IdentitySource records where the expected certificate identity came from, so
// the success output never presents a name merely read off the certificate as
// a trusted identity.
type IdentitySource int

const (
	// IdentitySourceNone means no identity policy was applied.
	IdentitySourceNone IdentitySource = iota
	// IdentitySourceFlag means the identity came from --certificate-identity*
	// flags, i.e. an explicit trust decision.
	IdentitySourceFlag
	// IdentitySourceAllowlist means the identity came from the configured
	// gitsign.trustedIdentities allowlist.
	IdentitySourceAllowlist
)

// LeafCertificate extracts the first signer certificate embedded in a gitsign
// CMS signature. The certificate is read without validating the signature;
// callers still run the full cryptographic verification before trusting any
// claim derived from it. The cert is used only to pick the matching trusted
// identity policy ahead of verification.
func LeafCertificate(sig []byte) (*x509.Certificate, error) {
	sd, err := compat.ParseSignaturePEM(sig)
	if err != nil {
		return nil, fmt.Errorf("failed to parse signature: %w", err)
	}
	certs, err := sd.GetCertificates()
	if err != nil {
		return nil, fmt.Errorf("error getting signature certificates: %w", err)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("no certificates found in signature")
	}
	return certs[0], nil
}

// ResolveCertIdentity makes sure verification always runs against an identity
// the caller or the repository configuration actually trusts. It never derives
// the expected identity from the commit's committer field: that field is part
// of the signed object and is trivially forgeable, so matching it only proves
// the certificate repeats whatever the commit claims.
//
// An explicit --certificate-identity / --certificate-identity-regexp (with its
// issuer) is left untouched. When neither is given, the configured trusted
// identities are matched against the signer certificate's SAN + issuer; the
// first matching entry is pinned as the expected identity. If no allowlist is
// configured or nothing matches, an error is returned rather than failing open.
func ResolveCertIdentity(cfg *config.Config, opts *cosignopts.CertVerifyOptions, cert *x509.Certificate) (IdentitySource, error) {
	hasIdentity := opts.CertIdentity != "" || opts.CertIdentityRegexp != ""
	hasIssuer := opts.CertOidcIssuer != "" || opts.CertOidcIssuerRegexp != ""
	if hasIdentity || hasIssuer {
		if err := requireIssuerPair(hasIdentity, hasIssuer); err != nil {
			return IdentitySourceNone, err
		}
		return IdentitySourceFlag, nil
	}

	if cfg == nil || len(cfg.TrustedIdentities) == 0 {
		return IdentitySourceNone, fmt.Errorf(
			"no trusted certificate identity configured: pass --certificate-identity together with --certificate-oidc-issuer, " +
				"or configure gitsign.trustedIdentities; the commit committer email is not a trusted identity source")
	}

	ext := cosign.CertExtensions{Cert: cert}
	issuer := ext.GetIssuer()
	for _, entry := range cfg.TrustedIdentities {
		if entry.Issuer != issuer {
			continue
		}
		if trustedIdentityMatchesCert(entry, cert) {
			_, value, _ := entry.SANTyped()
			opts.CertIdentity = value
			opts.CertOidcIssuer = entry.Issuer
			return IdentitySourceAllowlist, nil
		}
	}

	return IdentitySourceNone, fmt.Errorf(
		"signer certificate identity (issuer %q) is not in the configured gitsign.trustedIdentities allowlist", issuer)
}

// requireIssuerPair enforces that an identity claim and an OIDC issuer claim
// are always supplied together. An identity without an issuer accepts a
// matching SAN from any issuer, and an issuer without an identity accepts any
// subject from that issuer; either half alone leaves "who signed this"
// undecided.
func requireIssuerPair(hasIdentity, hasIssuer bool) error {
	if hasIdentity && !hasIssuer {
		return fmt.Errorf("--certificate-oidc-issuer or --certificate-oidc-issuer-regexp is required together with a certificate identity")
	}
	if hasIssuer && !hasIdentity {
		return fmt.Errorf("--certificate-identity or --certificate-identity-regexp is required together with a certificate oidc issuer")
	}
	return nil
}

// trustedIdentityMatchesCert reports whether the certificate carries a SAN that
// satisfies the allowlist entry's identity. A SAN type prefix on the entry
// constrains which kind of SAN is accepted; without a prefix any SAN type may
// match by exact value.
func trustedIdentityMatchesCert(entry config.TrustedIdentity, cert *x509.Certificate) bool {
	typ, value, typed := entry.SANTyped()

	match := func(sanType, san string) bool {
		if typed && sanType != typ {
			return false
		}
		return san == value
	}

	for _, email := range cert.EmailAddresses {
		if match("email", email) {
			return true
		}
	}
	for _, uri := range cert.URIs {
		if match("uri", uri.String()) {
			return true
		}
	}
	for _, dns := range cert.DNSNames {
		if match("dns", dns) {
			return true
		}
	}
	for _, ip := range cert.IPAddresses {
		if match("ip", ip.String()) {
			return true
		}
	}
	return false
}
