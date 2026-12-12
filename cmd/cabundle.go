package cmd

// The CA-bundle bootstrap of ROADMAP.md R7-T1 (CERT-VERIFICATION-CANON.md,
// the "system CA store" path): the Go client builds its chain from the
// static content of the system stores, so a Windows Server SKU with a
// truncated store (no ISRG Root X1/X2) fails to verify Let's Encrypt chains
// and the client demanded -insecure. The trust pool merges these sources:
//
//   - the system certificate store (under the R14-6 policy only the
//     system policy carries it — truststore.go),
//   - the embedded ISRG roots, byte-exact as published on
//     https://letsencrypt.org/certs/ (publicly known roots: legitimate
//     anchors under the canon — the embedded trust does not anchor itself,
//     it anchors these well-known public roots),
//   - an optional user bundle file (~/.ssh3/ca-bundle.pem, SSH3_CA_BUNDLE
//     overrides the path) for private CAs,
//   - the Windows root program cache (~/.ssh3/authroots.pem, R7-T3): roots
//     collected from observed chains whose hash the signature-verified
//     Microsoft CTL vouches for (see rootprogram.go).
//
// Since R14-6 the composition rides the trust policy (truststore.go):
// the own policy keeps the platform store out, the system policy rides
// it over the own set — the union is never worse than the system store
// alone. A missing or broken user file and an unavailable system store
// degrade to warnings, never to a refusal to run: the remaining sources
// keep carrying the trust.
//
// Since the R16 P6S-08 port the merge primitive and the anchor
// materials live in the internal packages (trustupdate/trustbundle):
// the trust-update fetch of the ssh3-cert binary rides the same anchor
// set as the dial path. The names below are the thin shims of the cmd
// surface (the tests and the dial path keep their shapes).

import (
	"crypto/x509"

	"github.com/francoismichel/ssh3/internal/trustbundle"
	"github.com/francoismichel/ssh3/internal/trustupdate"
)

// The ISRG roots ride the binary byte-exact (the embed lives in
// internal/trustbundle since the R16 P6S-08 port); the fingerprints
// stay the wave-13 pins of the embedded set:
//
//	ISRG Root X1  96:BC:EC:06:26:49:76:F3:74:60:77:9A:CF:28:C5:A7:CF:E8:A3:C0:AA:E1:1A:8F:FC:EE:05:C0:BD:DF:08:C6
//	ISRG Root X2  69:72:9B:8E:15:A8:6E:FC:17:7A:57:AF:B7:17:1D:FC:64:AD:D2:8C:2F:CA:8C:F1:50:7E:34:45:3C:CB:14:70

var (
	isrgRootX1PEM = trustbundle.IsrgRootX1PEM()
	isrgRootX2PEM = trustbundle.IsrgRootX2PEM()
)

// caBundleEnvVar names the user bundle file, overriding the default
// location (the env lives in trustupdate.CABundlePath too — one wire
// surface, two spellings of the constant).
const caBundleEnvVar = "SSH3_CA_BUNDLE"

// caBundleFileName is the user bundle riding next to the other client state
// (known_hosts) in the ssh3 directory.
const caBundleFileName = "ca-bundle.pem"

// caBundleFilePath resolves the user bundle path: SSH3_CA_BUNDLE wins,
// the default rides next to known_hosts.
func caBundleFilePath(ssh3Dir string) string {
	return trustupdate.CABundlePath(ssh3Dir)
}

// appendPEMToPool adds every certificate of the PEM bundle to the pool
// (the merge primitive lives in internal/trustupdate since the R16
// P6S-08 port — one merge for the dial path and the update fetch).
func appendPEMToPool(pool *x509.CertPool, bundle []byte, source string) int {
	return trustupdate.AppendPEMToPool(pool, bundle, source)
}

// buildClientCAPool assembles a trust pool from the system store and
// the given PEM bundles (the merge primitive lives in
// internal/trustupdate since the R16 P6S-08 port).
func buildClientCAPool(systemPool *x509.CertPool, systemErr error, bundles ...[]byte) *x509.CertPool {
	return trustupdate.AnchorPool(systemPool, systemErr, bundles...)
}

// loadClientCAPool moved to truststore.go with the R14-6 trust policy:
// the pool builder rides the own|system policy over the same merge
// primitive (buildClientCAPool), the embedded set grew the 109-root
// CCADB browser set and the user bundles grew the trust-bundle overlay.
