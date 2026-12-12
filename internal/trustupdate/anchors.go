// Copyright 2026 The nagual2 ssh3 Authors.
// SPDX-License-Identifier: Apache-2.0

package trustupdate

// The anchor store of the trust update (the C P6S-08, 0.5.24 b890346):
// the fetch of a fresh bundle verifies against the client anchor store —
// the embedded set, the user ca-bundle and the platform store — but
// never against the trust-bundle overlay itself, the fetched trust does
// not anchor its own download.

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path"

	"github.com/rs/zerolog/log"

	"github.com/francoismichel/ssh3/internal/trustbundle"
)

// caBundleEnvVar names the user bundle file, overriding the default
// location (the R7-T1 bootstrap channel; the cmd spelling).
const caBundleEnvVar = "SSH3_CA_BUNDLE"

// CABundlePath resolves the user ca-bundle path: SSH3_CA_BUNDLE wins,
// the default rides next to the other client state in the ssh3 dir
// (the slash form of the cmd path.Join canon — the state paths stay
// forward-slashed on every platform).
func CABundlePath(stateDir string) string {
	if override := os.Getenv(caBundleEnvVar); override != "" {
		return override
	}
	return path.Join(stateDir, "ca-bundle.pem")
}

// AppendPEMToPool adds every certificate of the PEM bundle to the pool
// and returns how many certificates landed. Blocks that are not usable
// certificates are warned about and skipped, so a broken bundle
// degrades.
func AppendPEMToPool(pool *x509.CertPool, bundle []byte, source string) int {
	added := 0
	rest := bundle
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			log.Warn().Msgf("ca-bundle: %s: skipping a PEM block of type %q: not a certificate", source, block.Type)
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			log.Warn().Msgf("ca-bundle: %s: skipping a certificate that does not parse: %s", source, err)
			continue
		}
		pool.AddCert(cert)
		added++
	}
	if added == 0 && len(bytes.TrimSpace(bundle)) > 0 {
		log.Warn().Msgf("ca-bundle: %s carried no usable certificate", source)
	}
	return added
}

// AnchorPool assembles a trust pool from the system store and the given
// PEM bundles. The system pool is cloned so that the merge never
// mutates the caller's store; when the platform store is unavailable
// (systemErr set, or a nil pool) the bundles carry the trust alone — a
// degraded store must not kill the client. Bundle content problems are
// warnings: the pool only ever grows.
func AnchorPool(systemPool *x509.CertPool, systemErr error, bundles ...[]byte) *x509.CertPool {
	var pool *x509.CertPool
	switch {
	case systemErr != nil:
		log.Warn().Msgf("ca-bundle: the system certificate store is unavailable (%s), riding the bundles only", systemErr)
	case systemPool == nil:
		log.Warn().Msg("ca-bundle: the system certificate store provided no pool, riding the bundles only")
	default:
		pool = systemPool.Clone()
	}
	if pool == nil {
		pool = x509.NewCertPool()
	}
	for i, bundle := range bundles {
		AppendPEMToPool(pool, bundle, fmt.Sprintf("bundle %d", i+1))
	}
	return pool
}

// UpdateAnchors assembles the anchor store of the update fetch: the
// embedded set (the CCADB browser set of trustbundle + the ISRG pair),
// the user ca-bundle and the platform store — but never the trust-bundle
// overlay itself (the fetched trust does not anchor its own download).
func UpdateAnchors(stateDir string) *x509.CertPool {
	systemPool, systemErr := x509.SystemCertPool()

	bundlePEM, err := os.ReadFile(CABundlePath(stateDir))
	switch {
	case err == nil:
	case os.IsNotExist(err):
		// the optional bundle file is absent: the embedded set carries
		// the trust alone
	default:
		log.Warn().Msgf("ca-bundle: could not read %s: %s", CABundlePath(stateDir), err)
		bundlePEM = nil
	}

	bundles := append([][]byte{
		trustbundle.IsrgRootX1PEM(),
		trustbundle.IsrgRootX2PEM(),
		trustbundle.EmbeddedPEM(),
	}, bundlePEM)
	return AnchorPool(systemPool, systemErr, bundles...)
}
