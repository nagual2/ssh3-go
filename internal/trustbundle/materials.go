// Copyright 2026 The nagual2 ssh3 Authors.
// SPDX-License-Identifier: Apache-2.0

package trustbundle

// The embedded trust materials of the client (moved out of cmd with the
// R16 P6S-08 port: the trust-update fetch of the ssh3-cert binary rides
// the same anchor set as the dial path, and only an internal package
// can serve both binaries). The embeds are the generated output of this
// very package (scripts/gen-trust-bundle over the CCADB snapshot), the
// ISRG pair rides as the mandatory members of the wave-13 pins.

import _ "embed"

//go:embed trust-roots.pem
var trustRootsPEM []byte

//go:embed trust-roots.meta
var trustRootsMeta []byte

//go:embed isrgrootx1.pem
var isrgRootX1PEM []byte

//go:embed isrg-root-x2.pem
var isrgRootX2PEM []byte

// EmbeddedPEM returns the generated Mozilla CCADB set (the Websites
// trust bit, the TLS-distrusted rows out, the DER SHA-256 verified at
// the generation time) — the PEM body the client embeds as its own-size
// anchor set.
func EmbeddedPEM() []byte { return trustRootsPEM }

// EmbeddedMeta returns the provenance note of the embedded set (the
// snapshot the set derives from).
func EmbeddedMeta() []byte { return trustRootsMeta }

// IsrgRootX1PEM returns the mandatory ISRG Root X1 member.
func IsrgRootX1PEM() []byte { return isrgRootX1PEM }

// IsrgRootX2PEM returns the mandatory ISRG Root X2 member.
func IsrgRootX2PEM() []byte { return isrgRootX2PEM }
