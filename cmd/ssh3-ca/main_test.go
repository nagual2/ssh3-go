// Copyright 2026 The nagual2 ssh3 Authors.
// SPDX-License-Identifier: Apache-2.0

package main

// The unit tests of the ssh3-ca dispatch (the C canon positional form):
// the argument-shape refusals, the init/sign/revoke/rotate flow through
// the pure run() with the state dir pinned by SSH3_CA_DIR.

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/francoismichel/ssh3/internal/pki"
)

func TestDispatchRefusals(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"the empty argv rides the usage", []string{}},
		{"the unknown command", []string{"frobnicate"}},
		{"the init with the extra arg", []string{"init", "a", "b"}},
		{"the sign-server with the short argv", []string{"sign-server", "a.csr"}},
		{"the sign-client with the short argv", []string{"sign-client", "a.csr", "b.pem"}},
		{"the revoke with the short argv", []string{"revoke"}},
		{"the rotate with the extra arg", []string{"rotate", "x"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if rc := run(tc.args); rc != 1 {
				t.Fatalf("the refusal must ride exit 1, got %d", rc)
			}
		})
	}
}

func TestHelpRidesZero(t *testing.T) {
	if rc := run([]string{"--help"}); rc != 0 {
		t.Fatalf("--help must ride 0, got %d", rc)
	}
	if rc := run([]string{"-h"}); rc != 0 {
		t.Fatalf("-h must ride 0, got %d", rc)
	}
}

func TestInitSignRevokeRotateFlow(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca")
	t.Setenv("SSH3_CA_DIR", dir)

	if rc := run([]string{"init", dir}); rc != 0 {
		t.Fatalf("init must ride 0, got %d", rc)
	}
	if _, err := os.Stat(filepath.Join(dir, "ca.key")); err != nil {
		t.Fatalf("the state must land: %s", err)
	}
	// the second init refuses
	if rc := run([]string{"init", dir}); rc != 1 {
		t.Fatalf("the second init must refuse, got %d", rc)
	}

	// the server leaf through the tool: the keygen/csr pair rides the
	// ssh3-cert tests directly (the pki engine covers it here)
	keyPath := filepath.Join(t.TempDir(), "srv.key")
	csrPath := filepath.Join(t.TempDir(), "srv.csr")
	if err := pki.Keygen(keyPath, false); err != nil {
		t.Fatalf("keygen: %s", err)
	}
	if err := pki.CSR(keyPath, csrPath, "srv.example.lan", "dns:srv.example.lan"); err != nil {
		t.Fatalf("csr: %s", err)
	}

	outPath := filepath.Join(t.TempDir(), "srv.pem")
	if rc := run([]string{"sign-server", csrPath, outPath}); rc != 0 {
		t.Fatalf("sign-server must ride 0, got %d", rc)
	}
	if rc := run([]string{"revoke", outPath}); rc != 0 {
		t.Fatalf("revoke by the cert file must ride 0, got %d", rc)
	}
	if _, err := os.Stat(filepath.Join(dir, "crl.pem")); err != nil {
		t.Fatalf("the CRL must land after the revoke: %s", err)
	}

	if rc := run([]string{"rotate"}); rc != 0 {
		t.Fatalf("rotate must ride 0, got %d", rc)
	}
	if _, err := os.Stat(filepath.Join(dir, "ca.key")); err != nil {
		t.Fatalf("the rotated state must land: %s", err)
	}
}
