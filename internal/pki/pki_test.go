// Copyright 2026 The nagual2 ssh3 Authors.
// SPDX-License-Identifier: Apache-2.0

package pki

// The unit tests of the keygen/csr engine (the C canon app/ssh3_cert.c):
// the fresh pair lands 0600, never overwrites, the CSR carries the CN
// subject and the dns:/ip:/email: SAN forms, an unknown SAN prefix is a
// refusal.

import (
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestKeygenEd25519(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.key")
	if err := Keygen(path, false); err != nil {
		t.Fatalf("keygen: %s", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(b)
	if block == nil {
		t.Fatalf("no PEM body")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := parsed.(ed25519.PrivateKey); !ok {
		t.Fatalf("the default key must ride ed25519, got %T", parsed)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatalf("the key must ride 0600, got %v", info.Mode().Perm())
		}
	}
	// the existing file is never overwritten
	if err := Keygen(path, false); err == nil {
		t.Fatalf("the second keygen must refuse on the existing file")
	}
}

func TestKeygenRSA(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.key")
	if err := Keygen(path, true); err != nil {
		t.Fatalf("keygen rsa: %s", err)
	}
	b, _ := os.ReadFile(path)
	block, _ := pem.Decode(b)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	k, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		t.Fatalf("the rsa request must ride rsa, got %T", parsed)
	}
	if k.N.BitLen() != 2048 {
		t.Fatalf("the rsa key must ride 2048 bits, got %d", k.N.BitLen())
	}
}

func TestCSRRidesCNAndSANForms(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "k.pem")
	if err := Keygen(keyPath, false); err != nil {
		t.Fatal(err)
	}
	csrPath := filepath.Join(dir, "r.csr")
	if err := CSR(keyPath, csrPath, "srv.example.lan", "dns:srv.example.lan,ip:192.0.2.7,email:pilot@example.lan"); err != nil {
		t.Fatalf("csr: %s", err)
	}
	b, err := os.ReadFile(csrPath)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(b)
	req, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if req.Subject.CommonName != "srv.example.lan" {
		t.Fatalf("the CN must ride the subject, got %q", req.Subject.CommonName)
	}
	if len(req.DNSNames) != 1 || req.DNSNames[0] != "srv.example.lan" {
		t.Fatalf("the dns SAN must ride, got %v", req.DNSNames)
	}
	if len(req.IPAddresses) != 1 || req.IPAddresses[0].String() != "192.0.2.7" {
		t.Fatalf("the ip SAN must ride, got %v", req.IPAddresses)
	}
	if len(req.EmailAddresses) != 1 || req.EmailAddresses[0] != "pilot@example.lan" {
		t.Fatalf("the email SAN must ride, got %v", req.EmailAddresses)
	}
	if err := req.CheckSignature(); err != nil {
		t.Fatalf("the CSR must verify against its own pubkey: %s", err)
	}
}

func TestCSRRefusals(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "k.pem")
	if err := Keygen(keyPath, false); err != nil {
		t.Fatal(err)
	}
	// a missing key file
	if err := CSR(filepath.Join(dir, "nope.pem"), filepath.Join(dir, "r.csr"), "cn", ""); err == nil {
		t.Fatalf("the missing key must be refused")
	}
	// an unknown SAN prefix
	if err := CSR(keyPath, filepath.Join(dir, "r.csr"), "cn", "dns:a,uri:https://x"); err == nil {
		t.Fatalf("the unknown SAN prefix must be refused")
	}
	// an unparsable ip
	if err := CSR(keyPath, filepath.Join(dir, "r.csr"), "cn", "ip:not-an-ip"); err == nil {
		t.Fatalf("the bad ip must be refused")
	}
}
