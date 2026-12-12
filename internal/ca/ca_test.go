// Copyright 2026 The nagual2 ssh3 Authors.
// SPDX-License-Identifier: Apache-2.0

package ca

// The unit tests of the own certification authority engine (the C canon
// ssh3-c src/ssh3/s3_ssh3_ca.c, the wave 19): the state dir contract
// (ca.key / ca.pem / index / crl.pem / dir.old.<epoch>), the lifetimes
// (3650/825/398/30 days), the CSR gate, the SAN ride of the server leaf,
// the CN override of the client leaf, the revoke by serial or by file and
// the whole-dir rotation.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// makeCSR builds a signed CSR with the CN and the optional SAN forms
// (dns:/ip:/email:) — the shape the ssh3-cert csr command produces.
func makeCSR(t *testing.T, cn string, dns []string, ips []string, emails []string) (csrPEM []byte, priv ed25519.PrivateKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %s", err)
	}
	tmpl := &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: cn},
		SignatureAlgorithm: x509.PureEd25519,
	}
	for _, d := range dns {
		tmpl.DNSNames = append(tmpl.DNSNames, d)
	}
	for _, i := range ips {
		tmpl.IPAddresses = append(tmpl.IPAddresses, net.ParseIP(i))
	}
	tmpl.EmailAddresses = append(tmpl.EmailAddresses, emails...)
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, priv)
	if err != nil {
		t.Fatalf("csr: %s", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), priv
}

func indexLines(t *testing.T, dir string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "index"))
	if err != nil {
		t.Fatalf("index read: %s", err)
	}
	trimmed := strings.TrimSpace(string(b))
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "\n")
}

func TestInitCreatesStateDirContract(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca")
	a, err := Init(dir)
	if err != nil {
		t.Fatalf("init: %s", err)
	}
	for _, name := range []string{"ca.key", "ca.pem", "index"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("the state file %s must exist after init: %s", name, err)
		}
	}
	// the root key rides 0600 (the C canon s3_ca_key_write); the Windows
	// FS ACL emulation does not render POSIX modes, the check is unix-only
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(dir, "ca.key"))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatalf("ca.key must ride 0600, got %v", info.Mode().Perm())
		}
	}
	// the root cert: self-signed CA anchor of 3650 days
	root, err := a.Root()
	if err != nil {
		t.Fatal(err)
	}
	if !root.IsCA {
		t.Fatalf("the root must be a CA")
	}
	days := time.Until(root.NotAfter).Hours() / 24
	if days < 3600 || days > 3650 {
		t.Fatalf("the root lifetime must ride ~3650 days, got %.0f", days)
	}
	if root.KeyUsage&x509.KeyUsageCertSign == 0 || root.KeyUsage&x509.KeyUsageCRLSign == 0 {
		t.Fatalf("the root must sign certs and CRLs")
	}
	// the second init refuses on the existing ca.key
	if _, err := Init(dir); err == nil {
		t.Fatalf("the second init must refuse on the existing state")
	}
}

func TestSignServerRidesCSRSANAndChain(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca")
	a, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, _ := makeCSR(t, "srv.example.lan", []string{"srv.example.lan"}, []string{"192.0.2.7"}, nil)
	out := filepath.Join(t.TempDir(), "srv.pem")
	if err := a.SignServer(csrPEM, out); err != nil {
		t.Fatalf("sign-server: %s", err)
	}
	chain, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	rest := chain
	var leaf, rootPem *pem.Block
	if leaf, rest, err = readCertBlock(rest); err != nil || leaf == nil {
		t.Fatalf("the chain must open with the leaf: %s", err)
	}
	if rootPem, _, err = readCertBlock(rest); err != nil || rootPem == nil {
		t.Fatalf("the chain must carry the root after the leaf: %s", err)
	}
	lc, err := x509.ParseCertificate(leaf.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	rc, err := x509.ParseCertificate(rootPem.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	// the leaf: 825 days, serverAuth, backdated, SAN rides the request
	if lc.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		t.Fatalf("the server leaf must carry digitalSignature")
	}
	if !hasEKU(lc.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		t.Fatalf("the server leaf must carry serverAuth")
	}
	days := time.Until(lc.NotAfter).Hours() / 24
	if days < 820 || days > 825 {
		t.Fatalf("the server leaf lifetime must ride ~825 days, got %.0f", days)
	}
	if time.Since(lc.NotBefore) < 55*time.Minute {
		t.Fatalf("the leaf must be backdated about an hour")
	}
	if len(lc.DNSNames) != 1 || lc.DNSNames[0] != "srv.example.lan" {
		t.Fatalf("the SAN dns must ride the request, got %v", lc.DNSNames)
	}
	if len(lc.IPAddresses) != 1 || lc.IPAddresses[0].String() != "192.0.2.7" {
		t.Fatalf("the SAN ip must ride the request, got %v", lc.IPAddresses)
	}
	if lc.IsCA {
		t.Fatalf("the server leaf must not be a CA")
	}
	// the leaf verifies against the root for serverAuth
	ch, _ := x509.SystemCertPool()
	ch.AddCert(rc)
	if _, err := lc.Verify(x509.VerifyOptions{Roots: ch, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Fatalf("the leaf must verify against the root: %s", err)
	}
	// the index line rides the issue
	lines := indexLines(t, dir)
	if len(lines) != 1 || !strings.HasPrefix(lines[0], strings.ToLower(lc.SerialNumber.Text(16))) {
		t.Fatalf("the index must carry the issued serial, got %q", lines)
	}
	if !strings.HasSuffix(lines[0], "|V") {
		t.Fatalf("the fresh index line must be live, got %q", lines[0])
	}
}

func TestSignClientOverridesCN(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca")
	a, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, _ := makeCSR(t, "wrong-name", nil, nil, []string{"pilot@example.lan"})
	out := filepath.Join(t.TempDir(), "client.pem")
	if err := a.SignClient(csrPEM, out, "pilot"); err != nil {
		t.Fatalf("sign-client: %s", err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	lc := firstCert(t, b)
	if lc.Subject.CommonName != "pilot" {
		t.Fatalf("the client CN must be overridden by the user arg, got %q", lc.Subject.CommonName)
	}
	if !hasEKU(lc.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		t.Fatalf("the client leaf must carry clientAuth")
	}
	days := time.Until(lc.NotAfter).Hours() / 24
	if days < 393 || days > 398 {
		t.Fatalf("the client leaf lifetime must ride ~398 days, got %.0f", days)
	}
	if len(lc.EmailAddresses) != 1 || lc.EmailAddresses[0] != "pilot@example.lan" {
		t.Fatalf("the SAN email must ride the request, got %v", lc.EmailAddresses)
	}
}

func TestSignRefusesTamperedCSR(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca")
	a, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, _ := makeCSR(t, "srv.example.lan", nil, nil, nil)
	// swap a byte in the signature bitstring: the request parses but no
	// longer verifies against its own pubkey
	block, _ := pem.Decode(csrPEM)
	block.Bytes[len(block.Bytes)-10] ^= 0xff
	forged := pem.EncodeToMemory(block)
	if err := a.SignServer(forged, filepath.Join(t.TempDir(), "evil.pem")); err == nil {
		t.Fatalf("the tampered CSR must be refused")
	}
}

func TestRevokeBySerialAndByFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca")
	a, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, _ := makeCSR(t, "srv.example.lan", nil, nil, nil)
	out := filepath.Join(t.TempDir(), "srv.pem")
	if err := a.SignServer(csrPEM, out); err != nil {
		t.Fatal(err)
	}
	lc := firstCertFile(t, out)

	// revoke by the cert file path: the index flips V->R, the CRL carries
	// the serial and verifies against the root
	if err := a.Revoke(out); err != nil {
		t.Fatalf("revoke by file: %s", err)
	}
	lines := indexLines(t, dir)
	if len(lines) != 1 || !strings.HasSuffix(lines[0], "|R") {
		t.Fatalf("the index line must flip to R, got %q", lines)
	}
	crl := a.LastCRL()
	if len(crl.RevokedCertificateEntries) != 1 || crl.RevokedCertificateEntries[0].SerialNumber.Cmp(lc.SerialNumber) != 0 {
		t.Fatalf("the CRL must carry the revoked serial, got %v", crl.RevokedCertificateEntries)
	}
	root, err := a.Root()
	if err != nil {
		t.Fatal(err)
	}
	if err := crl.CheckSignatureFrom(root); err != nil {
		t.Fatalf("the CRL must verify against the root: %s", err)
	}
	if time.Until(crl.NextUpdate).Hours() > 24*30 {
		t.Fatalf("the CRL nextUpdate must ride ~30 days")
	}

	// revoke by the hex serial: a second issued cert flips
	csr2, _ := makeCSR(t, "two.example.lan", nil, nil, nil)
	out2 := filepath.Join(t.TempDir(), "two.pem")
	if err := a.SignServer(csr2, out2); err != nil {
		t.Fatal(err)
	}
	serial := firstCertFile(t, out2).SerialNumber.Text(16)
	if err := a.Revoke(serial); err != nil {
		t.Fatalf("revoke by serial: %s", err)
	}
	lines = indexLines(t, dir)
	if len(lines) != 2 || !strings.HasSuffix(lines[0], "|R") || !strings.HasSuffix(lines[1], "|R") {
		t.Fatalf("both lines must ride R, got %q", lines)
	}
	if len(a.LastCRL().RevokedCertificateEntries) != 2 {
		t.Fatalf("the rebuilt CRL must carry both serials")
	}

	// an unknown serial is declined
	if err := a.Revoke("deadbeef"); err == nil {
		t.Fatalf("the unknown serial must be declined")
	}
}

func TestRotateRebuildsFreshRoot(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca")
	a, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, _ := makeCSR(t, "srv.example.lan", nil, nil, nil)
	out := filepath.Join(t.TempDir(), "srv.pem")
	if err := a.SignServer(csrPEM, out); err != nil {
		t.Fatal(err)
	}
	oldRoot, err := a.Root()
	if err != nil {
		t.Fatal(err)
	}

	issued, err := Rotate(dir)
	if err != nil {
		t.Fatalf("rotate: %s", err)
	}
	if issued != 1 {
		t.Fatalf("the rotate must report the re-issuance debt of 1, got %d", issued)
	}
	// the whole old state is backed aside
	matches, err := filepath.Glob(dir + ".old.*")
	if err != nil || len(matches) != 1 {
		t.Fatalf("the backup dir must ride dir.old.<epoch>, got %v (%v)", matches, err)
	}
	// the fresh state loads (Rotate already initialized it)
	b, err := Open(dir)
	if err != nil {
		t.Fatalf("the rotated state must load: %s", err)
	}
	newRoot, err := b.Root()
	if err != nil {
		t.Fatal(err)
	}
	if newRoot.SerialNumber.Cmp(oldRoot.SerialNumber) == 0 {
		t.Fatalf("the rotated root must be a fresh key pair")
	}
	// the fresh index is empty
	if lines := indexLines(t, dir); len(lines) != 0 {
		t.Fatalf("the rotated index must start empty, got %q", lines)
	}
	// the backed-aside root still validates the old leaf (the honest
	// re-issuance debt: nothing cross-signs)
	lc := firstCertFile(t, out)
	ch, _ := x509.SystemCertPool()
	backupRoot := firstCert(t, mustRead(t, filepath.Join(matches[0], "ca.pem")))
	ch.AddCert(backupRoot)
	if _, err := lc.Verify(x509.VerifyOptions{Roots: ch, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Fatalf("the old leaf must still verify against the backed-aside root: %s", err)
	}
}

func TestRotateOnEmptyStateReportsZero(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca")
	if _, err := Init(dir); err != nil {
		t.Fatal(err)
	}
	issued, err := Rotate(dir)
	if err != nil || issued != 0 {
		t.Fatalf("the rotate of an empty state must report 0 (%d, %v)", issued, err)
	}
}

// --- the small helpers ---

func hasEKU(list []x509.ExtKeyUsage, want x509.ExtKeyUsage) bool {
	for _, e := range list {
		if e == want {
			return true
		}
	}
	return false
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func firstCert(t *testing.T, b []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(b)
	if block == nil {
		t.Fatalf("no PEM cert in the input")
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func firstCertFile(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	return firstCert(t, mustRead(t, path))
}

func readCertBlock(b []byte) (*pem.Block, []byte, error) {
	var block *pem.Block
	block, b = pem.Decode(b)
	if block == nil {
		return nil, b, os.ErrNotExist
	}
	return block, b, nil
}
