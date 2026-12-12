// Copyright 2026 The nagual2 ssh3 Authors.
// SPDX-License-Identifier: Apache-2.0

// Package ca implements the own certification authority of the ssh3 set
// (the C canon ssh3-c src/ssh3/s3_ssh3_ca.c, the wave 19): the root is
// the installation anchor, the server certs it signs are pinned by the
// clients as ordinary anchors, the client certs it signs verify against
// the server's client-cert verdict mechanics. Pure X509 plumbing, no
// transport.
//
// The state dir contract (the C canon s3_ssh3_ca.h):
//   - ca.key   — the root private key (Ed25519, PKCS#8 PEM, 0600)
//   - ca.pem   — the self-signed root certificate
//   - index    — the flat ledger, one line per issued cert:
//     serial|type|subject|notafter|status, type S/C,
//     status V (live) / R (revoked). The line format is the Go
//     spelling (lowercase hex serial, RFC3339 UTC notafter) — not
//     binary-compatible with the C ledger, the state dirs are not
//     cross-tool.
//   - crl.pem  — lands after the first revoke (tmp + rename)
//   - dir.old.<epoch> — the rotate backup of the whole dir
//
// Lifetimes (the C canon): root 3650 days, server leaf 825, client leaf
// 398, CRL nextUpdate 30. The leaves backdate an hour (the clock skew
// guard). The serials are 8 random bytes with the top bit cleared.
package ca

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// The lifetimes of the set (the C canon S3_CA_*_DAYS).
const (
	RootDays   = 3650
	ServerDays = 825
	ClientDays = 398
	CRLDays    = 30
)

// The state file names of the dir contract.
const (
	keyFile   = "ca.key"
	certFile  = "ca.pem"
	indexFile = "index"
	crlFile   = "crl.pem"
)

// The well-familiar refusals of the tool layer.
var (
	ErrAlreadyInit   = errors.New("the CA state already exists (ca.key present)")
	ErrNotInit       = errors.New("the CA state does not exist (ca.key missing)")
	ErrBadCSR        = errors.New("the CSR does not verify against its own pubkey")
	ErrUnknownSerial = errors.New("the serial is not in the index or is already revoked")
)

// DefaultStateDir names the CA state dir: SSH3_CA_DIR wins, else
// ~/.ssh3/ca (the C canon s3_ca_dir).
func DefaultStateDir() string {
	if v := os.Getenv("SSH3_CA_DIR"); v != "" {
		return v
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "ca"
	}
	return filepath.Join(home, ".ssh3", "ca")
}

// CA holds the open state dir of an initialized authority.
type CA struct {
	dir     string
	key     ed25519.PrivateKey
	root    *x509.Certificate
	lastCRL *x509.RevocationList
}

// Init creates the fresh state dir: the Ed25519 root, the self-signed
// anchor and the empty ledger. Refuses on the existing ca.key.
func Init(dir string) (*CA, error) {
	keyPath := filepath.Join(dir, keyFile)
	if _, err := os.Stat(keyPath); err == nil {
		return nil, ErrAlreadyInit
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := serialNew()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{Organization: []string{"ssh3-go"}, CommonName: "ssh3-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(0, 0, RootDays),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, err
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	keyPEM, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyPEM}), 0600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, certFile), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, indexFile), nil, 0600); err != nil {
		return nil, err
	}
	return &CA{dir: dir, key: priv, root: root}, nil
}

// Open loads the existing state (the sign/revoke/rotate entry).
func Open(dir string) (*CA, error) {
	keyPEM, err := os.ReadFile(filepath.Join(dir, keyFile))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotInit
		}
		return nil, err
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, fmt.Errorf("%s: no PEM body", keyFile)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: the root key must ride ed25519, got %T", keyFile, parsed)
	}
	root, err := loadRoot(filepath.Join(dir, certFile))
	if err != nil {
		return nil, err
	}
	return &CA{dir: dir, key: key, root: root}, nil
}

// OpenOrInit opens the state, initializing it when absent — the tool
// entry of the sign commands.
func OpenOrInit(dir string) (*CA, error) {
	a, err := Open(dir)
	if err == nil {
		return a, nil
	}
	if errors.Is(err, ErrNotInit) {
		return Init(dir)
	}
	return nil, err
}

// Root returns the root certificate of the authority.
func (a *CA) Root() (*x509.Certificate, error) {
	if a.root != nil {
		return a.root, nil
	}
	return loadRoot(filepath.Join(a.dir, certFile))
}

// LastCRL returns the CRL built by the last revoke (nil when none).
func (a *CA) LastCRL() *x509.RevocationList {
	return a.lastCRL
}

// SignServer issues the server leaf of the CSR: the SAN rides the
// request, the lifetime is 825 days, the chain lands as leaf+root in one
// PEM (the daemon reads it directly).
func (a *CA) SignServer(csrPEM []byte, outPath string) error {
	req, err := parseCSR(csrPEM)
	if err != nil {
		return err
	}
	if err := signLeaf(a, req, ServerDays, "", x509.ExtKeyUsageServerAuth, outPath, "S"); err != nil {
		return err
	}
	return nil
}

// SignClient issues the client leaf of the CSR: the subject CN is
// overridden by the user arg (the identity the server maps), the SAN
// rides the request, the lifetime is 398 days.
func (a *CA) SignClient(csrPEM []byte, outPath, user string) error {
	if user == "" {
		return errors.New("the client leaf wants the user argument")
	}
	req, err := parseCSR(csrPEM)
	if err != nil {
		return err
	}
	req.Subject.CommonName = user
	return signLeaf(a, req, ClientDays, user, x509.ExtKeyUsageClientAuth, outPath, "C")
}

// Revoke flips the live ledger line of the spec (a hex serial or a path
// to the issued PEM) to R and rebuilds the CRL atomically.
func (a *CA) Revoke(spec string) error {
	serialHex := spec
	if info, err := os.Stat(spec); err == nil && !info.IsDir() {
		cert, err := loadRoot(spec)
		if err != nil {
			return err
		}
		serialHex = strings.ToLower(cert.SerialNumber.Text(16))
	}
	indexPath := filepath.Join(a.dir, indexFile)
	b, err := os.ReadFile(indexPath)
	if err != nil {
		return err
	}
	lines := strings.Split(string(b), "\n")
	found := false
	for i, line := range lines {
		fields := strings.Split(line, "|")
		if len(fields) != 5 || fields[0] != strings.ToLower(serialHex) || fields[4] != "V" {
			continue
		}
		fields[4] = "R"
		lines[i] = strings.Join(fields, "|")
		found = true
	}
	if !found {
		return ErrUnknownSerial
	}
	if err := atomicWrite(indexPath, []byte(strings.Join(lines, "\n")), 0600); err != nil {
		return err
	}
	return a.rebuildCRL()
}

// Rotate backs the whole state aside (dir.old.<epoch>), builds the fresh
// root and reports the re-issuance debt (the live lines of the old
// ledger). No cross-signing: the old certs keep validating against the
// backed-aside root only.
func Rotate(dir string) (int, error) {
	old, err := Open(dir)
	if err != nil {
		return 0, err
	}
	live, err := countLive(filepath.Join(dir, indexFile))
	if err != nil {
		return 0, err
	}
	_ = old
	backup := dir + ".old." + strconv.FormatInt(time.Now().Unix(), 10)
	if err := os.Rename(dir, backup); err != nil {
		return 0, err
	}
	if _, err := Init(dir); err != nil {
		// the fresh init died: the old state rides back
		if rb := os.Rename(backup, dir); rb != nil {
			return 0, fmt.Errorf("rotate init failed (%v) and the backup restore failed (%v)", err, rb)
		}
		return 0, err
	}
	return live, nil
}

// --- the engine internals ---

func signLeaf(a *CA, req *x509.CertificateRequest, days int, user string, eku x509.ExtKeyUsage, outPath, kind string) error {
	serial, err := serialNew()
	if err != nil {
		return err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               req.Subject,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(0, 0, days),
		DNSNames:              req.DNSNames,
		IPAddresses:           req.IPAddresses,
		EmailAddresses:        req.EmailAddresses,
		URIs:                  req.URIs,
		BasicConstraintsValid: true,
		IsCA:                  false,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{eku},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.root, req.PublicKey, a.key)
	if err != nil {
		return err
	}
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.root.Raw})...)
	if err := atomicWrite(outPath, chain, 0644); err != nil {
		return err
	}
	subject := tmpl.Subject.String()
	if user != "" {
		subject = "CN=" + user
	}
	line := fmt.Sprintf("%s|%s|%s|%s|V\n", strings.ToLower(serial.Text(16)), kind, subject, now.AddDate(0, 0, days).UTC().Format(time.RFC3339))
	f, err := os.OpenFile(filepath.Join(a.dir, indexFile), os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(line)
	return err
}

func (a *CA) rebuildCRL() error {
	b, err := os.ReadFile(filepath.Join(a.dir, indexFile))
	if err != nil {
		return err
	}
	var revoked []x509.RevocationListEntry
	now := time.Now()
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Split(line, "|")
		if len(fields) != 5 || fields[4] != "R" {
			continue
		}
		sn, ok := new(big.Int).SetString(fields[0], 16)
		if !ok {
			return fmt.Errorf("the index serial %q does not parse", fields[0])
		}
		revoked = append(revoked, x509.RevocationListEntry{
			SerialNumber:   sn,
			RevocationTime: now,
		})
	}
	tmpl := &x509.RevocationList{
		Number:                    big.NewInt(now.Unix()),
		ThisUpdate:                now,
		NextUpdate:                now.AddDate(0, 0, CRLDays),
		RevokedCertificateEntries: revoked,
	}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, a.root, a.key)
	if err != nil {
		return err
	}
	a.lastCRL, err = x509.ParseRevocationList(der)
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(a.dir, crlFile), pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}), 0644)
}

func parseCSR(csrPEM []byte) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil {
		return nil, errors.New("no CSR PEM body")
	}
	req, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, err
	}
	// the CSR gate (the C canon X509_REQ_verify): the request must
	// verify against its own pubkey before the issuance
	if err := req.CheckSignature(); err != nil {
		return nil, fmt.Errorf("%w: %s", ErrBadCSR, err)
	}
	return req, nil
}

func serialNew() (*big.Int, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	b[0] &= 0x7f // the top bit clears: the serial stays positive
	serial := new(big.Int).SetBytes(b)
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	return serial, nil
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func loadRoot(path string) (*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("%s: no PEM body", path)
	}
	return x509.ParseCertificate(block.Bytes)
}

func countLive(indexPath string) (int, error) {
	b, err := os.ReadFile(indexPath)
	if err != nil {
		return 0, err
	}
	live := 0
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasSuffix(line, "|V") {
			live++
		}
	}
	return live, nil
}
