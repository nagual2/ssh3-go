// Copyright 2026 The nagual2 ssh3 Authors.
// SPDX-License-Identifier: Apache-2.0

// Package pki carries the one-shot key and CSR generation of the
// ssh3-cert tool (the C canon app/ssh3_cert.c keygen/csr): the private
// key of the pair (ed25519, or rsa2048 on request) and the CSR with the
// CN subject and the optional dns:/ip:/email: SAN forms the ssh3-ca
// engine copies into the issued leaf.
package pki

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
)

// Keygen writes the private key of a fresh pair (ed25519 by default,
// rsa2048 with the rsa flag), PKCS#8 PEM at 0600. An existing file is
// never overwritten.
func Keygen(path string, rsaKey bool) error {
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("the key file %s already exists", path)
	}
	var key any
	if rsaKey {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return err
		}
		key = k
	} else {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		key = priv
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600)
}

// CSR builds the certificate request of the private key at keyPath: the
// CN rides the subject, the optional san argument carries the
// dns:/ip:/email: forms separated by commas (the shapes the CA engine
// copies into the leaf SAN). The request lands PEM at csrPath.
func CSR(keyPath, csrPath, cn, san string) error {
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return fmt.Errorf("%s: no PEM body", keyPath)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return err
	}
	dns, ips, emails, err := ParseSAN(san)
	if err != nil {
		return err
	}
	tmpl := &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: cn},
		DNSNames:           dns,
		IPAddresses:        ips,
		EmailAddresses:     emails,
		SignatureAlgorithm: signatureAlgorithm(parsed),
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, parsed)
	if err != nil {
		return err
	}
	return os.WriteFile(csrPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), 0644)
}

// ParseSAN splits the comma-separated san forms of the csr command: the
// dns:/ip:/email: prefixes name the SAN type, an unknown prefix is a
// refusal (the silent drop of a SAN form would silently narrow the
// identity).
func ParseSAN(san string) ([]string, []net.IP, []string, error) {
	var dns []string
	var ips []net.IP
	var emails []string
	if san == "" {
		return dns, ips, emails, nil
	}
	for _, form := range strings.Split(san, ",") {
		form = strings.TrimSpace(form)
		switch {
		case strings.HasPrefix(form, "dns:"):
			if form[4:] == "" {
				return nil, nil, nil, errors.New("the dns: SAN form wants a name")
			}
			dns = append(dns, form[4:])
		case strings.HasPrefix(form, "ip:"):
			ip := net.ParseIP(form[3:])
			if ip == nil {
				return nil, nil, nil, fmt.Errorf("the ip: SAN form %q does not parse", form[3:])
			}
			ips = append(ips, ip)
		case strings.HasPrefix(form, "email:"):
			if form[6:] == "" {
				return nil, nil, nil, errors.New("the email: SAN form wants an address")
			}
			emails = append(emails, form[6:])
		default:
			return nil, nil, nil, fmt.Errorf("the SAN form %q wants the dns:/ip:/email: prefix", form)
		}
	}
	return dns, ips, emails, nil
}

func signatureAlgorithm(key any) x509.SignatureAlgorithm {
	switch key.(type) {
	case ed25519.PrivateKey:
		return x509.PureEd25519
	case *ecdsa.PrivateKey:
		return x509.ECDSAWithSHA256
	case *rsa.PrivateKey:
		return x509.SHA256WithRSA
	default:
		return x509.UnknownSignatureAlgorithm
	}
}
