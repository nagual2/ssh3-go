// Command ssh3-ca is the own certification authority of the ssh3 set
// (the C canon app/ssh3_ca.c, the wave 19): the root is the installation
// anchor, the server certs it signs are pinned by the clients as
// ordinary anchors, the client certs it signs verify against the
// server's client-cert verdict mechanics. The commands ride the
// positional form of the C canon; the state dir is SSH3_CA_DIR, else
// ~/.ssh3/ca.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"github.com/francoismichel/ssh3/internal/ca"
)

func usage() {
	fmt.Fprintf(os.Stderr,
		"usage: %s <command> [args]\n"+
			"\n"+
			"the own certification authority of the ssh3 set (the state\n"+
			"dir rides SSH3_CA_DIR, else ~/.ssh3/ca):\n"+
			"\n"+
			"  init [dir]\n"+
			"              create the fresh authority (the Ed25519 root of\n"+
			"              3650 days); refuses on the existing state\n"+
			"  sign-server <csr> <out>\n"+
			"              issue the server leaf (825 days): the SAN rides\n"+
			"              the request, the chain lands as leaf+root\n"+
			"  sign-client <csr> <out> <user>\n"+
			"              issue the client leaf (398 days): the subject CN\n"+
			"              is overridden by the user (the identity the\n"+
			"              server maps), the SAN rides the request\n"+
			"  revoke <serial|cert.pem>\n"+
			"              flip the live ledger line and rebuild the CRL\n"+
			"              (30 days), the landing is atomic\n"+
			"  rotate\n"+
			"              back the whole state aside (dir.old.<epoch>) and\n"+
			"              build the fresh root; prints the re-issuance debt\n",
		os.Args[0])
}

// run dispatches one command (the positional form of the C canon); the
// exit codes are the process verdict: 0 ok, 1 the refusal/failure.
func run(args []string) int {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		usage()
		if len(args) == 0 {
			return 1
		}
		return 0
	}

	dir := ca.DefaultStateDir()
	switch args[0] {
	case "init":
		if len(args) > 2 {
			fmt.Fprintf(os.Stderr, "ssh3-ca: init takes [dir]\n")
			return 1
		}
		if len(args) == 2 {
			dir = args[1]
		}
		a, err := ca.Init(dir)
		if err != nil {
			log.Error().Msgf("ssh3-ca: %s", err)
			return 1
		}
		root, err := a.Root()
		if err == nil {
			log.Info().Msgf("the authority of %s created, the root anchor: %s (serial %s)",
				dir, filepath.Join(dir, "ca.pem"), root.SerialNumber.Text(16))
		}
		return 0

	case "sign-server":
		if len(args) != 3 {
			fmt.Fprintf(os.Stderr, "ssh3-ca: sign-server takes <csr> <out>\n")
			return 1
		}
		a, err := ca.OpenOrInit(dir)
		if err != nil {
			log.Error().Msgf("ssh3-ca: %s", err)
			return 1
		}
		csrPEM, err := os.ReadFile(args[1])
		if err != nil {
			log.Error().Msgf("ssh3-ca: %s", err)
			return 1
		}
		if err := a.SignServer(csrPEM, args[2]); err != nil {
			log.Error().Msgf("ssh3-ca: %s", err)
			return 1
		}
		log.Info().Msgf("the server leaf %s issued (the chain rides leaf+root)", args[2])
		return 0

	case "sign-client":
		if len(args) != 4 {
			fmt.Fprintf(os.Stderr, "ssh3-ca: sign-client takes <csr> <out> <user>\n")
			return 1
		}
		a, err := ca.OpenOrInit(dir)
		if err != nil {
			log.Error().Msgf("ssh3-ca: %s", err)
			return 1
		}
		csrPEM, err := os.ReadFile(args[1])
		if err != nil {
			log.Error().Msgf("ssh3-ca: %s", err)
			return 1
		}
		if err := a.SignClient(csrPEM, args[2], args[3]); err != nil {
			log.Error().Msgf("ssh3-ca: %s", err)
			return 1
		}
		log.Info().Msgf("the client leaf %s issued for user %q", args[2], args[3])
		return 0

	case "revoke":
		if len(args) != 2 {
			fmt.Fprintf(os.Stderr, "ssh3-ca: revoke takes <serial|cert.pem>\n")
			return 1
		}
		a, err := ca.Open(dir)
		if err != nil {
			log.Error().Msgf("ssh3-ca: %s", err)
			return 1
		}
		if err := a.Revoke(args[1]); err != nil {
			log.Error().Msgf("ssh3-ca: %s", err)
			return 1
		}
		log.Info().Msgf("%s revoked, the CRL rebuilt (%s)", args[1], filepath.Join(dir, "crl.pem"))
		return 0

	case "rotate":
		if len(args) != 1 {
			fmt.Fprintf(os.Stderr, "ssh3-ca: rotate takes no arguments\n")
			return 1
		}
		issued, err := ca.Rotate(dir)
		if err != nil {
			log.Error().Msgf("ssh3-ca: %s", err)
			return 1
		}
		log.Info().Msgf("%s cert(s) need the re-issuance (the old state rides dir.old.<epoch>)",
			strconv.Itoa(issued))
		return 0

	default:
		fmt.Fprintf(os.Stderr, "ssh3-ca: unknown command %q\n", args[0])
		usage()
		return 1
	}
}

func main() {
	log.Logger = log.Output(zerolog.ConsoleWriter{Out: os.Stderr})
	zerolog.SetGlobalLevel(zerolog.InfoLevel)
	os.Exit(run(os.Args[1:]))
}
