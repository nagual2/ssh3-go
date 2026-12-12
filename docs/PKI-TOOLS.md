# PKI tools guide (ssh3-cert, ssh3-ca)

The certificate life outside the always-running processes: the one-shot
operations live in the `ssh3-cert` utility, the own installation
authority lives in `ssh3-ca`. The processes consume the ready files these
tools prepare — neither tool carries install code, the scheduler wiring
stays the owner's step (the C canon of the waves 19/22).

## ssh3-cert — the one-shot PKI utility

```text
usage: ssh3-cert <command> [args]
  trust-update [--trust-update-url url]   fetch and land the trust bundle
  ticket-key file                         session ticket key (nginx 80-byte)
  keygen out.key [rsa]                    private key (ed25519, or rsa2048), 0600
  csr key.pem out.csr cn [san]            certificate request, SAN: dns:/ip:/email:
```

### trust-update

Fetches the public trust bundle (the Mozilla set, the default source is
`https://curl.se/ca/cacert.pem`), validates every PEM block and lands it
atomically as `~/.ssh3/trust-bundle.pem`:

```bash
ssh3-cert trust-update                      # the default source
ssh3-cert trust-update --trust-update-url https://mirror.example.lan/ca.pem
```

The manifest next to the bundle (`trust-bundle.pem.man`) names the
source URL and the sha256. Any failure keeps the previous bundle. The
scheduler calls this once a day: exit `0` fresh, `255` stale — the
systemd user service+timer ships in the packaging, the Windows twin is a
schtasks one-liner.

### ticket-key

Pre-seeds the server's session ticket key so the issued tickets survive
the first daemon lifetime (the warm 0-RTT reconnect):

```bash
ssh3-cert ticket-key /etc/ssh3/ticket.key   # 80 bytes: 16 name + 32 hmac + 32 aes
```

### keygen, csr

The pair of the ca flow: the private key (ed25519 by default, `rsa2048`
on request, 0600) and the certificate request with the optional SAN
forms:

```bash
ssh3-cert keygen srv.key
ssh3-cert keygen legacy.key rsa
ssh3-cert csr srv.key srv.csr srv.example.lan "dns:srv.example.lan,ip:192.0.2.7"
ssh3-cert csr cli.key cli.csr placeholder ""        # the CN carries the identity
```

The SAN forms ride the request verbatim: `dns:` names, `ip:` literals,
`email:` addresses, comma-separated. An unknown prefix refuses the
command — a silently dropped SAN would silently narrow the identity.

## ssh3-ca — the own installation authority

```text
usage: ssh3-ca <command> [args]
  init [dir]                    fresh authority (Ed25519 root, 3650 days)
  sign-server <csr> <out>       server leaf (825 days), SAN rides, chain = leaf+root
  sign-client <csr> <out> <user>  client leaf (398 days), CN = user
  revoke <serial|cert.pem>      flip the ledger line, rebuild the CRL (30 days)
  rotate                        back the state aside, fresh root, print the debt
```

The state dir rides `SSH3_CA_DIR`, else `~/.ssh3/ca`:

| File | Role |
|------|------|
| `ca.key` | the root private key (Ed25519, 0600) |
| `ca.pem` | the self-signed root — the installation anchor |
| `index` | the ledger: `serial\|type\|subject\|notafter\|V/R` per line |
| `crl.pem` | lands after the first revoke (atomic tmp+rename) |
| `dir.old.<epoch>` | the rotate backup of the whole state |

### The server certificate flow

The server consumes the chain directly; the clients pin the root as an
ordinary anchor:

```bash
ssh3-ca init
ssh3-cert keygen srv.key
ssh3-cert csr srv.key srv.csr srv.example.lan "dns:srv.example.lan,ip:192.0.2.7"
ssh3-ca sign-server srv.csr srv-chain.pem

ssh3-server -cert srv-chain.pem -key srv.key ...        # the daemon side
# the client side — the root rides the ca-bundle channel:
SSH3_CA_BUNDLE=~/.ssh3/ca/ca.pem ssh3 -i id_ed25519 pilot@srv.example.lan
```

The strict X509 verification applies: the dial host must match the SAN
(the `ip:` form for literal addresses) and the chain must reach the
pinned root.

### The client certificate flow (mTLS)

The client leaf's subject CN names the unix account — the server's cert
verdict maps the identity from the SAN (a `spki:` URI wins, then the
first email, then the CN fallback) and runs it through the account
gate:

```bash
ssh3-cert keygen cli.key
ssh3-cert csr cli.key cli.csr placeholder ""     # the CN is overridden below
ssh3-ca sign-client cli.csr cli-chain.pem pilot

# the daemon arms the mTLS verdict:
ssh3-server ... --client-cert-ca ~/.ssh3/ca/ca.pem --client-cert require
# the client dials with the certificate pair, no key auth rides:
ssh3 --cert cli-chain.pem --key cli.key pilot@srv.example.lan
```

The policies: `none` (the default, no certificate request), `optional`
(a presented chain verifies, the absence falls to the other backends),
`require` (the handshake dies without one).

### revoke, rotate

The revoke accepts a hex serial or a path to the issued PEM; the ledger
line flips `V→R` and the CRL rebuilds atomically (30-day nextUpdate).
The double revoke declines:

```bash
ssh3-ca revoke cli-chain.pem            # or: ssh3-ca revoke 3f1a6f6e03425b47
openssl verify -crl_check -CAfile ca.pem -CRLfile crl.pem cli-chain.pem   # refuses
```

The CRL enforcement on the servers rides the next increment in both
implementations (the C canon of the wave 19 carries no CRL check either)
— today the CRL is the external verdict instrument.

The rotate backs the whole state aside (`dir.old.<epoch>`) and builds a
fresh root. No cross-signing: the old certs keep validating against the
backed-aside root only, the printed number is the re-issuance debt:

```bash
ssh3-ca rotate          # "N cert(s) need the re-issuance"
```
