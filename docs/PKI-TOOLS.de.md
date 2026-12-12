# PKI-Werkzeuge-Leitfaden (ssh3-cert, ssh3-ca)

Das Zertifikatsleben außerhalb der dauerhaft laufenden Prozesse: die
Einmaloperationen wohnen im Dienstprogramm `ssh3-cert`, die eigene
Installations-Zertifizierungsstelle in `ssh3-ca`. Die Prozesse
konsumieren die fertigen Dateien, die diese Werkzeuge vorbereiten —
Installationscode tragen die Werkzeuge nicht, die Scheduler-Verkabelung
bleibt der Schritt des Besitzers (der C-Kanon der Wellen 19/22).

## ssh3-cert — das Einmal-PKI-Dienstprogramm

```text
usage: ssh3-cert <command> [args]
  trust-update [--trust-update-url url]   Trust-Bundle holen und ablegen
  ticket-key file                         Sitzungs-Ticket-Schlüssel (nginx 80 Byte)
  keygen out.key [rsa]                    privater Schlüssel (ed25519, oder rsa2048), 0600
  csr key.pem out.csr cn [san]            Zertifikatsantrag, SAN: dns:/ip:/email:
```

### trust-update

Holt das öffentliche Trust-Bundle (der Mozilla-Satz, die Standardquelle
ist `https://curl.se/ca/cacert.pem`), validiert jeden PEM-Block und legt
ihn atomar als `~/.ssh3/trust-bundle.pem` ab:

```bash
ssh3-cert trust-update                      # die Standardquelle
ssh3-cert trust-update --trust-update-url https://mirror.example.lan/ca.pem
```

Das Manifest neben dem Bundle (`trust-bundle.pem.man`) nennt die
Quell-URL und den sha256. Jeder Fehler behält das vorherige Bundle. Der
Scheduler ruft dies einmal täglich auf: Exit `0` frisch, `255` verwahrt.
Der systemd user service+timer fährt in der Paketierung, das
Windows-Zwilling ist eine schtasks-Einzeiler.

### ticket-key

Impft den Sitzungs-Ticket-Schlüssel des Servers vor, damit die
ausgestellten Tickets die erste Daemon-Lebenszeit überleben (die warme
0-RTT-Wiederverbindung):

```bash
ssh3-cert ticket-key /etc/ssh3/ticket.key   # 80 Byte: 16 name + 32 hmac + 32 aes
```

### keygen, csr

Das Paar des CA-Flusses: der private Schlüssel (ed25519 standardmäßig,
`rsa2048` auf Wunsch, 0600) und der Zertifikatsantrag mit den optionalen
SAN-Formen:

```bash
ssh3-cert keygen srv.key
ssh3-cert keygen legacy.key rsa
ssh3-cert csr srv.key srv.csr srv.example.lan "dns:srv.example.lan,ip:192.0.2.7"
ssh3-cert csr cli.key cli.csr placeholder ""        # die Identität trägt der CN
```

Die SAN-Formen fahren unverändert in den Antrag: `dns:`-Namen, `ip:`-
Literale, `email:`-Adressen, kommasepariert. Ein unbekannter Präfix
verweigert den Befehl — eine still fallengelassene SAN-Form hätte die
Identität still verengt.

## ssh3-ca — die eigene Zertifizierungsstelle der Installation

```text
usage: ssh3-ca <command> [args]
  init [dir]                    frische Stelle (Ed25519-Wurzel, 3650 Tage)
  sign-server <csr> <out>       Server-Blatt (825 Tage), SAN fährt, Kette = Blatt+Wurzel
  sign-client <csr> <out> <user>  Client-Blatt (398 Tage), CN = user
  revoke <serial|cert.pem>      die Ledger-Zeile kippen, die CRL neu bauen (30 Tage)
  rotate                        den Zustand beiseite legen, frische Wurzel, die Schuld
```

Das Zustandsverzeichnis fährt `SSH3_CA_DIR`, sonst `~/.ssh3/ca`:

| Datei | Rolle |
|-------|-------|
| `ca.key` | der private Wurzelschlüssel (Ed25519, 0600) |
| `ca.pem` | das selbstsignierte Wurzelzertifikat — der Anker der Installation |
| `index` | das Ledger: `serial\|type\|subject\|notafter\|V/R` je Zeile |
| `crl.pem` | landet nach dem ersten revoke (atomar tmp+rename) |
| `dir.old.<epoch>` | das Rotate-Backup des ganzen Zustands |

### Der Serverzertifikat-Fluss

Der Server konsumiert die Kette direkt; die Clients pinnen die Wurzel
als gewöhnlichen Anker:

```bash
ssh3-ca init
ssh3-cert keygen srv.key
ssh3-cert csr srv.key srv.csr srv.example.lan "dns:srv.example.lan,ip:192.0.2.7"
ssh3-ca sign-server srv.csr srv-chain.pem

ssh3-server -cert srv-chain.pem -key srv.key ...        # die Daemon-Seite
# die Client-Seite — die Wurzel über den ca-bundle-Kanal:
SSH3_CA_BUNDLE=~/.ssh3/ca/ca.pem ssh3 -i id_ed25519 pilot@srv.example.lan
```

Die strenge X509-Verifikation gilt: der Wähl-Host muss zur SAN passen
(die `ip:`-Form für Literale), die Kette muss bis zum gepinnten Wurzel
reichen.

### Der Clientzertifikat-Fluss (mTLS)

Der Subjekt-CN des Client-Blatts nennt das Unix-Konto — das
Zertifikatsurteil des Servers mappt die Identität aus der SAN (ein
`spki:`-URI gewinnt, dann die erste E-Mail, dann der CN-Fallback) und
führt sie durch das Konto-Tor:

```bash
ssh3-cert keygen cli.key
ssh3-cert csr cli.key cli.csr placeholder ""     # der CN wird unten überschrieben
ssh3-ca sign-client cli.csr cli-chain.pem pilot

# der Daemon bewaffnet das mTLS-Urteil:
ssh3-server ... --client-cert-ca ~/.ssh3/ca/ca.pem --client-cert require
# der Client wählt mit dem Zertifikatspaar, keine Schlüssel-Auth fährt:
ssh3 --cert cli-chain.pem --key cli.key pilot@srv.example.lan
```

Die Politiken: `none` (Standard, kein CertificateRequest), `optional`
(eine vorgelegte Kette verifiziert, die Abwesenheit fällt in die
anderen Backends), `require` (ohne Zertifikat stirbt der Handshake).

### revoke, rotate

Der revoke nimmt einen Hex-Serial oder einen Pfad zum ausgestellten PEM;
die Ledger-Zeile kippt `V→R`, die CRL baut atomar neu (nextUpdate 30
Tage). Der doppelte revoke verweigert:

```bash
ssh3-ca revoke cli-chain.pem            # oder: ssh3-ca revoke 3f1a6f6e03425b47
openssl verify -crl_check -CAfile ca.pem -CRLfile crl.pem cli-chain.pem   # verweigert
```

Die CRL-Durchsetzung auf den Servern fährt den nächsten Inkrement in
beiden Implementierungen (der C-Kanon der Welle 19 trägt ebenfalls keine
CRL-Prüfung) — heute ist die CRL das externe Urteilsinstrument.

Der rotate legt den ganzen Zustand beiseite (`dir.old.<epoch>`) und
baut eine frische Wurzel. Keine Kreuzsignatur: die alten Zertifikate
validieren nur gegen den beiseite gelegten Wurzel, die gedruckte Zahl
ist die Nachausstellungsschuld:

```bash
ssh3-ca rotate          # "N cert(s) need the re-issuance"
```
