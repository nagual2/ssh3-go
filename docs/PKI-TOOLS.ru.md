# Гайд по PKI-инструментам (ssh3-cert, ssh3-ca)

Жизнь сертификатов вне постоянно работающих процессов: разовые операции
живут в утилите `ssh3-cert`, собственный центр сертификации инсталляции —
в `ssh3-ca`. Процессы потребляют готовые файлы, которые эти инструменты
готовят; кода установки в них нет, настройка планировщиков — шаг
владельца (канон C, волны 19/22).

## ssh3-cert — разовая PKI-утилита

```text
usage: ssh3-cert <command> [args]
  trust-update [--trust-update-url url]   скачать и атомарно положить trust-bundle
  ticket-key file                         ключ тикетов сессий (nginx-форма 80 байт)
  keygen out.key [rsa]                    приватный ключ (ed25519, либо rsa2048), 0600
  csr key.pem out.csr cn [san]            запрос сертификата, SAN: dns:/ip:/email:
```

### trust-update

Скачивает публичный trust-bundle (набор Mozilla, источник по умолчанию —
`https://curl.se/ca/cacert.pem`), валидирует каждый PEM-блок и атомарно
кладёт его в `~/.ssh3/trust-bundle.pem`:

```bash
ssh3-cert trust-update                      # источник по умолчанию
ssh3-cert trust-update --trust-update-url https://mirror.example.lan/ca.pem
```

Манифест рядом (`trust-bundle.pem.man`) хранит URL источника и sha256.
Любая неудача сохраняет прежний бандл. Планировщик зовёт раз в сутки:
выход `0` — свежий, `255` — удержан прежний. Systemd user service+timer
едут в упаковке, Windows-двойник — строка schtasks.

### ticket-key

Пресидирует ключ тикетов сервера, чтобы выпущенные тикеты пережили
первый рестарт демона (тёплый 0-RTT reconnect):

```bash
ssh3-cert ticket-key /etc/ssh3/ticket.key   # 80 байт: 16 name + 32 hmac + 32 aes
```

### keygen, csr

Пара для CA-потока: приватный ключ (ed25519 по умолчанию, `rsa2048` по
запросу, 0600) и запрос сертификата с опциональными SAN-формами:

```bash
ssh3-cert keygen srv.key
ssh3-cert keygen legacy.key rsa
ssh3-cert csr srv.key srv.csr srv.example.lan "dns:srv.example.lan,ip:192.0.2.7"
ssh3-cert csr cli.key cli.csr placeholder ""        # личность понесёт CN
```

SAN-формы едут в запрос как есть: `dns:` — имена, `ip:` — литералы,
`email:` — адреса, через запятую. Неизвестный префикс отказывает
команде — молчаливо потерянный SAN молчаливо сузил бы личность.

## ssh3-ca — собственный центр сертификации инсталляции

```text
usage: ssh3-ca <command> [args]
  init [dir]                    новое УЦ (корень Ed25519, 3650 дней)
  sign-server <csr> <out>       серверный лист (825 дней), SAN из CSR, цепь = лист+корень
  sign-client <csr> <out> <user>  клиентский лист (398 дней), CN = user
  revoke <serial|cert.pem>      перевернуть строку ledger, пересобрать CRL (30 дней)
  rotate                        старое состояние в сторону, новый корень, долг ре-выпуска
```

Каталог состояния — `SSH3_CA_DIR`, иначе `~/.ssh3/ca`:

| Файл | Роль |
|------|------|
| `ca.key` | приватный корневой ключ (Ed25519, 0600) |
| `ca.pem` | самоподписанный корень — якорь инсталляции |
| `index` | ledger: `serial\|type\|subject\|notafter\|V/R` по строке |
| `crl.pem` | появляется после первого revoke (атомарно tmp+rename) |
| `dir.old.<epoch>` | резервная копия состояния при rotate |

### Поток серверного сертификата

Сервер потребляет цепь напрямую; клиенты пинуют корень как обычный
якорь:

```bash
ssh3-ca init
ssh3-cert keygen srv.key
ssh3-cert csr srv.key srv.csr srv.example.lan "dns:srv.example.lan,ip:192.0.2.7"
ssh3-ca sign-server srv.csr srv-chain.pem

ssh3-server -cert srv-chain.pem -key srv.key ...        # сторона демона
# сторона клиента — корень через канал ca-bundle:
SSH3_CA_BUNDLE=~/.ssh3/ca/ca.pem ssh3 -i id_ed25519 pilot@srv.example.lan
```

Применяется строгая X509-верификация: хост диала обязан совпасть с SAN
(форма `ip:` для литеральных адресов), цепь обязана доходить до
запинованного корня.

### Поток клиентского сертификата (mTLS)

CN субъектa клиентского листа называет unix-аккаунт — серверный
сертификатный вердикт мапит личность из SAN (побеждает URI `spki:`,
затем первый email, затем фолбэк на CN) и проводит её через аккаунт-гейт:

```bash
ssh3-cert keygen cli.key
ssh3-cert csr cli.key cli.csr placeholder ""     # CN будет перезаписан ниже
ssh3-ca sign-client cli.csr cli-chain.pem pilot

# демон включает mTLS-вердикт:
ssh3-server ... --client-cert-ca ~/.ssh3/ca/ca.pem --client-cert require
# клиент диалит с парой сертификата, key-auth не едет:
ssh3 --cert cli-chain.pem --key cli.key pilot@srv.example.lan
```

Политики: `none` (по умолчанию, без CertificateRequest), `optional`
(предъявленная цепь верифицируется, отсутствие падает в остальные
бэкенды), `require` (без сертификата хендшейк умирает).

### revoke, rotate

Revoke принимает hex-serial или путь к выпущенному PEM; строка ledger
переворачивается `V→R`, CRL пересобирается атомарно (nextUpdate 30
дней). Повторный revoke отказывает:

```bash
ssh3-ca revoke cli-chain.pem            # или: ssh3-ca revoke 3f1a6f6e03425b47
openssl verify -crl_check -CAfile ca.pem -CRLfile crl.pem cli-chain.pem   # отказ
```

CRL-принуждение на серверах — следующий инкремент в обеих реализациях
(канон C волны 19 тоже не несёт CRL-проверки) — сегодня CRL — внешний
инструмент вердикта.

Rotate уводит всё состояние в сторону (`dir.old.<epoch>`) и строит новый
корень. Кросс-подписи нет: старые сертификаты валидны только против
отведённого корня, напечатанное число — долг ре-выпуска:

```bash
ssh3-ca rotate          # "N cert(s) need the re-issuance"
```
