# Post-quantum crypto inventory

**Files scanned:** 1742 · **Quantum-vulnerable:** 54 · **CNSA 2.0 gaps:** 0 · **Legacy:** 0 · **Quantum-safe:** 10 · **PQC readiness:** 16%

**Quantum-vulnerable algorithms in use:** ECDSA, EdDSA, RSA

## Migration priorities

| Algorithm | Category | Occurrences | Move to |
|---|---|---|---|
| RSA (pke) | Quantum-vulnerable | 25 | ML-KEM-1024 for key establishment, ML-DSA-87 for signatures |
| RSA (signature) | Quantum-vulnerable | 17 | ML-DSA-87 (LMS/XMSS for firmware signing) |
| ECDSA (signature) | Quantum-vulnerable | 10 | ML-DSA-87 (LMS/XMSS for firmware signing) |
| EdDSA (signature) | Quantum-vulnerable | 2 | ML-DSA-87 (LMS/XMSS for firmware signing) |

## Findings (54 occurrences in 48 files)

| Severity | Location | Algorithm | Evidence |
|---|---|---|---|
| high | `integration/fixtures/acme/ssl/pebble.minica.pem:1` | RSA | `certificate CN=minica root ca 24e2db: RSA-2048, expires 2117-12-06` |
| high | `integration/fixtures/acme/ssl/wildcard.crt:1` | RSA | `certificate OU=Traefik,CN=*.acme.wtf,L=Toulouse,ST=MP,C=FR: RSA-2048, expires 2027-06-21` |
| high | `integration/fixtures/acme/ssl/wildcard.key:1` | RSA | `RSA-2048 private key (secret committed to the repo?)` |
| high | `integration/fixtures/https/clientca/ca1.crt:1` | RSA | `certificate CN=ca1.example.com: RSA-2048, expires 2032-08-05` |
| high | `integration/fixtures/https/clientca/ca1.key:1` | RSA | `RSA-2048 private key (secret committed to the repo?)` |
| high | `integration/fixtures/https/clientca/ca1and2.crt:1` | RSA (+1 more in file) | `certificate CN=ca1.example.com: RSA-2048, expires 2032-08-05` |
| high | `integration/fixtures/https/clientca/ca2.crt:1` | RSA | `certificate CN=ca2.example.com: RSA-2048, expires 2032-08-05` |
| high | `integration/fixtures/https/clientca/ca2.key:1` | RSA | `RSA-2048 private key (secret committed to the repo?)` |
| high | `integration/fixtures/https/clientca/ca3.crt:1` | RSA | `certificate CN=ca3.example.com: RSA-2048, expires 2032-08-05` |
| high | `integration/fixtures/https/clientca/ca3.key:1` | RSA | `RSA-2048 private key (secret committed to the repo?)` |
| high | `integration/fixtures/https/clientca/client1.crt:1` | RSA | `certificate CN=clien1.example.com: RSA-2048, expires 2032-08-05` |
| high | `integration/fixtures/https/clientca/client1.key:1` | RSA | `RSA-2048 private key (secret committed to the repo?)` |
| high | `integration/fixtures/https/clientca/client2.crt:1` | RSA | `certificate CN=client2.example.com: RSA-2048, expires 2032-08-05` |
| high | `integration/fixtures/https/clientca/client2.key:1` | RSA | `RSA-2048 private key (secret committed to the repo?)` |
| high | `integration/fixtures/https/clientca/client3.crt:1` | RSA | `certificate CN=client3.example.com: RSA-2048, expires 2032-08-05` |
| high | `integration/fixtures/https/clientca/client3.key:1` | RSA | `RSA-2048 private key (secret committed to the repo?)` |
| high | `integration/fixtures/https/dynamic_https.toml:30` | RSA (+1 more in file) | `keyFile = """-----BEGIN RSA PRIVATE KEY-----` |
| high | `integration/fixtures/https/rootcas/local.crt:1` | RSA | `certificate O=Acme Co: RSA-2048, expires 2084-01-29` |
| high | `integration/fixtures/https/snitest.com.key:1` | RSA | `RSA-2048 private key (secret committed to the repo?)` |
| high | `integration/fixtures/https/snitest.org.key:1` | RSA | `RSA-2048 private key (secret committed to the repo?)` |
| high | `integration/fixtures/https/uppercase_wildcard.www.snitest.com.key:1` | RSA | `RSA-2048 private key (secret committed to the repo?)` |
| high | `integration/fixtures/https/wildcard.snitest.com.key:1` | RSA | `RSA-2048 private key (secret committed to the repo?)` |
| high | `integration/fixtures/https/wildcard.www.snitest.com.key:1` | RSA | `RSA-2048 private key (secret committed to the repo?)` |
| high | `integration/fixtures/https/www.snitest.com.key:1` | RSA | `RSA-2048 private key (secret committed to the repo?)` |
| high | `integration/fixtures/ocsp/ca.crt:1` | ECDSA | `certificate CN=Test CA: ECDSA secp256r1, expires 2035-04-22` |
| high | `integration/fixtures/ocsp/ca.key:1` | ECDSA | `ECDSA secp256r1 private key (secret committed to the repo?)` |
| high | `integration/fixtures/ocsp/default.crt:1` | ECDSA | `certificate CN=default.local: ECDSA secp256r1, expires 2026-04-24` |
| high | `integration/fixtures/ocsp/default.key:1` | ECDSA | `ECDSA secp256r1 private key (secret committed to the repo?)` |
| high | `integration/fixtures/ocsp/gencert.go:4` | ECDSA (+2 more in file) | `"crypto/ecdsa"` |
| high | `integration/fixtures/ocsp/server.crt:1` | ECDSA | `certificate CN=server.local: ECDSA secp256r1, expires 2026-04-24` |
| high | `integration/fixtures/ocsp/server.key:1` | ECDSA | `ECDSA secp256r1 private key (secret committed to the repo?)` |
| high | `integration/fixtures/tcp/whoami-a.crt:1` | RSA | `certificate CN=whoami-a.test: RSA-2048, expires 2020-02-25` |
| high | `integration/fixtures/tcp/whoami-a.key:1` | RSA | `RSA-2048 private key (secret committed to the repo?)` |
| high | `integration/fixtures/tcp/whoami-b.crt:1` | RSA | `certificate CN=whoami-b.test: RSA-2048, expires 2020-02-25` |
| high | `integration/fixtures/tcp/whoami-b.key:1` | RSA | `RSA-2048 private key (secret committed to the repo?)` |
| high | `integration/fixtures/tcp/whoami-c.crt:1` | RSA | `certificate CN=whoami-c.test,OU=containous,O=containous,L=cheese,ST=traefik,C=fr: RSA-2048` |
| high | `integration/fixtures/tcp/whoami-c.key:1` | RSA | `RSA-2048 private key (secret committed to the repo?)` |
| high | `integration/fixtures/tlsclientheaders/root.pem:1` | RSA | `certificate CN=root,OU=traefik,O=Traefik Labs,ST=France,C=FR: RSA-2048, expires 2031-01-06` |
| high | `integration/fixtures/tlsclientheaders/server.key:1` | RSA | `RSA-2048 private key (secret committed to the repo?)` |
| high | `integration/fixtures/tlsclientheaders/server.pem:1` | RSA | `certificate CN=server,OU=traefik,O=Traefik Labs,ST=France,C=FR: RSA-2048, expires 2031-01-` |
| high | `integration/resources/tls/consul.key:1` | RSA | `RSA-1024 private key (secret committed to the repo?)` |
| high | `integration/resources/tls/local.key:1` | RSA | `RSA-1024 private key (secret committed to the repo?)` |
| high | `pkg/api/certificate.go:4` | ECDSA | `"crypto/ecdsa"` |
| high | `pkg/api/certificate.go:5` | RSA | `"crypto/rsa"` |
| high | `pkg/provider/acme/account.go:7` | RSA | `"crypto/rsa"` |
| high | `pkg/tls/generate/generate.go:5` | RSA | `"crypto/rsa"` |
| high | `pkg/types/fixtures/cert.pem:1` | RSA | `certificate O=Acme Co: RSA-1024, expires 2084-01-29` |
| high | `pkg/types/fixtures/key.pem:1` | RSA | `RSA-1024 private key (secret committed to the repo?)` |
| high | `webui/src/utils/workers/scriptVerificationWorker.ts:42` | EdDSA (+1 more in file) | `name: 'Ed25519',` |

## Already quantum-safe

- `pkg/tls/certificate.go:46`: X25519MLKEM768
- `pkg/tls/certificate.go:47`: SecP256r1MLKEM768
- `pkg/tls/certificate.go:48`: X25519MLKEM768
- `pkg/tls/certificate.go:49`: X25519MLKEM768
- `pkg/tls/certificate.go:50`: SecP256r1MLKEM768
- `pkg/tls/certificate.go:51`: SecP256r1MLKEM768
- `pkg/tls/certificate.go:55`: ML-KEM-1024
- `pkg/tls/certificate.go:56`: ML-KEM-1024
- `pkg/tls/tlsmanager.go:112`: X25519MLKEM768
- `pkg/tls/tlsmanager.go:220`: X25519MLKEM768

## Crypto libraries in dependencies

- `golang.org/x/crypto` in `go.mod` (classical crypto library)

_Generated by [pqc-inventory](https://github.com/sushant-kadadi/pqc-inventory) 0.1.0. Recommendations follow NSA CNSA 2.0 (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384+)._
