# Post-quantum crypto inventory

**Files scanned:** 6690 · **Quantum-vulnerable:** 254 · **CNSA 2.0 gaps:** 24 · **Legacy:** 4 · **Quantum-safe:** 161 · **PQC readiness:** 39%

**Quantum-vulnerable algorithms in use:** DSA, ECDH, ECDSA, EdDSA, RSA, X25519

## Migration priorities

| Algorithm | Category | Occurrences | Move to |
|---|---|---|---|
| ECDSA (signature) | Quantum-vulnerable | 149 | ML-DSA-87 (LMS/XMSS for firmware signing) |
| RSA (pke) | Quantum-vulnerable | 44 | ML-KEM-1024 for key establishment, ML-DSA-87 for signatures |
| RSA (signature) | Quantum-vulnerable | 42 | ML-DSA-87 (LMS/XMSS for firmware signing) |
| AES-128 (block-cipher) | CNSA 2.0 gap | 24 | AES-256 (AES-256-GCM) |
| EdDSA (signature) | Quantum-vulnerable | 12 | ML-DSA-87 (LMS/XMSS for firmware signing) |
| DSA (signature) | Quantum-vulnerable | 5 | ML-DSA-87 (LMS/XMSS for firmware signing) |
| DES (block-cipher) | Legacy / already weak | 3 | AES-256 (AES-256-GCM) |
| 3DES (block-cipher) | Legacy / already weak | 1 | AES-256 (AES-256-GCM) |
| ECDH (key-agree) | Quantum-vulnerable | 1 | ML-KEM-1024 (hybrid X25519MLKEM768 in TLS now) |
| X25519 (key-agree) | Quantum-vulnerable | 1 | ML-KEM-1024 (hybrid X25519MLKEM768 in TLS now) |

## Findings (282 occurrences in 108 files)

| Severity | Location | Algorithm | Evidence |
|---|---|---|---|
| high | `.github/actions/containerize/reject_chains/dv-g3b-aaa-emudhra.we-have-a-problem.com.pem:1` | ECDSA (+1 more in file) | `certificate CN=dv-g3b-aaa-emudhra.we-have-a-problem.com: ECDSA secp256r1, expires 2027-05-` |
| high | `.github/actions/containerize/reject_chains/dv-g3b-emudhra.we-have-a-problem.com.pem:1` | ECDSA (+2 more in file) | `certificate CN=dv-g3b-emudhra.we-have-a-problem.com: ECDSA secp256r1, expires 2027-05-03` |
| high | `.github/actions/containerize/reject_chains/dv-g3c-aaa-emudhra.we-have-a-problem.com.pem:1` | ECDSA (+1 more in file) | `certificate CN=dv-g3c-aaa-emudhra.we-have-a-problem.com: ECDSA secp256r1, expires 2027-05-` |
| high | `.github/actions/containerize/reject_chains/dv-g3c-emudhra.we-have-a-problem.com.pem:1` | ECDSA (+2 more in file) | `certificate CN=dv-g3c-emudhra.we-have-a-problem.com: ECDSA secp256r1, expires 2027-05-03` |
| high | `.github/actions/containerize/reject_chains/ev-g3b-aaa-emudhra.we-have-a-problem.com.pem:1` | ECDSA (+1 more in file) | `certificate CN=ev-g3b-aaa-emudhra.we-have-a-problem.com: ECDSA secp256r1, expires 2027-05-` |
| high | `.github/actions/containerize/reject_chains/ev-g3b-emudhra.we-have-a-problem.com.pem:1` | ECDSA (+2 more in file) | `certificate CN=ev-g3b-emudhra.we-have-a-problem.com: ECDSA secp256r1, expires 2027-05-03` |
| high | `.github/actions/containerize/reject_chains/ev-g3c-aaa-emudhra.we-have-a-problem.com.pem:1` | ECDSA (+1 more in file) | `certificate CN=ev-g3c-aaa-emudhra.we-have-a-problem.com: ECDSA secp256r1, expires 2027-05-` |
| high | `.github/actions/containerize/reject_chains/ev-g3c-emudhra.we-have-a-problem.com.pem:1` | ECDSA (+2 more in file) | `certificate CN=ev-g3c-emudhra.we-have-a-problem.com: ECDSA secp256r1, expires 2027-05-03` |
| high | `.github/actions/containerize/reject_chains/ov-g3b-aaa-emudhra.we-have-a-problem.com.pem:1` | ECDSA (+1 more in file) | `certificate CN=ov-g3b-aaa-emudhra.we-have-a-problem.com: ECDSA secp256r1, expires 2027-05-` |
| high | `.github/actions/containerize/reject_chains/ov-g3b-emudhra.we-have-a-problem.com.pem:1` | ECDSA (+2 more in file) | `certificate CN=ov-g3b-emudhra.we-have-a-problem.com: ECDSA secp256r1, expires 2027-05-03` |
| high | `.github/actions/containerize/reject_chains/ov-g3c-aaa-emudhra.we-have-a-problem.com.pem:1` | ECDSA (+1 more in file) | `certificate CN=ov-g3c-aaa-emudhra.we-have-a-problem.com: ECDSA secp256r1, expires 2027-05-` |
| high | `.github/actions/containerize/reject_chains/ov-g3c-emudhra.we-have-a-problem.com.pem:1` | ECDSA (+2 more in file) | `certificate CN=ov-g3c-emudhra.we-have-a-problem.com: ECDSA secp256r1, expires 2027-05-03` |
| high | `api/test-fixtures/keys/cert.pem:1` | RSA | `certificate CN=cert.example.com: RSA-2048, expires 2025-01-05` |
| high | `api/test-fixtures/keys/key.pem:1` | RSA | `RSA-2048 private key (secret committed to the repo?)` |
| high | `api/test-fixtures/keys/pkioutput:47` | RSA | `private_key     	-----BEGIN RSA PRIVATE KEY-----` |
| high | `api/test-fixtures/root/pkioutput:46` | RSA | `private_key     	-----BEGIN RSA PRIVATE KEY-----` |
| high | `api/test-fixtures/root/rootcacert.pem:1` | RSA | `certificate CN=example.com: RSA-2048, expires 2026-02-26` |
| high | `api/test-fixtures/root/rootcakey.pem:1` | RSA | `RSA-2048 private key (secret committed to the repo?)` |
| high | `api/test-fixtures/vault.crt:1` | RSA | `certificate 1.2.840.113549.1.9.1=vishal@hashicorp.com,CN=Vishal Nayak,OU=Vault,O=HashiCorp` |
| high | `builtin/logical/database/rollback.go:8` | RSA | `"crypto/rsa"` |
| high | `builtin/logical/pki/acme_jws.go:18` | RSA (+5 more in file) | `"RS256": true,` |
| high | `builtin/logical/pki/acme_jws.go:24` | ECDSA (+2 more in file) | `"ES256": true,` |
| high | `builtin/logical/pki/ca_util.go:9` | ECDSA | `"crypto/ecdsa"` |
| high | `builtin/logical/pki/ca_util.go:11` | RSA | `"crypto/rsa"` |
| high | `builtin/logical/pki/export_crypto.go:9` | ECDH | `"crypto/ecdh"` |
| high | `builtin/logical/pki/export_crypto.go:10` | ECDSA (+6 more in file) | `"crypto/ecdsa"` |
| high | `builtin/logical/pki/export_crypto.go:15` | RSA | `"crypto/rsa"` |
| high | `builtin/logical/pki/issuing/sign_cert.go:7` | ECDSA | `"crypto/ecdsa"` |
| high | `builtin/logical/pki/issuing/sign_cert.go:8` | EdDSA | `"crypto/ed25519"` |
| high | `builtin/logical/pki/issuing/sign_cert.go:10` | RSA | `"crypto/rsa"` |
| high | `builtin/logical/pki/issuing/signing_utils.go:8` | ECDSA (+3 more in file) | `"crypto/ecdsa"` |
| high | `builtin/logical/pki/issuing/signing_utils.go:9` | EdDSA | `"crypto/ed25519"` |
| high | `builtin/logical/pki/issuing/signing_utils.go:12` | RSA | `"crypto/rsa"` |
| high | `builtin/logical/pki/ocsp/ocsp.go:8` | ECDSA (+3 more in file) | `"crypto/ecdsa"` |
| high | `builtin/logical/pki/ocsp/ocsp.go:9` | EdDSA | `"crypto/ed25519"` |
| high | `builtin/logical/pki/ocsp/ocsp.go:13` | RSA | `"crypto/rsa"` |
| high | `builtin/logical/pki/path_revoke.go:9` | ECDSA | `"crypto/ecdsa"` |
| high | `builtin/logical/pki/path_revoke.go:10` | EdDSA | `"crypto/ed25519"` |
| high | `builtin/logical/pki/path_revoke.go:11` | RSA | `"crypto/rsa"` |
| high | `builtin/logical/pki/path_root.go:9` | ECDSA (+3 more in file) | `"crypto/ecdsa"` |
| high | `builtin/logical/pki/path_root.go:12` | RSA | `"crypto/rsa"` |
| high | `builtin/logical/pki/test_helpers.go:10` | ECDSA | `"crypto/ecdsa"` |
| high | `builtin/logical/pki/test_helpers.go:12` | RSA | `"crypto/rsa"` |
| high | `builtin/logical/ssh/path_config_ca.go:9` | ECDSA (+6 more in file) | `"crypto/ecdsa"` |
| high | `builtin/logical/ssh/path_config_ca.go:10` | EdDSA | `"crypto/ed25519"` |
| high | `builtin/logical/ssh/path_issue_sign.go:8` | DSA | `"crypto/dsa"` |
| high | `builtin/logical/ssh/path_issue_sign.go:9` | ECDSA | `"crypto/ecdsa"` |
| high | `builtin/logical/ssh/path_issue_sign.go:10` | EdDSA | `"crypto/ed25519"` |
| high | `builtin/logical/ssh/path_issue_sign.go:12` | RSA | `"crypto/rsa"` |
| high | `builtin/logical/transit/path_byok.go:8` | ECDSA (+3 more in file) | `"crypto/ecdsa"` |

_…and 98 more locations. See the CBOM or SARIF output._

## Already quantum-safe

- `builtin/logical/pki/export_crypto.go:13`: ML-KEM
- `builtin/logical/pki/export_crypto.go:32`: ML-KEM
- `builtin/logical/pki/export_crypto.go:33`: ML-KEM
- `builtin/logical/pki/export_crypto.go:41`: ML-KEM-768
- `builtin/logical/pki/export_crypto.go:45`: ML-KEM
- `builtin/logical/pki/export_crypto.go:46`: ML-KEM-768
- `builtin/logical/pki/export_crypto.go:49`: ML-KEM
- `builtin/logical/pki/export_crypto.go:55`: ML-KEM-1024
- `builtin/logical/pki/export_crypto.go:59`: ML-KEM
- `builtin/logical/pki/export_crypto.go:60`: ML-KEM-1024
- `builtin/logical/pki/export_crypto.go:63`: ML-KEM
- `builtin/logical/pki/export_crypto.go:170`: ML-KEM
- `builtin/logical/pki/export_crypto.go:185`: ML-KEM
- `builtin/logical/pki/export_crypto.go:201`: ML-KEM-768
- `builtin/logical/pki/export_crypto.go:225`: ML-KEM
- `builtin/logical/pki/export_crypto.go:307`: ML-KEM
- `builtin/logical/pki/export_crypto.go:311`: ML-KEM-768
- `builtin/logical/pki/export_crypto.go:314`: ML-KEM-768
- `builtin/logical/pki/export_crypto.go:323`: ML-KEM-768
- `builtin/logical/pki/export_crypto.go:329`: ML-KEM-1024

## Crypto libraries in dependencies

- `golang.org/x/crypto` in `api/auth/gcp/go.mod` (classical crypto library)
- `golang.org/x/crypto` in `command/base/go.mod` (classical crypto library)
- `golang.org/x/crypto` in `command/client/go.mod` (classical crypto library)
- `golang.org/x/crypto` in `go.mod` (classical crypto library)
- `github.com/cloudflare/circl` in `go.mod` (post-quantum capable)
- `golang.org/x/crypto` in `internalshared/go.mod` (classical crypto library)
- `github.com/cloudflare/circl` in `internalshared/go.mod` (post-quantum capable)
- `golang.org/x/crypto` in `sdk/go.mod` (classical crypto library)
- `golang.org/x/crypto` in `tools/pipeline/go.mod` (classical crypto library)

_Generated by [pqc-inventory](https://github.com/sushant-kadadi/pqc-inventory) 0.1.0. Recommendations follow NSA CNSA 2.0 (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384+)._
