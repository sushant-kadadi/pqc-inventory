# Post-quantum crypto inventory

**Files scanned:** 3883 · **Quantum-vulnerable:** 62 · **CNSA 2.0 gaps:** 13 · **Legacy:** 1 · **Quantum-safe:** 5 · **PQC readiness:** 8%

**Quantum-vulnerable algorithms in use:** ECDH, ECDSA, EdDSA, RSA

## Migration priorities

| Algorithm | Category | Occurrences | Move to |
|---|---|---|---|
| RSA (signature) | Quantum-vulnerable | 33 | ML-DSA-87 (LMS/XMSS for firmware signing) |
| RSA (pke) | Quantum-vulnerable | 15 | ML-KEM-1024 for key establishment, ML-DSA-87 for signatures |
| AES-128 (block-cipher) | CNSA 2.0 gap | 13 | AES-256 (AES-256-GCM) |
| ECDSA (signature) | Quantum-vulnerable | 12 | ML-DSA-87 (LMS/XMSS for firmware signing) |
| DES (block-cipher) | Legacy / already weak | 1 | AES-256 (AES-256-GCM) |
| ECDH (key-agree) | Quantum-vulnerable | 1 | ML-KEM-1024 (hybrid X25519MLKEM768 in TLS now) |
| EdDSA (signature) | Quantum-vulnerable | 1 | ML-DSA-87 (LMS/XMSS for firmware signing) |

## Findings (76 occurrences in 44 files)

| Severity | Location | Algorithm | Evidence |
|---|---|---|---|
| high | `pilot/cmd/pilot-agent/status/test-cert/cert.crt:1` | RSA | `certificate CN=test.com,O=Internet Widgits Pty Ltd,ST=Some-State,C=AU: RSA-2048, expires 2` |
| high | `pilot/cmd/pilot-agent/status/test-cert/cert.key:1` | RSA | `RSA-2048 private key (secret committed to the repo?)` |
| high | `pkg/testcerts/testcerts.go:64` | RSA (+1 more in file) | `var ServerKey = []byte(`-----BEGIN RSA PRIVATE KEY-----` |
| high | `samples/certs/ca-cert-alt-2.pem:1` | RSA | `certificate L=cluster2,CN=Intermediate CA,O=Istio: RSA-4096, expires 2033-12-08` |
| high | `samples/certs/ca-cert-alt.pem:1` | RSA | `certificate L=cluster1,CN=Intermediate CA,O=Istio: RSA-4096, expires 2033-12-08` |
| high | `samples/certs/ca-cert.pem:1` | RSA | `certificate CN=Istio CA,O=Istio,L=Sunnyvale,ST=California,C=US: RSA-2048, expires 2117-12-` |
| high | `samples/certs/ca-key-alt-2.pem:1` | RSA | `RSA-4096 private key (secret committed to the repo?)` |
| high | `samples/certs/ca-key-alt.pem:1` | RSA | `RSA-4096 private key (secret committed to the repo?)` |
| high | `samples/certs/ca-key.pem:1` | RSA | `RSA-2048 private key (secret committed to the repo?)` |
| high | `samples/certs/cert-chain-alt-2.pem:1` | RSA (+1 more in file) | `certificate L=cluster2,CN=Intermediate CA,O=Istio: RSA-4096, expires 2033-12-08` |
| high | `samples/certs/cert-chain-alt.pem:1` | RSA (+1 more in file) | `certificate L=cluster1,CN=Intermediate CA,O=Istio: RSA-4096, expires 2033-12-08` |
| high | `samples/certs/cert-chain.pem:1` | RSA | `certificate CN=Istio CA,O=Istio,L=Sunnyvale,ST=California,C=US: RSA-2048, expires 2117-12-` |
| high | `samples/certs/leaf-workload-bar-cert.pem:1` | RSA | `certificate : RSA-2048, expires 2033-01-30` |
| high | `samples/certs/leaf-workload-foo-cert.pem:1` | RSA | `certificate : RSA-2048, expires 2033-01-30` |
| high | `samples/certs/root-cert-alt.pem:1` | RSA | `certificate CN=Root CA,O=Istio: RSA-4096, expires 2033-12-08` |
| high | `samples/certs/root-cert-combined-2.pem:1` | RSA (+2 more in file) | `certificate 1.2.840.113549.1.9.1=testrootca@istio.io,CN=Root CA,OU=Test,O=Istio,L=Sunnyval` |
| high | `samples/certs/root-cert-combined.pem:1` | RSA (+1 more in file) | `certificate 1.2.840.113549.1.9.1=testrootca@istio.io,CN=Root CA,OU=Test,O=Istio,L=Sunnyval` |
| high | `samples/certs/root-cert.pem:1` | RSA | `certificate 1.2.840.113549.1.9.1=testrootca@istio.io,CN=Root CA,OU=Test,O=Istio,L=Sunnyval` |
| high | `samples/certs/workload-bar-cert.pem:1` | RSA (+1 more in file) | `certificate : RSA-2048, expires 2033-01-30` |
| high | `samples/certs/workload-bar-key.pem:1` | RSA | `RSA-2048 private key (secret committed to the repo?)` |
| high | `samples/certs/workload-bar-root-certs.pem:1` | RSA (+1 more in file) | `certificate CN=Istio CA,O=Istio,L=Sunnyvale,ST=California,C=US: RSA-2048, expires 2117-12-` |
| high | `samples/certs/workload-foo-cert.pem:1` | RSA (+1 more in file) | `certificate : RSA-2048, expires 2033-01-30` |
| high | `samples/certs/workload-foo-key.pem:1` | RSA | `RSA-2048 private key (secret committed to the repo?)` |
| high | `samples/certs/workload-foo-root-certs.pem:1` | RSA (+1 more in file) | `certificate CN=Istio CA,O=Istio,L=Sunnyvale,ST=California,C=US: RSA-2048, expires 2117-12-` |
| high | `security/pkg/k8s/chiron/test-data/example-ca-cert.pem:1` | RSA | `certificate CN=Istio CA,O=Istio,L=Sunnyvale,ST=California,C=US: RSA-2048, expires 2117-12-` |
| high | `security/pkg/k8s/chiron/test-data/example-ca-cert2.pem:1` | RSA | `certificate L=cluster1,CN=Intermediate CA,O=Istio: RSA-4096, expires 2033-12-08` |
| high | `security/pkg/k8s/tokenreview/k8sauthn.go:68` | RSA | `// {"alg":"RS256","typ":"JWT"}` |
| high | `security/pkg/pki/util/crypto.go:20` | ECDSA (+2 more in file) | `"crypto/ecdsa"` |
| high | `security/pkg/pki/util/crypto.go:22` | RSA | `"crypto/rsa"` |
| high | `security/pkg/pki/util/generate_cert.go:23` | ECDSA (+2 more in file) | `"crypto/ecdsa"` |
| high | `security/pkg/pki/util/generate_cert.go:24` | EdDSA | `"crypto/ed25519"` |
| high | `security/pkg/pki/util/generate_cert.go:27` | RSA | `"crypto/rsa"` |
| high | `security/pkg/pki/util/generate_csr.go:23` | ECDSA (+2 more in file) | `"crypto/ecdsa"` |
| high | `security/pkg/pki/util/generate_csr.go:26` | RSA | `"crypto/rsa"` |
| high | `security/pkg/pki/util/keycertbundle.go:23` | ECDSA | `"crypto/ecdsa"` |
| high | `security/pkg/pki/util/keycertbundle.go:24` | RSA | `"crypto/rsa"` |
| high | `security/pkg/pki/util/verify_cert.go:18` | ECDSA | `"crypto/ecdsa"` |
| high | `security/pkg/pki/util/verify_cert.go:19` | RSA | `"crypto/rsa"` |
| high | `security/samples/plugin_ca_certs/ca-cert.pem:1` | RSA | `certificate CN=Istio CA,O=Istio,L=Sunnyvale,ST=California,C=US: RSA-2048, expires 2117-12-` |
| high | `security/samples/plugin_ca_certs/ca-key.pem:1` | RSA | `RSA-2048 private key (secret committed to the repo?)` |
| high | `security/samples/plugin_ca_certs/cert-chain.pem:1` | RSA | `certificate CN=Istio CA,O=Istio,L=Sunnyvale,ST=California,C=US: RSA-2048, expires 2117-12-` |
| high | `security/samples/plugin_ca_certs/root-cert.pem:1` | RSA | `certificate 1.2.840.113549.1.9.1=testrootca@istio.io,CN=Root CA,OU=Test,O=Istio,L=Sunnyval` |
| high | `security/tools/jwt/samples/gen-jwt.py:89` | RSA | `token = jwt.JWT(header={"alg": "RS256", "typ": "JWT", "kid": key.key_id},` |
| high | `security/tools/jwt/samples/key.pem:1` | RSA | `RSA-2048 private key (secret committed to the repo?)` |
| medium | `releasenotes/notes/fips.yaml:15` | ECDH | `curves to `P-256`. These restrictions apply on the following data paths:` |
| medium | `security/pkg/pki/ca/ca.go:403` | ECDSA | `case elliptic.P384():` |
| low | `pilot/pkg/security/authn/utils/utils.go:33` | AES-128 (+2 more in file) | `"ECDHE-ECDSA-AES128-GCM-SHA256",` |
| low | `pkg/config/security/security.go:335` | AES-128 (+5 more in file) | `"ECDHE-ECDSA-AES128-GCM-SHA256",` |
| low | `pkg/config/security/security.go:349` | DES | `"DES-CBC3-SHA",` |
| low | `pkg/envoy/proxy.go:217` | AES-128 | `"GRPC_SSL_CIPHER_SUITES=ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-EC` |

_…and 2 more locations. See the CBOM or SARIF output._

## Already quantum-safe

- `pkg/config/security/security.go:362`: X25519MLKEM768
- `pkg/features/security.go:49`: X25519MLKEM768
- `pkg/model/fips.go:80`: X25519MLKEM768
- `pkg/model/fips.go:132`: X25519MLKEM768
- `releasenotes/notes/pqc.yaml:11`: X25519MLKEM768

## Crypto libraries in dependencies

- `golang.org/x/crypto` in `go.mod` (classical crypto library)

_Generated by [pqc-inventory](https://github.com/sushant-kadadi/pqc-inventory) 0.1.0. Recommendations follow NSA CNSA 2.0 (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384+)._
