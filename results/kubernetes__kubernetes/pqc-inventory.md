# Post-quantum crypto inventory

**Files scanned:** 10422 · **Quantum-vulnerable:** 58 · **CNSA 2.0 gaps:** 2 · **Legacy:** 3 · **Quantum-safe:** 166 · **PQC readiness:** 74%

**Quantum-vulnerable algorithms in use:** ECDSA, EdDSA, RSA

## Migration priorities

| Algorithm | Category | Occurrences | Move to |
|---|---|---|---|
| ECDSA (signature) | Quantum-vulnerable | 32 | ML-DSA-87 (LMS/XMSS for firmware signing) |
| RSA (pke) | Quantum-vulnerable | 20 | ML-KEM-1024 for key establishment, ML-DSA-87 for signatures |
| RSA (signature) | Quantum-vulnerable | 4 | ML-DSA-87 (LMS/XMSS for firmware signing) |
| RC4 (block-cipher) | Legacy / already weak | 3 | AES-256 (AES-256-GCM) |
| AES-128 (block-cipher) | CNSA 2.0 gap | 2 | AES-256 (AES-256-GCM) |
| EdDSA (signature) | Quantum-vulnerable | 2 | ML-DSA-87 (LMS/XMSS for firmware signing) |

## Findings (63 occurrences in 24 files)

| Severity | Location | Algorithm | Evidence |
|---|---|---|---|
| high | `cmd/kube-apiserver/app/testing/testserver.go:21` | ECDSA (+2 more in file) | `"crypto/ecdsa"` |
| high | `cmd/kube-apiserver/app/testing/testserver.go:24` | RSA | `"crypto/rsa"` |
| high | `cmd/kubeadm/app/util/certs/testing/testing.go:22` | RSA | `"crypto/rsa"` |
| high | `cmd/kubeadm/app/util/pkiutil/pki_helpers.go:22` | ECDSA (+2 more in file) | `"crypto/ecdsa"` |
| high | `cmd/kubeadm/app/util/pkiutil/pki_helpers.go:26` | RSA | `"crypto/rsa"` |
| high | `pkg/apis/certificates/validation/validation.go:22` | ECDSA (+2 more in file) | `"crypto/ecdsa"` |
| high | `pkg/apis/certificates/validation/validation.go:23` | EdDSA | `"crypto/ed25519"` |
| high | `pkg/apis/certificates/validation/validation.go:26` | RSA | `"crypto/rsa"` |
| high | `pkg/controller/certificates/podcertssigner/podcertssigner.go:22` | RSA | `"crypto/rsa"` |
| high | `pkg/controlplane/apiserver/samples/generic/server/testing/testserver.go:59` | ECDSA | `const ecdsaPrivateKey = `-----BEGIN EC PRIVATE KEY-----` |
| high | `pkg/kubeapiserver/options/authentication.go:206` | RSA | `SigningAlgs:   []string{"RS256"},` |
| high | `pkg/kubelet/certificate/bootstrap/bootstrap.go:22` | RSA | `"crypto/rsa"` |
| high | `pkg/kubelet/certificate/keyalgorithm/keyalgorithm.go:21` | ECDSA (+2 more in file) | `"crypto/ecdsa"` |
| high | `pkg/kubelet/certificate/keyalgorithm/keyalgorithm.go:25` | RSA | `"crypto/rsa"` |
| high | `pkg/kubelet/podcertificate/podcertificatemanager.go:23` | ECDSA (+3 more in file) | `"crypto/ecdsa"` |
| high | `pkg/kubelet/podcertificate/podcertificatemanager.go:24` | EdDSA | `"crypto/ed25519"` |
| high | `pkg/kubelet/podcertificate/podcertificatemanager.go:28` | RSA | `"crypto/rsa"` |
| high | `pkg/serviceaccount/externaljwt/plugin/plugin.go:186` | RSA | `case "RS256", "ES256", "ES384", "ES512":` |
| high | `pkg/serviceaccount/externaljwt/plugin/testing/v1/externalsigner_mock.go:22` | ECDSA (+2 more in file) | `"crypto/ecdsa"` |
| high | `pkg/serviceaccount/externaljwt/plugin/testing/v1/externalsigner_mock.go:25` | RSA | `"crypto/rsa"` |
| high | `pkg/serviceaccount/externaljwt/plugin/testing/v1/externalsigner_mock.go:239` | RSA (+1 more in file) | `m.SigningAlg = "RS256"` |
| high | `pkg/serviceaccount/jwt.go:22` | ECDSA (+3 more in file) | `"crypto/ecdsa"` |
| high | `pkg/serviceaccount/jwt.go:25` | RSA | `"crypto/rsa"` |
| high | `pkg/serviceaccount/openidmetadata.go:22` | ECDSA (+3 more in file) | `"crypto/ecdsa"` |
| high | `pkg/serviceaccount/openidmetadata.go:25` | RSA | `"crypto/rsa"` |
| high | `staging/src/k8s.io/apiserver/pkg/admission/plugin/webhook/testcerts/certs.go:22` | RSA (+3 more in file) | `var CAKey = []byte(`-----BEGIN RSA PRIVATE KEY-----` |
| high | `staging/src/k8s.io/apiserver/pkg/storage/etcd3/testing/testingcert/certificates.go:91` | RSA | `-----BEGIN RSA PRIVATE KEY-----` |
| high | `staging/src/k8s.io/client-go/util/cert/cert.go:23` | RSA | `"crypto/rsa"` |
| high | `staging/src/k8s.io/client-go/util/cert/csr.go:21` | RSA | `"crypto/rsa"` |
| high | `staging/src/k8s.io/client-go/util/certificate/certificate_manager.go:22` | ECDSA (+1 more in file) | `"crypto/ecdsa"` |
| high | `staging/src/k8s.io/client-go/util/certificate/certificate_manager.go:25` | RSA | `"crypto/rsa"` |
| high | `staging/src/k8s.io/client-go/util/keyutil/key.go:22` | ECDSA (+1 more in file) | `"crypto/ecdsa"` |
| high | `staging/src/k8s.io/client-go/util/keyutil/key.go:26` | RSA | `"crypto/rsa"` |
| low | `cmd/kubeadm/app/util/crypto/crypto.go:37` | AES-128 (+1 more in file) | `// The key must be an AES key, either 16, 24, or 32 bytes to select AES-128, AES-192, or A` |
| low | `staging/src/k8s.io/apiserver/pkg/server/secure_serving.go:49` | RC4 | `// Can't use TLSv1.1 because of RC4 cipher usage` |
| low | `staging/src/k8s.io/client-go/transport/transport.go:94` | RC4 | `// Can't use TLSv1.1 because of RC4 cipher usage` |
| low | `staging/src/k8s.io/component-base/cli/flag/ciphersuites_flag.go:145` | RC4 | `// Can't use TLSv1.1 because of RC4 cipher usage` |

## Already quantum-safe

- `api/openapi-spec/v3/apis__apps__v1_openapi.json:3565`: ML-DSA-44
- `api/openapi-spec/v3/apis__batch__v1_openapi.json:2780`: ML-DSA-44
- `api/openapi-spec/v3/apis__certificates.k8s.io__v1_openapi.json:179`: ML-DSA
- `api/openapi-spec/v3/apis__certificates.k8s.io__v1_openapi.json:456`: ML-DSA-44
- `cmd/kube-controller-manager/app/options/csrsigningcontroller.go:39`: ML-DSA
- `cmd/kube-controller-manager/app/options/csrsigningcontroller.go:41`: ML-DSA
- `cmd/kube-controller-manager/app/options/csrsigningcontroller.go:43`: ML-DSA
- `cmd/kube-controller-manager/app/options/csrsigningcontroller.go:45`: ML-DSA
- `cmd/kube-controller-manager/app/options/csrsigningcontroller.go:47`: ML-DSA
- `cmd/kubeadm/app/apis/kubeadm/types.go:747`: ML-DSA-44
- `cmd/kubeadm/app/apis/kubeadm/types.go:748`: ML-DSA-44
- `cmd/kubeadm/app/apis/kubeadm/types.go:749`: ML-DSA-65
- `cmd/kubeadm/app/apis/kubeadm/types.go:750`: ML-DSA-65
- `cmd/kubeadm/app/apis/kubeadm/types.go:751`: ML-DSA-87
- `cmd/kubeadm/app/apis/kubeadm/types.go:752`: ML-DSA-87
- `cmd/kubeadm/app/apis/kubeadm/v1/types.go:609`: ML-DSA-44
- `cmd/kubeadm/app/apis/kubeadm/v1/types.go:610`: ML-DSA-44
- `cmd/kubeadm/app/apis/kubeadm/v1/types.go:611`: ML-DSA-65
- `cmd/kubeadm/app/apis/kubeadm/v1/types.go:612`: ML-DSA-65
- `cmd/kubeadm/app/apis/kubeadm/v1/types.go:613`: ML-DSA-87

## Crypto libraries in dependencies

- `golang.org/x/crypto` in `go.mod` (classical crypto library)
- `golang.org/x/crypto` in `staging/src/k8s.io/apiextensions-apiserver/go.mod` (classical crypto library)
- `golang.org/x/crypto` in `staging/src/k8s.io/apiserver/go.mod` (classical crypto library)
- `golang.org/x/crypto` in `staging/src/k8s.io/cloud-provider/go.mod` (classical crypto library)
- `golang.org/x/crypto` in `staging/src/k8s.io/controller-manager/go.mod` (classical crypto library)
- `golang.org/x/crypto` in `staging/src/k8s.io/kube-aggregator/go.mod` (classical crypto library)
- `golang.org/x/crypto` in `staging/src/k8s.io/pod-security-admission/go.mod` (classical crypto library)
- `golang.org/x/crypto` in `staging/src/k8s.io/sample-apiserver/go.mod` (classical crypto library)

_Generated by [pqc-inventory](https://github.com/sushant-kadadi/pqc-inventory) 0.1.0. Recommendations follow NSA CNSA 2.0 (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384+)._
