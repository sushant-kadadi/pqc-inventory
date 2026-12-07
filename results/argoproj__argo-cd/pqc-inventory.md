# Post-quantum crypto inventory

**Files scanned:** 1640 · **Quantum-vulnerable:** 160 · **CNSA 2.0 gaps:** 1 · **Legacy:** 0 · **Quantum-safe:** 4 · **PQC readiness:** 2%

**Quantum-vulnerable algorithms in use:** DH, ECDH, ECDSA, EdDSA, RSA, X25519

## Migration priorities

| Algorithm | Category | Occurrences | Move to |
|---|---|---|---|
| RSA (signature) | Quantum-vulnerable | 56 | ML-DSA-87 (LMS/XMSS for firmware signing) |
| ECDSA (signature) | Quantum-vulnerable | 47 | ML-DSA-87 (LMS/XMSS for firmware signing) |
| EdDSA (signature) | Quantum-vulnerable | 42 | ML-DSA-87 (LMS/XMSS for firmware signing) |
| ECDH (key-agree) | Quantum-vulnerable | 6 | ML-KEM-1024 (hybrid X25519MLKEM768 in TLS now) |
| DH (key-agree) | Quantum-vulnerable | 5 | ML-KEM-1024 (hybrid X25519MLKEM768 in TLS now) |
| RSA (pke) | Quantum-vulnerable | 2 | ML-KEM-1024 for key establishment, ML-DSA-87 for signatures |
| X25519 (key-agree) | Quantum-vulnerable | 2 | ML-KEM-1024 (hybrid X25519MLKEM768 in TLS now) |
| AES-128 (block-cipher) | CNSA 2.0 gap | 1 | AES-256 (AES-256-GCM) |

## Findings (161 occurrences in 10 files)

| Severity | Location | Algorithm | Evidence |
|---|---|---|---|
| high | `util/tls/tls.go:5` | ECDSA (+4 more in file) | `"crypto/ecdsa"` |
| high | `util/tls/tls.go:8` | RSA | `"crypto/rsa"` |
| medium | `docs/operator-manual/argocd-ssh-known-hosts-cm.yaml:11` | ECDSA (+5 more in file) | `[altssh.bitbucket.org]:443 ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHA` |
| medium | `docs/operator-manual/argocd-ssh-known-hosts-cm.yaml:12` | EdDSA (+5 more in file) | `[altssh.bitbucket.org]:443 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIazEu89wgQZ4bqs3d63QSMzYVa` |
| medium | `docs/operator-manual/argocd-ssh-known-hosts-cm.yaml:13` | RSA (+7 more in file) | `[altssh.bitbucket.org]:443 ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDQeJzhupRu0u0cdegZIa8e86E` |
| medium | `hack/ssh_known_hosts:2` | ECDSA (+5 more in file) | `[altssh.bitbucket.org]:443 ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHA` |
| medium | `hack/ssh_known_hosts:3` | EdDSA (+5 more in file) | `[altssh.bitbucket.org]:443 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIazEu89wgQZ4bqs3d63QSMzYVa` |
| medium | `hack/ssh_known_hosts:4` | RSA (+7 more in file) | `[altssh.bitbucket.org]:443 ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDQeJzhupRu0u0cdegZIa8e86E` |
| medium | `manifests/base/config/argocd-ssh-known-hosts-cm.yaml:11` | ECDSA (+5 more in file) | `[altssh.bitbucket.org]:443 ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHA` |
| medium | `manifests/base/config/argocd-ssh-known-hosts-cm.yaml:12` | EdDSA (+5 more in file) | `[altssh.bitbucket.org]:443 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIazEu89wgQZ4bqs3d63QSMzYVa` |
| medium | `manifests/base/config/argocd-ssh-known-hosts-cm.yaml:13` | RSA (+7 more in file) | `[altssh.bitbucket.org]:443 ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDQeJzhupRu0u0cdegZIa8e86E` |
| medium | `manifests/ha/namespace-install-with-hydrator.yaml:1457` | ECDSA (+5 more in file) | `[altssh.bitbucket.org]:443 ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHA` |
| medium | `manifests/ha/namespace-install-with-hydrator.yaml:1458` | EdDSA (+5 more in file) | `[altssh.bitbucket.org]:443 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIazEu89wgQZ4bqs3d63QSMzYVa` |
| medium | `manifests/ha/namespace-install-with-hydrator.yaml:1459` | RSA (+7 more in file) | `[altssh.bitbucket.org]:443 ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDQeJzhupRu0u0cdegZIa8e86E` |
| medium | `manifests/ha/namespace-install.yaml:1448` | ECDSA (+5 more in file) | `[altssh.bitbucket.org]:443 ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHA` |
| medium | `manifests/ha/namespace-install.yaml:1449` | EdDSA (+5 more in file) | `[altssh.bitbucket.org]:443 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIazEu89wgQZ4bqs3d63QSMzYVa` |
| medium | `manifests/ha/namespace-install.yaml:1450` | RSA (+7 more in file) | `[altssh.bitbucket.org]:443 ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDQeJzhupRu0u0cdegZIa8e86E` |
| medium | `manifests/namespace-install-with-hydrator.yaml:576` | ECDSA (+5 more in file) | `[altssh.bitbucket.org]:443 ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHA` |
| medium | `manifests/namespace-install-with-hydrator.yaml:577` | EdDSA (+5 more in file) | `[altssh.bitbucket.org]:443 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIazEu89wgQZ4bqs3d63QSMzYVa` |
| medium | `manifests/namespace-install-with-hydrator.yaml:578` | RSA (+7 more in file) | `[altssh.bitbucket.org]:443 ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDQeJzhupRu0u0cdegZIa8e86E` |
| medium | `manifests/namespace-install.yaml:565` | ECDSA (+5 more in file) | `[altssh.bitbucket.org]:443 ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHA` |
| medium | `manifests/namespace-install.yaml:566` | EdDSA (+5 more in file) | `[altssh.bitbucket.org]:443 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIazEu89wgQZ4bqs3d63QSMzYVa` |
| medium | `manifests/namespace-install.yaml:567` | RSA (+7 more in file) | `[altssh.bitbucket.org]:443 ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDQeJzhupRu0u0cdegZIa8e86E` |
| medium | `pkg/apis/application/v1alpha1/repository_types.go:482` | RSA | `// CertSubType specifies the sub type of the cert, i.e. "ssh-rsa"` |
| medium | `util/git/ssh.go:15` | X25519 (+1 more in file) | `"curve25519-sha256",` |
| medium | `util/git/ssh.go:17` | ECDH (+5 more in file) | `"ecdh-sha2-nistp256",` |
| medium | `util/git/ssh.go:20` | DH (+4 more in file) | `"diffie-hellman-group-exchange-sha256",` |
| low | `util/git/ssh.go:40` | AES-128 | `"aes128-ctr",` |

## Already quantum-safe

- `docs/operator-manual/argocd-cm.yaml:77`: X25519MLKEM768
- `util/tls/tls.go:196`: SecP256r1MLKEM768
- `util/tls/tls.go:209`: ML-KEM
- `util/tls/tls.go:210`: X25519MLKEM768

## Crypto libraries in dependencies

- `golang.org/x/crypto` in `go.mod` (classical crypto library)
- `github.com/cloudflare/circl` in `go.mod` (post-quantum capable)
- `golang.org/x/crypto` in `hack/tools/go.mod` (classical crypto library)

_Generated by [pqc-inventory](https://github.com/sushant-kadadi/pqc-inventory) 0.1.0. Recommendations follow NSA CNSA 2.0 (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384+)._
