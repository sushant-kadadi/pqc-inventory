# Post-quantum readiness snapshot of popular open-source projects

_Scanned 2026-12-07 with [pqc-inventory](https://github.com/sushant-kadadi/pqc-inventory) (default branch, tests excluded)._

**How to read this.** This shows where post-quantum cryptography already appears in each project's source and where classical public-key crypto (RSA, ECDSA, ECDH, EdDSA) is still referenced. It is a snapshot of the ecosystem's progress, not a security ranking: TLS and SSH implementations must reference classical algorithms to stay compatible, and seeing them is expected even in projects that lead on post-quantum support.

| Project | Status | Post-quantum algorithms seen (files) | Classical public-key refs (files) | Classical algorithms | Report |
|---|---|---|---|---|---|
| [open-quantum-safe/liboqs](https://github.com/open-quantum-safe/liboqs) | 🟢 PQC in progress | Dilithium (pre-standard ML-DSA), Falcon (FN-DSA), Kyber (pre-standard ML-KEM), LMS +11 (749) | 0 (0) | none | [details](open-quantum-safe__liboqs/pqc-inventory.md) |
| [cloudflare/circl](https://github.com/cloudflare/circl) | 🟢 PQC in progress | Dilithium (pre-standard ML-DSA), Kyber (pre-standard ML-KEM), ML-DSA, ML-DSA-44 +9 (64) | 21 (18) | ECDH, ECDSA, EdDSA, RSA | [details](cloudflare__circl/pqc-inventory.md) |
| [kubernetes/kubernetes](https://github.com/kubernetes/kubernetes) | 🟢 PQC in progress | ML-DSA, ML-DSA-44, ML-DSA-65, ML-DSA-87 (42) | 58 (20) | ECDSA, EdDSA, RSA | [details](kubernetes__kubernetes/pqc-inventory.md) |
| [cert-manager/cert-manager](https://github.com/cert-manager/cert-manager) | 🟢 PQC in progress | ML-DSA, ML-DSA-44, ML-DSA-65, ML-DSA-87 (30) | 22 (7) | ECDSA, EdDSA, RSA | [details](cert-manager__cert-manager/pqc-inventory.md) |
| [openssh/openssh-portable](https://github.com/openssh/openssh-portable) | 🟢 PQC in progress | Kyber (pre-standard ML-KEM), ML-DSA, ML-DSA-44, ML-DSA-65 +6 (23) | 220 (52) | DH, ECDH, ECDSA, EdDSA, RSA, X25519 | [details](openssh__openssh-portable/pqc-inventory.md) |
| [hashicorp/vault](https://github.com/hashicorp/vault) | 🟢 PQC in progress | ML-DSA, ML-DSA-44, ML-DSA-65, ML-DSA-87 +5 (22) | 254 (106) | DSA, ECDH, ECDSA, EdDSA, RSA, X25519 | [details](hashicorp__vault/pqc-inventory.md) |
| [keycloak/keycloak](https://github.com/keycloak/keycloak) | 🟢 PQC in progress | ML-DSA, ML-DSA-44, ML-DSA-65, ML-DSA-87 +1 (10) | 59 (42) | ECDH, ECDSA, EdDSA, RSA | [details](keycloak__keycloak/pqc-inventory.md) |
| [envoyproxy/envoy](https://github.com/envoyproxy/envoy) | 🟢 PQC in progress | Kyber (pre-standard ML-KEM), ML-KEM, X25519MLKEM768 (7) | 96 (27) | ECDSA, EdDSA, RSA, X25519 | [details](envoyproxy__envoy/pqc-inventory.md) |
| [istio/istio](https://github.com/istio/istio) | 🟢 PQC in progress | X25519MLKEM768 (4) | 62 (40) | ECDH, ECDSA, EdDSA, RSA | [details](istio__istio/pqc-inventory.md) |
| [go-gitea/gitea](https://github.com/go-gitea/gitea) | 🟢 PQC in progress | ML-DSA-44, ML-KEM-1024, SecP256r1MLKEM768, X25519MLKEM768 (2) | 46 (13) | ECDH, ECDSA, EdDSA, RSA | [details](go-gitea__gitea/pqc-inventory.md) |
| [argoproj/argo-cd](https://github.com/argoproj/argo-cd) | 🟢 PQC in progress | ML-KEM, SecP256r1MLKEM768, X25519MLKEM768 (2) | 160 (10) | DH, ECDH, ECDSA, EdDSA, RSA, X25519 | [details](argoproj__argo-cd/pqc-inventory.md) |
| [traefik/traefik](https://github.com/traefik/traefik) | 🟢 PQC in progress | ML-KEM-1024, SecP256r1MLKEM768, X25519MLKEM768 (2) | 54 (48) | ECDSA, EdDSA, RSA | [details](traefik__traefik/pqc-inventory.md) |
| [curl/curl](https://github.com/curl/curl) | 🟢 PQC in progress | X25519MLKEM768, mlkem768x25519-sha256 (2) | 8 (3) | DH, ECDSA, EdDSA, RSA | [details](curl__curl/pqc-inventory.md) |
| [caddyserver/caddy](https://github.com/caddyserver/caddy) | 🟢 PQC in progress | X25519MLKEM768 (1) | 12 (8) | ECDSA, EdDSA, RSA | [details](caddyserver__caddy/pqc-inventory.md) |
| [minio/minio](https://github.com/minio/minio) | 🟢 PQC in progress | X25519MLKEM768 (1) | 23 (7) | DH, ECDH, ECDSA, EdDSA, RSA, X25519 | [details](minio__minio/pqc-inventory.md) |
| [apache/httpd](https://github.com/apache/httpd) | ⚪ Not started | none | 17 (5) | DH, ECDSA, RSA, X25519, X448 | [details](apache__httpd/pqc-inventory.md) |
| [django/django](https://github.com/django/django) | – No public-key crypto found | none | 0 (0) | none | [details](django__django/pqc-inventory.md) |
| [grafana/grafana](https://github.com/grafana/grafana) | ⚪ Not started | none | 86 (14) | ECDSA, RSA | [details](grafana__grafana/pqc-inventory.md) |
| [nginx/nginx](https://github.com/nginx/nginx) | ⚪ Not started | none | 6 (2) | ECDSA, RSA | [details](nginx__nginx/pqc-inventory.md) |
| [prometheus/prometheus](https://github.com/prometheus/prometheus) | – No public-key crypto found | none | 0 (0) | none | [details](prometheus__prometheus/pqc-inventory.md) |
| [sigstore/cosign](https://github.com/sigstore/cosign) | ⚪ Not started | none | 23 (10) | ECDSA, EdDSA, RSA, X25519 | [details](sigstore__cosign/pqc-inventory.md) |

**15 of 19 projects** that use public-key crypto already reference post-quantum algorithms.

Detection is pattern-based. If something looks wrong, please [open an issue](https://github.com/sushant-kadadi/pqc-inventory/issues).
