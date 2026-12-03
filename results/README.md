# Post-quantum readiness snapshot of popular open-source projects

_Scanned 2026-12-03 with [pqc-inventory](https://github.com/sushant-kadadi/pqc-inventory) (default branch, tests excluded)._

**How to read this.** *PQC readiness* is the share of public-key crypto references that are already post-quantum (ML-KEM, ML-DSA, hybrids). It reflects what's visible in source, not how secure a project is: protocol implementations like SSH or TLS servers naturally reference classical algorithms because they must support them, and many are actively adding post-quantum options. Treat this as a snapshot of where the ecosystem is, not a ranking of quality.

| Project | PQC readiness | Post-quantum algorithms seen | Quantum-vulnerable refs (files) | Classical algorithms | Report |
|---|---|---|---|---|---|
| [open-quantum-safe/liboqs](https://github.com/open-quantum-safe/liboqs) | 100% | DILITHIUM, Falcon-1024, Falcon-512, KYBER | 0 (0) | none | [details](open-quantum-safe__liboqs/pqc-inventory.md) |
| [cloudflare/circl](https://github.com/cloudflare/circl) | 93% | DILITHIUM, DILITHIUM2, DILITHIUM3, DILITHIUM5 | 21 (18) | ECDH, ECDSA, EdDSA, RSA | [details](cloudflare__circl/pqc-inventory.md) |
| [cert-manager/cert-manager](https://github.com/cert-manager/cert-manager) | 87% | ML-DSA, ML-DSA-44, ML-DSA-65, ML-DSA-87 | 22 (7) | ECDSA, EdDSA, RSA | [details](cert-manager__cert-manager/pqc-inventory.md) |
| [kubernetes/kubernetes](https://github.com/kubernetes/kubernetes) | 74% | ML-DSA, ML-DSA-44, ML-DSA-65, ML-DSA-87 | 58 (20) | ECDSA, EdDSA, RSA | [details](kubernetes__kubernetes/pqc-inventory.md) |
| [hashicorp/vault](https://github.com/hashicorp/vault) | 39% | ML-DSA, ML-KEM, ML-KEM-1024, ML-KEM-768 | 254 (106) | DSA, ECDH, ECDSA, EdDSA, RSA, X25519 | [details](hashicorp__vault/pqc-inventory.md) |
| [openssh/openssh-portable](https://github.com/openssh/openssh-portable) | 36% | KYBER, ML-DSA, ML-DSA-44, ML-DSA-65 | 203 (51) | , DH, ECDH, ECDSA, EdDSA, RSA | [details](openssh__openssh-portable/pqc-inventory.md) |
| [keycloak/keycloak](https://github.com/keycloak/keycloak) | 31% | ML-DSA, MLDSA, ML_DSA_44, ML_DSA_65 | 59 (42) | ECDH, ECDSA, EdDSA, RSA | [details](keycloak__keycloak/pqc-inventory.md) |
| [curl/curl](https://github.com/curl/curl) | 20% | X25519MLKEM768, mlkem768x25519-sha256 | 8 (3) | , ECDSA, EdDSA, RSA | [details](curl__curl/pqc-inventory.md) |
| [caddyserver/caddy](https://github.com/caddyserver/caddy) | 14% | X25519MLKEM768 | 12 (8) | ECDSA, EdDSA, RSA | [details](caddyserver__caddy/pqc-inventory.md) |
| [envoyproxy/envoy](https://github.com/envoyproxy/envoy) | 10% | KYBER, ML-KEM, X25519MLKEM768 | 96 (27) | , ECDSA, EdDSA, RSA | [details](envoyproxy__envoy/pqc-inventory.md) |
| [istio/istio](https://github.com/istio/istio) | 8% | X25519MLKEM768 | 62 (40) | ECDH, ECDSA, EdDSA, RSA | [details](istio__istio/pqc-inventory.md) |
| [traefik/traefik](https://github.com/traefik/traefik) | 7% | SECP256R1MLKEM768, X25519MLKEM768 | 54 (48) | ECDSA, EdDSA, RSA | [details](traefik__traefik/pqc-inventory.md) |
| [go-gitea/gitea](https://github.com/go-gitea/gitea) | 6% | MLKEM1024, SECP256R1MLKEM768, X25519MLKEM768 | 46 (13) | ECDH, ECDSA, EdDSA, RSA | [details](go-gitea__gitea/pqc-inventory.md) |
| [minio/minio](https://github.com/minio/minio) | 4% | X25519MLKEM768 | 23 (7) | DH, ECDH, ECDSA, EdDSA, RSA, X25519 | [details](minio__minio/pqc-inventory.md) |
| [argoproj/argo-cd](https://github.com/argoproj/argo-cd) | 2% | ML-KEM, SECP256R1MLKEM768, X25519MLKEM768 | 160 (10) | DH, ECDH, ECDSA, EdDSA, RSA, X25519 | [details](argoproj__argo-cd/pqc-inventory.md) |
| [django/django](https://github.com/django/django) | n/a | none | 0 (0) | none | [details](django__django/pqc-inventory.md) |
| [prometheus/prometheus](https://github.com/prometheus/prometheus) | n/a | none | 0 (0) | none | [details](prometheus__prometheus/pqc-inventory.md) |
| [nginx/nginx](https://github.com/nginx/nginx) | 0% | none | 6 (2) | ECDSA, RSA | [details](nginx__nginx/pqc-inventory.md) |
| [apache/httpd](https://github.com/apache/httpd) | 0% | none | 17 (5) | , DH, ECDSA, RSA | [details](apache__httpd/pqc-inventory.md) |
| [sigstore/cosign](https://github.com/sigstore/cosign) | 0% | none | 23 (10) | ECDSA, EdDSA, RSA, X25519 | [details](sigstore__cosign/pqc-inventory.md) |
| [grafana/grafana](https://github.com/grafana/grafana) | 0% | none | 86 (14) | ECDSA, RSA | [details](grafana__grafana/pqc-inventory.md) |

**15 of 21 projects** already reference post-quantum algorithms.

Found something wrong? Detection is pattern-based; please [open an issue](https://github.com/sushant-kadadi/pqc-inventory/issues).
