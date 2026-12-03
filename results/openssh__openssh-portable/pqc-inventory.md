# Post-quantum crypto inventory

**Files scanned:** 652 · **Quantum-vulnerable:** 203 · **CNSA 2.0 gaps:** 15 · **Legacy:** 9 · **Quantum-safe:** 115 · **PQC readiness:** 36%

**Quantum-vulnerable algorithms in use:** , DH, ECDH, ECDSA, EdDSA, RSA, X25519

## Migration priorities

| Algorithm | Category | Occurrences | Move to |
|---|---|---|---|
| ECDSA (signature) | Quantum-vulnerable | 68 | ML-DSA-87 (LMS/XMSS for firmware signing) |
| RSA (pke) | Quantum-vulnerable | 67 | ML-KEM-1024 for key establishment, ML-DSA-87 for signatures |
| DH (key-agree) | Quantum-vulnerable | 24 | ML-KEM-1024 (hybrid X25519MLKEM768 in TLS now) |
| EdDSA (signature) | Quantum-vulnerable | 16 | ML-DSA-87 (LMS/XMSS for firmware signing) |
| AES-128 (block-cipher) | CNSA 2.0 gap | 15 | AES-256 (AES-256-GCM) |
| X25519 (key-agree) | Quantum-vulnerable | 13 | ML-KEM-1024 (hybrid X25519MLKEM768 in TLS now) |
| ECDH (key-agree) | Quantum-vulnerable | 9 | ML-KEM-1024 (hybrid X25519MLKEM768 in TLS now) |
| BLOWFISH (block-cipher) | Legacy / already weak | 6 | AES-256 (AES-256-GCM) |
| RSA (signature) | Quantum-vulnerable | 5 | ML-DSA-87 (LMS/XMSS for firmware signing) |
|  (key-agree) | Quantum-vulnerable | 1 | ML-KEM-1024 (hybrid X25519MLKEM768 in TLS now) |
| 3DES (block-cipher) | Legacy / already weak | 1 | AES-256 (AES-256-GCM) |
| DES (block-cipher) | Legacy / already weak | 1 | AES-256 (AES-256-GCM) |
| SHA-1 (hash) | Legacy / already weak | 1 | SHA-384 or SHA-512 |

## Findings (227 occurrences in 58 files)

| Severity | Location | Algorithm | Evidence |
|---|---|---|---|
| high | `dh.c:317` | DH (+1 more in file) | `if ((dh = DH_new()) == NULL)` |
| high | `ed25519-openssl.c:53` | EdDSA (+3 more in file) | `if ((ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL)) == NULL) {` |
| high | `kex-names.c:65` | ECDSA (+3 more in file) | `NID_X9_62_prime256v1, SSH_DIGEST_SHA256, KEX_NOT_PQ },` |
| high | `kexecdh.c:53` | ECDSA (+1 more in file) | `if ((client_key = EC_KEY_new_by_curve_name(kex->ec_nid)) == NULL) {` |
| high | `kexecdh.c:173` |  | `if (ECDH_compute_key(kbuf, klen, dh_pub, key, NULL) != (int)klen) {` |
| high | `kexmlkem768ecdh.c:69` | ECDSA (+1 more in file) | `if ((client_key = EC_KEY_new_by_curve_name(kex->ec_nid)) == NULL) {` |
| high | `regress/misc/sk-dummy/sk-dummy.c:106` | ECDSA (+4 more in file) | `if ((key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1)) == NULL) {` |
| high | `regress/misc/ssh-verify-attestation/ssh-verify-attestation.c:148` | ECDSA (+4 more in file) | `(g = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1)) == NULL \|\|` |
| high | `regress/unittests/sshbuf/test_sshbuf_getput_crypto.c:48` | ECDSA (+2 more in file) | `int ec256_nid = NID_X9_62_prime256v1;` |
| high | `regress/unittests/sshbuf/test_sshbuf_getput_fuzz.c:58` | ECDSA | `eck = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);` |
| high | `sk-usbhid.c:609` | ECDSA | `(g = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1)) == NULL \|\|` |
| high | `ssh-ecdsa-sk.c:248` | ECDSA (+4 more in file) | `if (key->ecdsa_nid != NID_X9_62_prime256v1)` |
| high | `ssh-ecdsa.c:50` | ECDSA (+17 more in file) | `NID_X9_62_prime256v1,` |
| high | `ssh-keygen.c:575` | RSA (+4 more in file) | `if ((rsa = RSA_new()) == NULL)` |
| high | `ssh-keygen.c:711` | ECDSA | `case EVP_PKEY_EC:` |
| high | `ssh-pkcs11.c:1040` | RSA (+2 more in file) | `rsa = RSA_new();` |
| high | `ssh-pkcs11.c:1314` | ECDSA | `} else if (EVP_PKEY_base_id(evp) == EVP_PKEY_EC) {` |
| high | `ssh-pkcs11.c:1357` | EdDSA | `} else if (EVP_PKEY_base_id(evp) == EVP_PKEY_ED25519) {` |
| high | `ssh-rsa.c:132` | RSA (+14 more in file) | `if ((ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL)) == NULL) {` |
| high | `ssh-sk.c:211` | ECDSA (+1 more in file) | `key->ecdsa_nid = NID_X9_62_prime256v1;` |
| high | `sshkey.c:573` | ECDSA (+12 more in file) | `return NID_X9_62_prime256v1;` |
| high | `sshkey.c:3379` | EdDSA (+1 more in file) | `pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519,` |
| high | `sshkey.c:3584` | RSA (+4 more in file) | `if (EVP_PKEY_base_id(pk) == EVP_PKEY_RSA &&` |
| medium | `.git_allowed_signers:1` | EdDSA (+1 more in file) | `dtucker@dtucker.net valid-before="20241206" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKecyjh9aN` |
| medium | `authfd.c:391` | RSA (+3 more in file) | `if (strcmp(alg, "rsa-sha2-256") == 0 \|\|` |
| medium | `compat.c:149` | X25519 | `"curve25519-sha256@libssh.org")) == NULL)` |
| medium | `compat.c:154` | DH | `"diffie-hellman-group-exchange-sha1")) == NULL)` |
| medium | `kex.h:46` | DH (+6 more in file) | `#define	KEX_DH1				"diffie-hellman-group1-sha1"` |
| medium | `kex.h:53` | ECDH (+2 more in file) | `#define	KEX_ECDH_SHA2_NISTP256		"ecdh-sha2-nistp256"` |
| medium | `kex.h:56` | X25519 (+1 more in file) | `#define	KEX_CURVE25519_SHA256		"curve25519-sha256"` |
| medium | `myproposal.h:35` | ECDH | `"ecdh-sha2-nistp521" \` |
| medium | `myproposal.h:41` | DH | `"diffie-hellman-group14-sha256"` |
| medium | `regress/brokenkeys.sh:13` | RSA | `echo "ssh-rsa AAAAB3NzaC1yc2EAAAABIwAAAIEABTM= bad key" > $KEYS` |
| medium | `regress/ecdsa256_openssh.pub:1` | ECDSA | `ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBDqOsz7dwCxpb2zURC` |
| medium | `regress/ecdsa384_openssh.pub:1` | ECDSA | `ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBC1HBwZ10JDS23o9kF` |
| medium | `regress/ecdsa521_openssh.pub:1` | ECDSA | `ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAFC0xar3063DzEi9g` |
| medium | `regress/ed25519_openssh.pub:1` | EdDSA | `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMTz/QUztjDrFzndCmJlRACH8sraYQDA0M1h1JHoYgYj` |
| medium | `regress/misc/fuzz-harness/authkeys_fuzz.cc:17` | EdDSA | `const char *pubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDPQXmEVMVLmeFRyafKMVWgPDkv8/uRB` |
| medium | `regress/misc/fuzz-harness/fixed-keys.h:34` | RSA | `"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDf56l/5UYqgY9oBlet/pLRzK6ZCd12QYGdUVfQDl6HftG0u6DSp` |
| medium | `regress/misc/fuzz-harness/fixed-keys.h:47` | ECDSA | `"ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBMMnRWUy/7SuC43No` |
| medium | `regress/misc/fuzz-harness/fixed-keys.h:59` | EdDSA | `"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDPQXmEVMVLmeFRyafKMVWgPDkv8/uRBTwmcEDatZzMD"` |
| medium | `regress/misc/fuzz-harness/kex_fuzz.cc:363` | X25519 (+2 more in file) | `"curve25519-sha256@libssh.org",` |
| medium | `regress/misc/fuzz-harness/kex_fuzz.cc:364` | ECDH (+1 more in file) | `"ecdh-sha2-nistp256",` |
| medium | `regress/misc/fuzz-harness/kex_fuzz.cc:365` | DH (+3 more in file) | `"diffie-hellman-group1-sha1",` |
| medium | `regress/misc/fuzz-harness/mux_fuzz_helper.c:365` | X25519 | `p = "curve25519-sha256";` |
| medium | `regress/misc/fuzz-harness/session_channel_req_fuzz_helper.c:364` | X25519 | `p = "curve25519-sha256";` |
| medium | `regress/misc/fuzz-harness/ssh_channels_fuzz.cc:249` | X25519 | `p = "curve25519-sha256";` |
| medium | `regress/misc/fuzz-harness/ssh_client_session_fuzz_helper.c:244` | X25519 | `p = "curve25519-sha256";` |
| medium | `regress/misc/fuzz-harness/sshd_auth_session_fuzz_helper.c:321` | X25519 | `p = "curve25519-sha256";` |
| medium | `regress/rsa_openssh.pub:1` | RSA | `ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDsilwKcaKN6wSMNd1WgQ9+HRqQEkD0kCTVttrazGu0OhBU3Uko+d` |

_…and 35 more locations. See the CBOM or SARIF output._

## Already quantum-safe

- `crypto_api.h:83`: ML-KEM-768
- `crypto_api.h:91`: MLKEM768
- `crypto_api.h:112`: ML-DSA-44
- `crypto_api.h:136`: ML-DSA-65
- `crypto_api.h:162`: ML-DSA-87
- `crypto_api.h:186`: MLDSA44
- `defines.h:999`: ML-KEM768
- `kex.h:58`: sntrup761x25519-sha512
- `kex.h:59`: sntrup761x25519-sha512
- `kex.h:60`: mlkem768x25519-sha256
- `libcrux-mlkem-mldsa.c:32`: ML-KEM
- `libcrux-mlkem-mldsa.c:123`: ML-DSA
- `libcrux-mlkem-mldsa.c:219`: ML-DSA
- `libcrux-mlkem-mldsa.c:317`: ML-DSA
- `libcrux_internal.h:14830`: ML-DSA
- `libcrux_internal.h:14872`: ML-DSA
- `libcrux_internal.h:17126`: ML-DSA
- `libcrux_internal.h:20537`: ML-DSA-44
- `libcrux_internal.h:20557`: ML-DSA-44
- `libcrux_internal.h:20579`: ML-DSA-44

_Generated by [pqc-inventory](https://github.com/sushant-kadadi/pqc-inventory) 0.1.0. Recommendations follow NSA CNSA 2.0 (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384+)._
