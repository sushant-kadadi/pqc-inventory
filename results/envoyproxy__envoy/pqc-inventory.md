# Post-quantum crypto inventory

**Files scanned:** 6925 · **Quantum-vulnerable:** 96 · **CNSA 2.0 gaps:** 57 · **Legacy:** 69 · **Quantum-safe:** 11 · **PQC readiness:** 10%

**Quantum-vulnerable algorithms in use:** ECDSA, EdDSA, RSA, X25519

## Migration priorities

| Algorithm | Category | Occurrences | Move to |
|---|---|---|---|
| AES-128 (block-cipher) | CNSA 2.0 gap | 57 | AES-256 (AES-256-GCM) |
| ECDSA (signature) | Quantum-vulnerable | 51 | ML-DSA-87 (LMS/XMSS for firmware signing) |
| DES (block-cipher) | Legacy / already weak | 36 | AES-256 (AES-256-GCM) |
| RSA (pke) | Quantum-vulnerable | 29 | ML-KEM-1024 for key establishment, ML-DSA-87 for signatures |
| RC4 (block-cipher) | Legacy / already weak | 23 | AES-256 (AES-256-GCM) |
| EdDSA (signature) | Quantum-vulnerable | 9 | ML-DSA-87 (LMS/XMSS for firmware signing) |
| RSA (signature) | Quantum-vulnerable | 6 | ML-DSA-87 (LMS/XMSS for firmware signing) |
| 3DES (block-cipher) | Legacy / already weak | 5 | AES-256 (AES-256-GCM) |
| SHA-1 (hash) | Legacy / already weak | 3 | SHA-384 or SHA-512 |
| MD5 (hash) | Legacy / already weak | 2 | SHA-384 or SHA-512 |
| X25519 (key-agree) | Quantum-vulnerable | 1 | ML-KEM-1024 (hybrid X25519MLKEM768 in TLS now) |

## Findings (222 occurrences in 36 files)

| Severity | Location | Algorithm | Evidence |
|---|---|---|---|
| high | `compat/openssl/source/ECDSA_sign.cc:6` | ECDSA (+1 more in file) | `* https://www.openssl.org/docs/man3.0/man3/ECDSA_sign.html` |
| high | `compat/openssl/source/ECDSA_verify.cc:4` | ECDSA | `extern "C" int ECDSA_verify(int type, const uint8_t* digest, size_t digest_len, const uint` |
| high | `compat/openssl/source/ED25519_verify.cc:20` | EdDSA | `// bssl::UniquePtr<EVP_PKEY> pkey(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL,` |
| high | `compat/openssl/source/EVP_PKEY_id.cc:17` | ECDSA | `return EVP_PKEY_EC;` |
| high | `compat/openssl/source/EVP_PKEY_id.cc:19` | EdDSA | `return EVP_PKEY_ED25519;` |
| high | `compat/openssl/source/EVP_PKEY_id.cc:25` | RSA (+1 more in file) | `return EVP_PKEY_RSA;` |
| high | `compat/openssl/source/EVP_PKEY_id.cc:29` | X25519 | `return EVP_PKEY_X25519;` |
| high | `compat/openssl/source/RSA_encrypt.cc:6` | RSA | `* https://www.openssl.org/docs/man3.0/man3/RSA_public_encrypt.html` |
| high | `compat/openssl/source/RSA_generate_key_ex.cc:6` | RSA (+1 more in file) | `* https://www.openssl.org/docs/man3.0/man3/RSA_generate_key_ex.html` |
| high | `compat/openssl/source/SSL_CTX_set_compliance_policy.cc:21` | ECDSA | `static const int kGroups[] = {NID_secp384r1};` |
| high | `compat/openssl/source/SSL_CTX_set_verify_algorithm_prefs.cc:17` | RSA (+6 more in file) | `{EVP_PKEY_RSA, NID_sha1, SSL_SIGN_RSA_PKCS1_SHA1},` |
| high | `compat/openssl/source/SSL_CTX_set_verify_algorithm_prefs.cc:24` | ECDSA (+3 more in file) | `{EVP_PKEY_EC, NID_sha1, SSL_SIGN_ECDSA_SHA1},` |
| high | `compat/openssl/source/SSL_CTX_set_verify_algorithm_prefs.cc:28` | EdDSA | `{EVP_PKEY_ED25519, NID_undef, SSL_SIGN_ED25519},` |
| high | `compat/openssl/source/SSL_get_signature_algorithm_key_type.cc:10` | RSA (+6 more in file) | `return EVP_PKEY_RSA;` |
| high | `compat/openssl/source/SSL_get_signature_algorithm_key_type.cc:18` | ECDSA (+3 more in file) | `return EVP_PKEY_EC;` |
| high | `compat/openssl/source/SSL_get_signature_algorithm_key_type.cc:32` | EdDSA | `return EVP_PKEY_ED25519;` |
| high | `compat/openssl/source/SSL_set_compliance_policy.cc:29` | ECDSA | `static const int kGroups[] = {NID_secp384r1};` |
| high | `contrib/cryptomb/private_key_providers/source/cryptomb_private_key_provider.cc:713` | RSA | `if (EVP_PKEY_id(pkey.get()) == EVP_PKEY_RSA) {` |
| high | `contrib/cryptomb/private_key_providers/source/cryptomb_private_key_provider.cc:754` | ECDSA (+1 more in file) | `} else if (EVP_PKEY_id(pkey.get()) == EVP_PKEY_EC) {` |
| high | `contrib/kae/private_key_providers/source/kae_private_key_provider.cc:372` | RSA | `if (EVP_PKEY_id(pkey.get()) != EVP_PKEY_RSA) {` |
| high | `contrib/qat/private_key_providers/source/qat_private_key_provider.cc:378` | RSA | `if (EVP_PKEY_id(pkey.get()) != EVP_PKEY_RSA) {` |
| high | `source/common/jwt/jwks.cc:64` | ECDSA (+13 more in file) | `bssl::UniquePtr<EC_KEY> ec_key(EC_KEY_new_by_curve_name(nid));` |
| high | `source/common/jwt/jwks.cc:100` | RSA (+1 more in file) | `bssl::UniquePtr<RSA> rsa(RSA_new());` |
| high | `source/common/jwt/jwks.cc:263` | EdDSA (+2 more in file) | `if (!jwk->alg_.empty() && jwk->alg_ != "EdDSA") {` |
| high | `source/common/jwt/jwt.cc:24` | ECDSA | `{"ES256"}, {"ES384"}, {"ES512"}, {"HS256"}, {"HS384"}, {"HS512"}, {"RS256"},` |
| high | `source/common/jwt/jwt.cc:25` | RSA | `{"RS384"}, {"RS512"}, {"PS256"}, {"PS384"}, {"PS512"}, {"EdDSA"},` |
| high | `source/common/jwt/status.h:161` | ECDSA | `// "alg" is not "ES256", "ES384" or "ES512" for an EC key` |
| high | `source/common/jwt/status.h:185` | EdDSA | `// "alg" is not "EdDSA" for an OKP key` |
| high | `source/common/jwt/verify.cc:228` | ECDSA (+1 more in file) | `if (jwt.alg_ == "ES384") {` |
| high | `source/common/jwt/verify.cc:243` | RSA (+1 more in file) | `if (jwt.alg_ == "RS384" \|\| jwt.alg_ == "PS384") {` |
| high | `source/common/quic/envoy_quic_utils.cc:373` | ECDSA (+3 more in file) | `case EVP_PKEY_EC: {` |
| high | `source/common/quic/envoy_quic_utils.cc:402` | RSA | `case EVP_PKEY_RSA: {` |
| high | `source/common/quic/quic_server_transport_socket_factory.cc:232` | ECDSA (+1 more in file) | `? Ssl::CurveNIDVector{NID_X9_62_prime256v1, NID_secp384r1, NID_secp521r1}` |
| high | `source/common/tls/context_impl.cc:252` | ECDSA (+2 more in file) | `case EVP_PKEY_EC: {` |
| high | `source/common/tls/context_impl.cc:270` | RSA | `case EVP_PKEY_RSA: {` |
| high | `source/common/tls/default_tls_certificate_selector.cc:23` | RSA | `has_rsa_ \|= (pkey_id == EVP_PKEY_RSA);` |
| high | `source/common/tls/server_context_impl.cc:60` | ECDSA (+2 more in file) | `cnsv.push_back(NID_X9_62_prime256v1);` |
| high | `source/common/tls/utility.cc:962` | ECDSA | `case EVP_PKEY_EC: {` |
| high | `source/common/tls/utility.cc:971` | RSA | `case EVP_PKEY_RSA: {` |
| high | `source/extensions/common/aws/signers/sigv4a_key_derivation.cc:70` | ECDSA | `ec_key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);` |
| high | `source/extensions/common/aws/signers/sigv4a_signer_impl.cc:71` | ECDSA | `ECDSA_sign(0, hash.data(), hash.size(), signature.data(), &signature_size, ec_key_or.value` |
| high | `source/extensions/filters/http/jwt_authn/jwks_cache.cc:54` | EdDSA | `? "EdDSA"` |
| high | `source/extensions/filters/http/oauth2/client_assertion.cc:28` | RSA (+2 more in file) | `if (algorithm == "RS256" \|\| algorithm == "ES256") {` |
| high | `source/extensions/filters/http/oauth2/client_assertion.cc:101` | RSA | `if (rsa_algorithm && key_type != EVP_PKEY_RSA) {` |
| high | `source/extensions/filters/http/oauth2/client_assertion.cc:105` | ECDSA (+1 more in file) | `if (!rsa_algorithm && key_type != EVP_PKEY_EC) {` |
| low | `compat/openssl/source/iana_2_ossl_names.cc:15` | RC4 (+22 more in file) | `{"TLS_RSA_EXPORT_WITH_RC4_40_MD5", "EXP-RC4-MD5"},` |
| low | `compat/openssl/source/iana_2_ossl_names.cc:20` | DES (+35 more in file) | `{"TLS_RSA_EXPORT_WITH_DES40_CBC_SHA", "EXP-DES-CBC-SHA"},` |
| low | `compat/openssl/source/iana_2_ossl_names.cc:57` | AES-128 (+46 more in file) | `{"TLS_RSA_WITH_AES_128_CBC_SHA", "AES128-SHA"},` |
| low | `compat/openssl/source/iana_2_ossl_names.cc:106` | 3DES (+4 more in file) | `{"TLS_PSK_WITH_3DES_EDE_CBC_SHA", "PSK-3DES-EDE-CBC-SHA"},` |
| low | `contrib/golang/common/go/api/filter.go:395` | AES-128 | `// CiphersuiteString returns the ciphersuite name (e.g., "AES128-SHA").` |

_…and 8 more locations. See the CBOM or SARIF output._

## Already quantum-safe

- `changelogs/1.39.0.yaml:1331`: X25519MLKEM768
- `changelogs/1.40.0.yaml:1626`: X25519MLKEM768
- `compat/openssl/source/SSL_get_curve_name.cc:48`: X25519MLKEM768
- `docs/root/intro/arch_overview/security/_include/ssl-pqc.yaml:26`: X25519MLKEM768
- `source/common/tls/context_config_impl.cc:381`: X25519MLKEM768
- `source/common/tls/context_config_impl.cc:388`: X25519MLKEM768
- `source/common/tls/server_context_config_impl.cc:105`: X25519MLKEM768
- `source/common/tls/server_context_config_impl.cc:112`: X25519MLKEM768
- `tools/spelling/spelling_dictionary.txt:1854`: Kyber (pre-standard ML-KEM)
- `tools/spelling/spelling_dictionary.txt:1855`: ML-KEM
- `tools/spelling/spelling_dictionary.txt:1858`: X25519MLKEM768

## Crypto libraries in dependencies

- `cryptography` in `docs/tools/python/requirements.txt` (classical crypto library)
- `cryptography` in `docs/tools/python/requirements.txt` (classical crypto library)
- `pyjwt` in `docs/tools/python/requirements.txt` (classical crypto library)
- `pyjwt` in `docs/tools/python/requirements.txt` (classical crypto library)
- `pyjwt` in `docs/tools/python/requirements.txt` (classical crypto library)
- `cryptography` in `tools/base/requirements.txt` (classical crypto library)
- `pynacl` in `tools/base/requirements.txt` (classical crypto library)
- `cryptography` in `tools/base/requirements.txt` (classical crypto library)
- `pyjwt` in `tools/base/requirements.txt` (classical crypto library)
- `pyopenssl` in `tools/base/requirements.txt` (classical crypto library)
- `pyjwt` in `tools/base/requirements.txt` (classical crypto library)
- `pynacl` in `tools/base/requirements.txt` (classical crypto library)
- `pyopenssl` in `tools/base/requirements.txt` (classical crypto library)
- `pyopenssl` in `tools/base/requirements.txt` (classical crypto library)

_Generated by [pqc-inventory](https://github.com/sushant-kadadi/pqc-inventory) 0.1.0. Recommendations follow NSA CNSA 2.0 (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384+)._
