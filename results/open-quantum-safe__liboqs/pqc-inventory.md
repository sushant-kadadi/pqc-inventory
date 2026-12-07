# Post-quantum crypto inventory

**Files scanned:** 6076 · **Quantum-vulnerable:** 0 · **CNSA 2.0 gaps:** 494 · **Legacy:** 0 · **Quantum-safe:** 3713 · **PQC readiness:** 100%

## Migration priorities

| Algorithm | Category | Occurrences | Move to |
|---|---|---|---|
| AES-128 (block-cipher) | CNSA 2.0 gap | 494 | AES-256 (AES-256-GCM) |

## Findings (494 occurrences in 117 files)

| Severity | Location | Algorithm | Evidence |
|---|---|---|---|
| low | `.github/workflows/extended.yml:12` | AES-128 | `name: AES-128-CTR IV heap overflow (PR 2515) regression` |
| low | `scripts/copy_from_upstream/copy_from_upstream.yml:149` | AES-128 | `# faest-ref supplies core crypto and .in templates; OQS AES-128/192/256` |
| low | `scripts/copy_from_upstream/faest/generate.py:517` | AES-128 (+1 more in file) | ``#ifdef OQS` routing for liboqs primitives (including AES-128/192/256 ECB).` |
| low | `src/common/ossl_helpers.c:38` | AES-128 (+1 more in file) | `aes128_ecb_ptr = OSSL_FUNC(EVP_CIPHER_fetch)(NULL, "AES-128-ECB", NULL);` |
| low | `src/kem/frodokem/external/frodo_macrify_reference.c:22` | AES-128 (+1 more in file) | `#if defined(USE_AES128_FOR_A)    // Matrix A generation using AES128, done per 128-bit blo` |
| low | `src/sig/faest/faest-ref_faest_common/aes.c:1090` | AES-128 | `// common part for AES-128, EM-128, EM-192, EM-256, first part for AES-192 and AES-256` |
| low | `src/sig/mayo/pqmayo_mayo-1_avx2/aes_ctr.h:11` | AES-128 (+3 more in file) | `/* AES-128 ECB over whole blocks. The portable and AES-NI implementations agree` |
| low | `src/sig/mayo/pqmayo_mayo-1_avx2/aes_glue.c:17` | AES-128 | `int AES_128_CTR(unsigned char *output, size_t outputByteLen,` |
| low | `src/sig/mayo/pqmayo_mayo-1_avx2/mayo.c:18` | AES-128 (+2 more in file) | `#define PK_PRF AES_128_CTR` |
| low | `src/sig/mayo/pqmayo_mayo-1_neon/aes_ctr.h:11` | AES-128 (+3 more in file) | `/* AES-128 ECB over whole blocks. The portable and AES-NI implementations agree` |
| low | `src/sig/mayo/pqmayo_mayo-1_neon/aes_glue.c:17` | AES-128 | `int AES_128_CTR(unsigned char *output, size_t outputByteLen,` |
| low | `src/sig/mayo/pqmayo_mayo-1_neon/mayo.c:18` | AES-128 (+2 more in file) | `#define PK_PRF AES_128_CTR` |
| low | `src/sig/mayo/pqmayo_mayo-1_opt/aes_ctr.h:11` | AES-128 (+3 more in file) | `/* AES-128 ECB over whole blocks. The portable and AES-NI implementations agree` |
| low | `src/sig/mayo/pqmayo_mayo-1_opt/aes_glue.c:17` | AES-128 | `int AES_128_CTR(unsigned char *output, size_t outputByteLen,` |
| low | `src/sig/mayo/pqmayo_mayo-1_opt/mayo.c:18` | AES-128 (+2 more in file) | `#define PK_PRF AES_128_CTR` |
| low | `src/sig/mayo/pqmayo_mayo-2_avx2/aes_ctr.h:11` | AES-128 (+3 more in file) | `/* AES-128 ECB over whole blocks. The portable and AES-NI implementations agree` |
| low | `src/sig/mayo/pqmayo_mayo-2_avx2/aes_glue.c:17` | AES-128 | `int AES_128_CTR(unsigned char *output, size_t outputByteLen,` |
| low | `src/sig/mayo/pqmayo_mayo-2_avx2/mayo.c:18` | AES-128 (+2 more in file) | `#define PK_PRF AES_128_CTR` |
| low | `src/sig/mayo/pqmayo_mayo-2_neon/aes_ctr.h:11` | AES-128 (+3 more in file) | `/* AES-128 ECB over whole blocks. The portable and AES-NI implementations agree` |
| low | `src/sig/mayo/pqmayo_mayo-2_neon/aes_glue.c:17` | AES-128 | `int AES_128_CTR(unsigned char *output, size_t outputByteLen,` |
| low | `src/sig/mayo/pqmayo_mayo-2_neon/mayo.c:18` | AES-128 (+2 more in file) | `#define PK_PRF AES_128_CTR` |
| low | `src/sig/mayo/pqmayo_mayo-2_opt/aes_ctr.h:11` | AES-128 (+3 more in file) | `/* AES-128 ECB over whole blocks. The portable and AES-NI implementations agree` |
| low | `src/sig/mayo/pqmayo_mayo-2_opt/aes_glue.c:17` | AES-128 | `int AES_128_CTR(unsigned char *output, size_t outputByteLen,` |
| low | `src/sig/mayo/pqmayo_mayo-2_opt/mayo.c:18` | AES-128 (+2 more in file) | `#define PK_PRF AES_128_CTR` |
| low | `src/sig/mayo/pqmayo_mayo-3_avx2/aes_ctr.h:11` | AES-128 (+3 more in file) | `/* AES-128 ECB over whole blocks. The portable and AES-NI implementations agree` |
| low | `src/sig/mayo/pqmayo_mayo-3_avx2/aes_glue.c:17` | AES-128 | `int AES_128_CTR(unsigned char *output, size_t outputByteLen,` |
| low | `src/sig/mayo/pqmayo_mayo-3_avx2/mayo.c:18` | AES-128 (+2 more in file) | `#define PK_PRF AES_128_CTR` |
| low | `src/sig/mayo/pqmayo_mayo-3_neon/aes_ctr.h:11` | AES-128 (+3 more in file) | `/* AES-128 ECB over whole blocks. The portable and AES-NI implementations agree` |
| low | `src/sig/mayo/pqmayo_mayo-3_neon/aes_glue.c:17` | AES-128 | `int AES_128_CTR(unsigned char *output, size_t outputByteLen,` |
| low | `src/sig/mayo/pqmayo_mayo-3_neon/mayo.c:18` | AES-128 (+2 more in file) | `#define PK_PRF AES_128_CTR` |
| low | `src/sig/mayo/pqmayo_mayo-3_opt/aes_ctr.h:11` | AES-128 (+3 more in file) | `/* AES-128 ECB over whole blocks. The portable and AES-NI implementations agree` |
| low | `src/sig/mayo/pqmayo_mayo-3_opt/aes_glue.c:17` | AES-128 | `int AES_128_CTR(unsigned char *output, size_t outputByteLen,` |
| low | `src/sig/mayo/pqmayo_mayo-3_opt/mayo.c:18` | AES-128 (+2 more in file) | `#define PK_PRF AES_128_CTR` |
| low | `src/sig/mayo/pqmayo_mayo-5_avx2/aes_ctr.h:11` | AES-128 (+3 more in file) | `/* AES-128 ECB over whole blocks. The portable and AES-NI implementations agree` |
| low | `src/sig/mayo/pqmayo_mayo-5_avx2/aes_glue.c:17` | AES-128 | `int AES_128_CTR(unsigned char *output, size_t outputByteLen,` |
| low | `src/sig/mayo/pqmayo_mayo-5_avx2/mayo.c:18` | AES-128 (+2 more in file) | `#define PK_PRF AES_128_CTR` |
| low | `src/sig/mayo/pqmayo_mayo-5_neon/aes_ctr.h:11` | AES-128 (+3 more in file) | `/* AES-128 ECB over whole blocks. The portable and AES-NI implementations agree` |
| low | `src/sig/mayo/pqmayo_mayo-5_neon/aes_glue.c:17` | AES-128 | `int AES_128_CTR(unsigned char *output, size_t outputByteLen,` |
| low | `src/sig/mayo/pqmayo_mayo-5_neon/mayo.c:18` | AES-128 (+2 more in file) | `#define PK_PRF AES_128_CTR` |
| low | `src/sig/mayo/pqmayo_mayo-5_opt/aes_ctr.h:11` | AES-128 (+3 more in file) | `/* AES-128 ECB over whole blocks. The portable and AES-NI implementations agree` |
| low | `src/sig/mayo/pqmayo_mayo-5_opt/aes_glue.c:17` | AES-128 | `int AES_128_CTR(unsigned char *output, size_t outputByteLen,` |
| low | `src/sig/mayo/pqmayo_mayo-5_opt/mayo.c:18` | AES-128 (+2 more in file) | `#define PK_PRF AES_128_CTR` |
| low | `src/sig/mqom/mqom_mqom_common/enc_liboqs.h:7` | AES-128 | `/* For 128 bits security for libOQS when local Rijndael is not defined, we use the AES-128` |
| low | `src/sig/mqom/mqom_mqom_common/enc_local.h:14` | AES-128 | `/* For 128 bits security, we transparently use AES-128 */` |
| low | `src/sig/mqom/mqom_mqom_common/enc_mupq.h:7` | AES-128 | `/* For 128 bits security for MUPQ when local Rijndael is not defined, we use the AES-128 d` |
| low | `src/sig/mqom/mqom_mqom_common/prg.h:12` | AES-128 | `* cipher for the security level (AES-128 for cat1, Rijndael-256 truncated/full for` |
| low | `src/sig/mqom/mqom_mqom_common/rijndael_aes_ni.c:6` | AES-128 (+22 more in file) | `* of the AES-128 and AES-256 using AES-NI intrinsics. This` |
| low | `src/sig/mqom/mqom_mqom_common/rijndael_aes_ni.h:80` | AES-128 (+3 more in file) | `MAKE_GENERIC_CTX_XX(aes128, aes_ni)` |
| low | `src/sig/mqom/mqom_mqom_common/rijndael_arm_aes.c:5` | AES-128 (+33 more in file) | `* (vaeseq_u8 / vaesmcq_u8). Supports AES-128, AES-256, and Rijndael-256` |
| low | `src/sig/mqom/mqom_mqom_common/rijndael_arm_aes.h:58` | AES-128 (+4 more in file) | `uint8x16_t rk[11]; /* AES-128: 11 round keys */` |

_…and 67 more locations. See the CBOM or SARIF output._

## Already quantum-safe

- `.clang-format:3`: liboqs
- `.github/ISSUE_TEMPLATE/bug_report.yml:8`: liboqs
- `.github/ISSUE_TEMPLATE/bug_report.yml:11`: liboqs
- `.github/ISSUE_TEMPLATE/bug_report.yml:13`: liboqs
- `.github/ISSUE_TEMPLATE/bug_report.yml:31`: liboqs
- `.github/ISSUE_TEMPLATE/bug_report.yml:32`: liboqs
- `.github/ISSUE_TEMPLATE/bug_report.yml:38`: liboqs
- `.github/codeql/codeql-config.yml:1`: liboqs
- `.github/codeql/codeql-config.yml:3`: liboqs
- `.github/codeql/queries/qlpack.yml:1`: liboqs
- `.github/codeql/report_results.py:7`: liboqs
- `.github/codeql/report_results.py:28`: liboqs
- `.github/workflows/basic.yml:148`: liboqs
- `.github/workflows/ci-family-usage-report.yml:4`: liboqs
- `.github/workflows/ci-family-usage-report.yml:50`: SLH-DSA
- `.github/workflows/codeql.yml:6`: liboqs
- `.github/workflows/codeql.yml:48`: liboqs
- `.github/workflows/ct-tooling.yml:13`: ML-KEM-512
- `.github/workflows/docs-sync.yml:29`: liboqs
- `.github/workflows/downstream-basic.yml:22`: liboqs

_Generated by [pqc-inventory](https://github.com/sushant-kadadi/pqc-inventory) 0.1.0. Recommendations follow NSA CNSA 2.0 (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384+)._
