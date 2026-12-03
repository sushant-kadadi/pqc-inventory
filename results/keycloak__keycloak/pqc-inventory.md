# Post-quantum crypto inventory

**Files scanned:** 7774 · **Quantum-vulnerable:** 59 · **CNSA 2.0 gaps:** 31 · **Legacy:** 0 · **Quantum-safe:** 27 · **PQC readiness:** 31%

**Quantum-vulnerable algorithms in use:** ECDH, ECDSA, EdDSA, RSA

## Migration priorities

| Algorithm | Category | Occurrences | Move to |
|---|---|---|---|
| RSA (signature) | Quantum-vulnerable | 34 | ML-DSA-87 (LMS/XMSS for firmware signing) |
| AES-128 (block-cipher) | CNSA 2.0 gap | 31 | AES-256 (AES-256-GCM) |
| RSA (pke) | Quantum-vulnerable | 12 | ML-KEM-1024 for key establishment, ML-DSA-87 for signatures |
| ECDSA (signature) | Quantum-vulnerable | 8 | ML-DSA-87 (LMS/XMSS for firmware signing) |
| EdDSA (signature) | Quantum-vulnerable | 3 | ML-DSA-87 (LMS/XMSS for firmware signing) |
| ECDH (key-agree) | Quantum-vulnerable | 2 | ML-KEM-1024 (hybrid X25519MLKEM768 in TLS now) |

## Findings (90 occurrences in 70 files)

| Severity | Location | Algorithm | Evidence |
|---|---|---|---|
| high | `common/src/main/java/org/keycloak/common/util/KeyUtils.java:88` | ECDSA | `KeyPairGenerator keyGen = KeyPairGenerator.getInstance("EC");` |
| high | `common/src/main/java/org/keycloak/common/util/PemUtils.java:43` | RSA | `public static final String BEGIN_RSA_PRIVATE_KEY = "-----BEGIN RSA PRIVATE KEY-----";` |
| high | `core/src/main/java/org/keycloak/crypto/Algorithm.java:27` | RSA (+5 more in file) | `String RS256 = "RS256";` |
| high | `core/src/main/java/org/keycloak/crypto/Algorithm.java:35` | ECDSA (+2 more in file) | `String ES256 = "ES256";` |
| high | `core/src/main/java/org/keycloak/crypto/Algorithm.java:40` | EdDSA | `String EdDSA = "EdDSA";` |
| high | `core/src/main/java/org/keycloak/jose/jwk/RSAPublicJWK.java:33` | RSA | `public static final String RS256 = "RS256";` |
| high | `crypto/default/src/main/java/org/keycloak/crypto/def/BCEcdhEsAlgorithmProvider.java:132` | ECDSA | `KeyPairGenerator keyGen = KeyPairGenerator.getInstance("EC");` |
| high | `crypto/default/src/main/java/org/keycloak/crypto/def/BCEcdhEsAlgorithmProvider.java:215` | ECDH | `KeyAgreement keyAgreement = KeyAgreement.getInstance("ECDH");` |
| high | `crypto/elytron/src/main/java/org/keycloak/crypto/elytron/ElytronEcdhEsAlgorithmProvider.java:125` | ECDSA | `KeyPairGenerator keyGen = KeyPairGenerator.getInstance("EC");` |
| high | `crypto/elytron/src/main/java/org/keycloak/crypto/elytron/ElytronEcdhEsAlgorithmProvider.java:183` | ECDH | `KeyAgreement keyAgreement = KeyAgreement.getInstance("ECDH");` |
| high | `crypto/fips1402/src/main/java/org/keycloak/crypto/fips/BCFIPSEcdhEsAlgorithmProvider.java:142` | ECDSA | `KeyPairGenerator keyGen = KeyPairGenerator.getInstance("EC", "BCFIPS");` |
| high | `js/apps/admin-ui/src/identity-providers/add/DescriptorSettings.tsx:276` | RSA (+1 more in file) | `defaultValue: "RSA-OAEP",` |
| high | `js/apps/admin-ui/src/realm-settings/TokensTab.tsx:135` | RSA (+1 more in file) | `defaultValue={"RS256"}` |
| high | `server-spi/src/main/java/org/keycloak/models/utils/RecoveryAuthnCodesUtils.java:38` | RSA | `// with both `SHA-512` as well as `RS512` (which was used in the versions prior to 26.2)` |
| high | `services/src/main/java/org/keycloak/keys/GeneratedEddsaKeyProvider.java:51` | EdDSA | `KeyFactory kf = KeyFactory.getInstance("EdDSA");` |
| high | `services/src/main/java/org/keycloak/keys/GeneratedEddsaKeyProviderFactory.java:135` | EdDSA | `KeyFactory kf = KeyFactory.getInstance("EdDSA");` |
| high | `test-framework/oauth/src/main/java/org/keycloak/testframework/oauth/OAuthIdentityProvider.java:144` | ECDSA | `jwk.setAlgorithm("ES256");` |
| high | `testsuite/integration-arquillian/servers/auth-server/common/keystore/ca.crt:1` | RSA (+1 more in file) | `certificate 1.2.840.113549.1.9.1=contact@keycloak.org,CN=Keycloak Intermediate CA,OU=Keycl` |
| high | `testsuite/integration-arquillian/servers/auth-server/common/keystore/client-ca.crt:1` | RSA | `certificate 1.2.840.113549.1.9.1=test-user@localhost,CN=test-user,OU=Keycloak,O=Red Hat,ST` |
| high | `testsuite/integration-arquillian/servers/auth-server/common/keystore/client.crt:1` | RSA | `certificate 1.2.840.113549.1.9.1=test-user@localhost,CN=test-user@localhost,OU=Keycloak,O=` |
| high | `testsuite/integration-arquillian/servers/auth-server/common/keystore/client.key:1` | RSA | `-----BEGIN RSA PRIVATE KEY-----` |
| high | `testsuite/integration-arquillian/servers/auth-server/common/keystore/ocsp/certs/ca-chain.crt:1` | RSA (+1 more in file) | `certificate CN=Keycloak,OU=Keycloak,O=Red Hat,L=Boston,ST=MA,C=US: RSA-2048, expires 3016-` |
| high | `testsuite/integration-arquillian/servers/auth-server/common/keystore/ocsp/certs/intermediate-ca.crt:1` | RSA | `certificate CN=Keycloak,OU=Keycloak,O=Red Hat,L=Boston,ST=MA,C=US: RSA-2048, expires 3016-` |
| high | `testsuite/integration-arquillian/servers/auth-server/common/keystore/ocsp/private/intermediate-ca.key:1` | RSA | `RSA-2048 private key (secret committed to the repo?)` |
| high | `testsuite/integration-arquillian/servers/auth-server/common/pki/root/ca/certs/ca.cert.pem:1` | RSA | `certificate 1.2.840.113549.1.9.1=contact@keycloak.org,CN=Keycloak CA,OU=Keycloak,O=Red Hat` |
| high | `testsuite/integration-arquillian/servers/auth-server/common/pki/root/ca/certs/clients/test-user-ca@localhost.key.pem:1` | RSA | `RSA-4096 private key (secret committed to the repo?)` |
| high | `testsuite/integration-arquillian/servers/auth-server/common/pki/root/ca/certs/clients/test-user-ca@localhost.pem:1` | RSA | `certificate 1.2.840.113549.1.9.1=test-user@localhost,CN=test-user,OU=Keycloak,O=Red Hat,ST` |
| high | `testsuite/integration-arquillian/servers/auth-server/common/pki/root/ca/certs/clients/test-user-obb@localhost.cert.pem:1` | RSA | `certificate CN=Foo,1.3.6.1.4.1.311.60.2.1.3=BR,2.5.4.15=Business Entity,2.5.4.5=2009,OU=My` |
| high | `testsuite/integration-arquillian/servers/auth-server/common/pki/root/ca/certs/clients/test-user-obb@localhost.key.pem:1` | RSA | `-----BEGIN RSA PRIVATE KEY-----` |
| high | `testsuite/integration-arquillian/servers/auth-server/common/pki/root/ca/certs/clients/test-user-san@localhost.cert.pem:1` | RSA | `certificate 1.2.840.113549.1.9.1=test-user@localhost,CN=test-user,OU=Keycloak,O=Red Hat,L=` |
| high | `testsuite/integration-arquillian/servers/auth-server/common/pki/root/ca/certs/clients/test-user@localhost.key.pem:1` | RSA | `-----BEGIN RSA PRIVATE KEY-----` |
| high | `testsuite/integration-arquillian/servers/auth-server/common/pki/root/ca/intermediate/certs/ca-chain.cert.pem:1` | RSA (+1 more in file) | `certificate 1.2.840.113549.1.9.1=contact@keycloak.org,CN=Keycloak Intermediate CA,OU=Keycl` |
| high | `testsuite/integration-arquillian/servers/auth-server/common/pki/root/ca/intermediate/certs/intermediate.cert.pem:1` | RSA | `certificate 1.2.840.113549.1.9.1=contact@keycloak.org,CN=Keycloak Intermediate CA,OU=Keycl` |
| high | `testsuite/integration-arquillian/servers/auth-server/common/pki/root/ca/intermediate/newcerts/1000.pem:1` | RSA | `certificate CN=test-user,OU=Keycloak,O=Red Hat,L=Boston,ST=MA,C=US: RSA-4096, expires 2045` |
| high | `testsuite/integration-arquillian/servers/auth-server/common/pki/root/ca/intermediate/newcerts/2009.pem:1` | RSA | `certificate CN=Foo,OU=My Org Unit,O=Red Hat,L=Boston,ST=MA,C=US: RSA-4096, expires 2030-02` |
| high | `testsuite/integration-arquillian/servers/auth-server/common/pki/root/ca/intermediate/newcerts/200A.pem:1` | RSA | `certificate CN=Foo,1.3.6.1.4.1.311.60.2.1.3=BR,2.5.4.15=Business Entity,2.5.4.5=2009,OU=My` |
| high | `testsuite/integration-arquillian/servers/auth-server/common/pki/root/ca/intermediate/newcerts/200B.pem:1` | RSA | `certificate 1.2.840.113549.1.9.1=test-user@localhost,CN=test-user,OU=Keycloak,O=Red Hat,L=` |
| high | `testsuite/integration-arquillian/servers/auth-server/common/pki/root/ca/intermediate/private/intermediate.key.pem:1` | RSA | `-----BEGIN RSA PRIVATE KEY-----` |
| high | `testsuite/integration-arquillian/servers/auth-server/common/pki/root/ca/newcerts/1000.pem:1` | RSA | `certificate 1.2.840.113549.1.9.1=contact@keycloak.org,CN=Keycloak Intermediate CA,OU=Keycl` |
| high | `testsuite/integration-arquillian/servers/auth-server/common/pki/root/ca/newcerts/1001.pem:1` | RSA | `certificate 1.2.840.113549.1.9.1=test-user@localhost,CN=test-user,OU=Keycloak,O=Red Hat,ST` |
| high | `testsuite/integration-arquillian/servers/auth-server/common/pki/root/ca/newcerts/intermediate-ca-3.crt:1` | RSA | `certificate CN=Keycloak Intermediate CA 3,OU=Keycloak,O=Red Hat,ST=MA,C=US: RSA-2048, expi` |
| high | `testsuite/integration-arquillian/servers/auth-server/common/pki/root/ca/newcerts/intermediate-ca-3.key:1` | RSA | `RSA-2048 private key (secret committed to the repo?)` |
| high | `testsuite/integration-arquillian/servers/auth-server/common/pki/root/ca/private/ca.key.pem:1` | RSA | `-----BEGIN RSA PRIVATE KEY-----` |
| high | `testsuite/integration-arquillian/servers/auth-server/quarkus/src/main/content/conf/ocsp/certs/ca-chain.crt:1` | RSA (+1 more in file) | `certificate CN=Keycloak,OU=Keycloak,O=Red Hat,L=Boston,ST=MA,C=US: RSA-2048, expires 3016-` |
| high | `testsuite/integration-arquillian/servers/auth-server/quarkus/src/main/content/conf/ocsp/certs/intermediate-ca.crt:1` | RSA | `certificate CN=Keycloak,OU=Keycloak,O=Red Hat,L=Boston,ST=MA,C=US: RSA-2048, expires 3016-` |
| high | `testsuite/integration-arquillian/servers/auth-server/quarkus/src/main/content/conf/ocsp/private/intermediate-ca.key:1` | RSA | `RSA-2048 private key (secret committed to the repo?)` |
| low | `js/apps/admin-ui/maven-resources-community/theme/keycloak.v2/admin/messages/messages_ca.properties:2784` | AES-128 | `AESKeySizeHelp=Mida en bytes per a la clau AES generada. La mida 16 és per a AES-128, la m` |
| low | `js/apps/admin-ui/maven-resources-community/theme/keycloak.v2/admin/messages/messages_cs.properties:2720` | AES-128 | `AESKeySizeHelp=Velikost vygenerovaného klíče AES v bajtech. Velikost 16 je pro AES-128, ve` |
| low | `js/apps/admin-ui/maven-resources-community/theme/keycloak.v2/admin/messages/messages_de.properties:3016` | AES-128 | `AESKeySizeHelp=Größe des generierten AES-Schlüssels in Bytes. Größe 16 steht für AES-128, ` |
| low | `js/apps/admin-ui/maven-resources-community/theme/keycloak.v2/admin/messages/messages_es.properties:2478` | AES-128 | `AESKeySizeHelp=Tamaño en bytes para la clave AES generada. El tamaño 16 es para AES-128, e` |

_…and 24 more locations. See the CBOM or SARIF output._

## Already quantum-safe

- `.github/scripts/run-fips-it.sh:27`: X25519MLKEM768
- `.github/scripts/run-fips-ut.sh:13`: X25519MLKEM768
- `common/src/main/java/org/keycloak/common/Profile.java:97`: ML-DSA
- `common/src/main/java/org/keycloak/common/Profile.java:117`: ML-DSA
- `core/src/main/java/org/keycloak/crypto/Algorithm.java:58`: ML-DSA-44
- `core/src/main/java/org/keycloak/crypto/Algorithm.java:59`: ML-DSA-65
- `core/src/main/java/org/keycloak/crypto/Algorithm.java:60`: ML-DSA-87
- `core/src/main/java/org/keycloak/jose/jwk/AKPUtils.java:21`: ML-DSA-44
- `core/src/main/java/org/keycloak/jose/jwk/AKPUtils.java:22`: ML-DSA-65
- `core/src/main/java/org/keycloak/jose/jwk/AKPUtils.java:23`: ML-DSA-87
- `core/src/main/java/org/keycloak/jose/jws/AlgorithmType.java:31`: ML-DSA
- `crypto/default/src/main/java/org/keycloak/crypto/def/BCCertificateUtilsProvider.java:213`: ML-DSA-44
- `crypto/default/src/main/java/org/keycloak/crypto/def/BCCertificateUtilsProvider.java:214`: ML-DSA-65
- `crypto/default/src/main/java/org/keycloak/crypto/def/BCCertificateUtilsProvider.java:215`: ML-DSA-87
- `services/src/main/java/org/keycloak/crypto/WebAuthnSignatureAlgorithms.java:23`: ML-DSA-44
- `services/src/main/java/org/keycloak/crypto/WebAuthnSignatureAlgorithms.java:24`: ML-DSA-65
- `services/src/main/java/org/keycloak/crypto/WebAuthnSignatureAlgorithms.java:25`: ML-DSA-87
- `services/src/main/java/org/keycloak/keys/GeneratedMlDsaKeyProviderFactory.java:32`: ML-DSA
- `services/src/main/java/org/keycloak/keys/GeneratedMlDsaKeyProviderFactory.java:34`: ML-DSA-65
- `services/src/main/java/org/keycloak/keys/GeneratedMlDsaKeyProviderFactory.java:37`: ML-DSA-44

## Crypto libraries in dependencies

- `bcprov-jdk18on` in `adapters/saml/core/pom.xml` (post-quantum capable)
- `bcprov-jdk18on` in `adapters/spi/adapter-spi/pom.xml` (post-quantum capable)
- `bcprov-jdk18on` in `adapters/spi/jboss-adapter-core/pom.xml` (post-quantum capable)
- `bcprov-jdk18on` in `crypto/default/pom.xml` (post-quantum capable)
- `bcprov-jdk18on` in `dependencies/server-min/pom.xml` (post-quantum capable)
- `bcprov-jdk18on` in `integration/client-cli/client-cli-dist/pom.xml` (post-quantum capable)
- `bcprov-jdk18on` in `testsuite/utils/pom.xml` (post-quantum capable)

_Generated by [pqc-inventory](https://github.com/sushant-kadadi/pqc-inventory) 0.1.0. Recommendations follow NSA CNSA 2.0 (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384+)._
