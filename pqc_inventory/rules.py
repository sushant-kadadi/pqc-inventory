"""Detection rules.

Each rule is a regular expression applied line by line to files of matching
types. Rules are deliberately conservative: they look for API calls, key
headers and configuration that name a specific algorithm, not for the bare
words "RSA" or "EC" in prose.

Categories
    quantum-vulnerable  Public-key crypto broken by a large quantum computer
                        (Shor's algorithm): RSA, ECDSA, ECDH, EdDSA, X25519, DSA, DH.
    cnsa2-gap           Symmetric/hash choices weaker than CNSA 2.0 requires (AES-128).
    legacy              Already-broken classical crypto worth fixing anyway (MD5, SHA-1, DES, RC4).
    quantum-safe        Post-quantum algorithms (ML-KEM, ML-DSA, SLH-DSA, LMS, XMSS, hybrids).
    crypto-library      A dependency that provides cryptography; informational.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

LANG_EXT = {
    "python": {".py", ".pyi"},
    "javascript": {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"},
    "go": {".go"},
    "java": {".java", ".kt", ".kts", ".scala", ".groovy"},
    "c": {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".m", ".mm"},
    "rust": {".rs"},
    "csharp": {".cs"},
    "config": {
        ".conf",
        ".cnf",
        ".cfg",
        ".ini",
        ".yaml",
        ".yml",
        ".toml",
        ".json",
        ".properties",
        ".env",
        ".tf",
        ".hcl",
    },
}
CODE_LANGS = ("python", "javascript", "go", "java", "c", "rust", "csharp")
ANY = "any"

SIG = "ML-DSA-87 (FIPS 204) per CNSA 2.0; for firmware and code signing, LMS or XMSS (NIST SP 800-208). Plan a hybrid period where peers need classical signatures."
KEX = "ML-KEM-1024 (FIPS 203) per CNSA 2.0; in TLS, enable hybrid X25519MLKEM768 now as a transition step."
PKE = "ML-KEM-1024 for key establishment and ML-DSA-87 for signatures (CNSA 2.0); RSA encryption has no drop-in PQC equivalent, so move to KEM-based key establishment."
AES = "Use AES-256 (CNSA 2.0 requires 256-bit keys)."
LEGACY = "Replace with a modern algorithm (SHA-384/SHA-512 for hashing, AES-256-GCM for encryption)."

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


@dataclass(frozen=True)
class Rule:
    id: str
    algorithm: str  # "RSA", "ECDSA", ... or "{1}" to use a capture group
    primitive: str  # signature | key-agree | kem | pke | block-cipher | hash | stream-cipher | other
    category: str
    severity: str
    pattern: re.Pattern
    langs: tuple[str, ...] = CODE_LANGS
    recommendation: str = ""
    filenames: tuple[str, ...] = field(default=())  # exact basenames, for manifests

    def algorithm_for(self, match: re.Match) -> str:
        if self.algorithm.startswith("{") and self.algorithm.endswith("}"):
            group = int(self.algorithm[1:-1])
            # Alternations may capture in a different group; fall back to the first non-empty one.
            raw = match.group(group) or next((g for g in match.groups() if g), "")
            return normalize_algorithm(raw)
        return self.algorithm


def _r(p: str, flags: int = 0) -> re.Pattern:
    return re.compile(p, flags)


ALG_ALIASES = {
    "rsa": "RSA",
    "rsa-oaep-256": "RSA",
    "rsa-pss": "RSA",
    "rsa-oaep": "RSA",
    "rsassa-pkcs1-v1_5": "RSA",
    "ec": "ECDSA",
    "ecdsa": "ECDSA",
    "ecdh": "ECDH",
    "ed25519": "EdDSA",
    "ed448": "EdDSA",
    "eddsa": "EdDSA",
    "x25519": "X25519",
    "x448": "X448",
    "xdh": "X25519",
    "dsa": "DSA",
    "dh": "DH",
    "diffiehellman": "DH",
}


def normalize_algorithm(raw: str) -> str:
    low = raw.lower()
    if low in ALG_ALIASES:
        return ALG_ALIASES[low]
    if re.fullmatch(r"(rs|ps)\d{3}|ssh-rsa", low):
        return "RSA"
    if re.fullmatch(r"es\d{3}k?|ecdsa-sha2-nistp\d+", low):
        return "ECDSA"
    if low.startswith("rsa-sha2-"):
        return "RSA"
    if low.startswith("ecdh-sha2-") or low.startswith("curve25519-sha256"):
        return "ECDH" if low.startswith("ecdh") else "X25519"
    if low.startswith("diffie-hellman-group"):
        return "DH"
    if low in {"ssh-ed25519", "eddsa"}:
        return "EdDSA"
    if low == "ssh-dss":
        return "DSA"
    if low in {"desede", "tripledes", "3des"}:
        return "3DES"
    if low == "arc4":
        return "RC4"
    if low.startswith("crypto/mlkem"):
        return "ML-KEM"
    m = re.fullmatch(r"ml[-_]?(kem|dsa)[-_]?(\d+)?", low)
    if m:
        return f"ML-{m.group(1).upper()}" + (f"-{m.group(2)}" if m.group(2) else "")
    if low.startswith("kyber"):
        return "Kyber (pre-standard ML-KEM)"
    if low.startswith("dilithium"):
        return "Dilithium (pre-standard ML-DSA)"
    hybrids = {
        "x25519mlkem768": "X25519MLKEM768",
        "secp256r1mlkem768": "SecP256r1MLKEM768",
        "secp384r1mlkem1024": "SecP384r1MLKEM1024",
    }
    if low in hybrids:
        return hybrids[low]
    if low.startswith("falcon"):
        return "Falcon (FN-DSA)"
    if low.startswith("sphincs") or re.fullmatch(r"slh[-_]?dsa", low):
        return "SLH-DSA"
    if low == "liboqs":
        return "liboqs"
    if low in {"md5", "sha1", "sha-1"}:
        return "SHA-1" if low != "md5" else "MD5"
    return raw if any(ch.isdigit() for ch in raw) and "-" in raw else raw.upper()


def primitive_for(algorithm: str) -> str:
    return {
        "RSA": "pke",
        "ECDSA": "signature",
        "EdDSA": "signature",
        "DSA": "signature",
        "ECDH": "key-agree",
        "X25519": "key-agree",
        "X448": "key-agree",
        "DH": "key-agree",
    }.get(algorithm, "other")


def recommendation_for(primitive: str) -> str:
    return {"signature": SIG, "key-agree": KEX, "kem": KEX, "pke": PKE}.get(primitive, "")


QV = "quantum-vulnerable"

RULES: list[Rule] = [
    # -- Python ----------------------------------------------------------------
    Rule(
        "py-rsa",
        "RSA",
        "pke",
        QV,
        "high",
        _r(
            r"rsa\.generate_private_key|\bRSA\.(generate|import_key|importKey)\b|"
            r"from\s+Crypto\.PublicKey\s+import\s+RSA|^\s*import\s+rsa\b|padding\.(PSS|OAEP|PKCS1v15)\b|"
            r"\bRSA(Private|Public)Key\b"
        ),
        ("python",),
        PKE,
    ),
    Rule(
        "py-ecdsa",
        "ECDSA",
        "signature",
        QV,
        "high",
        _r(
            r"ec\.generate_private_key|ec\.ECDSA\(|\bECC\.(generate|import_key)\b|"
            r"from\s+ecdsa\s+import|\bSigningKey\.generate\(|ec\.SECP\d+[RK]1\b|(?<![\w.])ECDSA\(|"
            r"\bEllipticCurve(Private|Public)Key\b"
        ),
        ("python",),
        SIG,
    ),
    Rule("py-ecdh", "ECDH", "key-agree", QV, "high", _r(r"ec\.ECDH\(\)"), ("python",), KEX),
    Rule(
        "py-eddsa",
        "EdDSA",
        "signature",
        QV,
        "high",
        _r(r"\bEd(25519|448)Private(Key|key)\b|nacl\.signing\.SigningKey"),
        ("python",),
        SIG,
    ),
    Rule(
        "py-xdh",
        "X25519",
        "key-agree",
        QV,
        "high",
        _r(r"\bX(25519|448)PrivateKey\b|nacl\.public\.PrivateKey"),
        ("python",),
        KEX,
    ),
    Rule(
        "py-dsa-dh",
        "{1}",
        "signature",
        QV,
        "high",
        _r(r"\b(dsa|dh)\.generate_(private_key|parameters)"),
        ("python",),
        SIG,
    ),
    # -- JavaScript / TypeScript ----------------------------------------------
    Rule(
        "js-generate-keypair",
        "{2}",
        "other",
        QV,
        "high",
        _r(r"generateKeyPair(Sync)?\(\s*['\"](rsa-pss|rsa|ec|ed25519|ed448|x25519|x448|dsa|dh)['\"]", re.I),
        ("javascript",),
    ),
    Rule(
        "js-sign-rsa",
        "RSA",
        "signature",
        QV,
        "high",
        _r(r"create(Sign|Verify)\(\s*['\"]RSA-SHA\d+['\"]", re.I),
        ("javascript",),
        SIG,
    ),
    Rule("js-ecdh", "ECDH", "key-agree", QV, "high", _r(r"createECDH\("), ("javascript",), KEX),
    Rule("js-dh", "DH", "key-agree", QV, "high", _r(r"createDiffieHellman(Group)?\("), ("javascript",), KEX),
    Rule(
        "js-webcrypto",
        "{1}",
        "other",
        QV,
        "high",
        _r(r"['\"`](RSA-OAEP(?:-256)?|RSA-PSS|RSASSA-PKCS1-v1_5|ECDSA|ECDH|Ed25519|X25519)['\"`]"),
        ("javascript",),
    ),
    Rule(
        "js-forge",
        "{1}",
        "other",
        QV,
        "high",
        _r(r"\b(?:forge\.(?:pki\.)?|pki\.)(rsa|ed25519)\b"),
        ("javascript",),
    ),
    Rule(
        "jwt-alg-literal",
        "{1}",
        "signature",
        QV,
        "high",
        _r(r"['\"`]((?:RS|PS|ES)(?:256|384|512)|ES256K|EdDSA)['\"`]"),
        CODE_LANGS,
        SIG,
    ),
    Rule(
        "js-jwt-alg",
        "{1}",
        "signature",
        QV,
        "high",
        _r(r"alg(?:orithm)?s?\s*:\s*\[?\s*['\"]((?:RS|PS|ES)(?:256|384|512))['\"]"),
        ("javascript",),
        SIG,
    ),
    Rule(
        "js-libs",
        "{1}",
        "other",
        QV,
        "medium",
        _r(r"(?:require\(|from\s+)['\"](node-forge|node-rsa|elliptic|tweetnacl)['\"]"),
        ("javascript",),
    ),
    Rule(
        "ssh-alg-literal",
        "{1}",
        "other",
        QV,
        "medium",
        _r(
            r"['\"`](ssh-rsa|rsa-sha2-(?:256|512)|ssh-ed25519|ecdsa-sha2-nistp\d+|ecdh-sha2-nistp\d+|"
            r"curve25519-sha256|diffie-hellman-group[\w-]+)(?:@[\w.]+)?['\"`]"
        ),
        CODE_LANGS,
    ),
    # -- Go --------------------------------------------------------------------
    Rule("go-stdlib", "{1}", "other", QV, "high", _r(r"\"crypto/(rsa|ecdsa|ecdh|ed25519|dsa)\""), ("go",)),
    Rule(
        "go-x25519",
        "X25519",
        "key-agree",
        QV,
        "high",
        _r(r"\"golang\.org/x/crypto/(curve25519|nacl/box)\""),
        ("go",),
        KEX,
    ),
    Rule(
        "go-elliptic",
        "ECDSA",
        "signature",
        QV,
        "medium",
        _r(r"elliptic\.P(224|256|384|521)\(\)"),
        ("go",),
        SIG,
    ),
    # -- Java / Kotlin / Scala ---------------------------------------------------
    Rule(
        "java-keypair",
        "{1}",
        "other",
        QV,
        "high",
        _r(r"KeyPairGenerator\.getInstance\(\s*\"(RSA|EC|DSA|DH|DiffieHellman|Ed25519|EdDSA|X25519|XDH)\""),
        ("java",),
    ),
    Rule(
        "java-signature",
        "{1}",
        "signature",
        QV,
        "high",
        _r(r"Signature\.getInstance\(\s*\"\w*with(RSA|ECDSA|DSA)(andMGF1)?\""),
        ("java",),
        SIG,
    ),
    Rule(
        "java-keyagreement",
        "{1}",
        "key-agree",
        QV,
        "high",
        _r(r"KeyAgreement\.getInstance\(\s*\"(ECDH|DH|DiffieHellman|X25519|XDH)\""),
        ("java",),
        KEX,
    ),
    Rule("java-cipher-rsa", "RSA", "pke", QV, "high", _r(r"Cipher\.getInstance\(\s*\"RSA"), ("java",), PKE),
    # -- C / C++ / Objective-C (OpenSSL and friends) ----------------------------
    Rule(
        "c-openssl-rsa",
        "RSA",
        "pke",
        QV,
        "high",
        _r(r"\b(RSA_generate_key(_ex)?|RSA_new|RSA_sign|RSA_public_encrypt|EVP_PKEY_RSA(_PSS)?)\b"),
        ("c",),
        PKE,
    ),
    Rule(
        "c-openssl-ec",
        "ECDSA",
        "signature",
        QV,
        "high",
        _r(
            r"\b(EC_KEY_new_by_curve_name|ECDSA_(sign|do_sign|verify)|EVP_PKEY_EC|NID_X9_62_prime256v1|NID_secp(384|521)r1)\b"
        ),
        ("c",),
        SIG,
    ),
    Rule("c-openssl-eddsa", "EdDSA", "signature", QV, "high", _r(r"\bEVP_PKEY_ED(25519|448)\b"), ("c",), SIG),
    Rule(
        "c-openssl-kex",
        "{1}",
        "key-agree",
        QV,
        "high",
        _r(r"\b(DH)_new\b|\bEVP_PKEY_(X25519|X448|DH)\b|\b(ECDH)_compute_key\b"),
        ("c",),
        KEX,
    ),
    # -- Rust -----------------------------------------------------------------------
    Rule(
        "rust-rsa",
        "RSA",
        "pke",
        QV,
        "high",
        _r(r"\bRsa(Private|Public)Key\b|\buse\s+rsa::|ring::signature::RSA_"),
        ("rust",),
        PKE,
    ),
    Rule(
        "rust-ec",
        "ECDSA",
        "signature",
        QV,
        "high",
        _r(r"\buse\s+(p256|p384|k256)::|ring::signature::ECDSA_"),
        ("rust",),
        SIG,
    ),
    Rule(
        "rust-eddsa",
        "EdDSA",
        "signature",
        QV,
        "high",
        _r(r"\bed25519_dalek\b|ring::signature::ED25519"),
        ("rust",),
        SIG,
    ),
    Rule("rust-x25519", "X25519", "key-agree", QV, "high", _r(r"\bx25519_dalek\b"), ("rust",), KEX),
    # -- C# ---------------------------------------------------------------------------
    Rule(
        "cs-asymmetric",
        "{1}",
        "other",
        QV,
        "high",
        _r(r"\b(RSA|ECDsa|ECDiffieHellman|DSA)\.Create\(|\b(RSA|DSA)CryptoServiceProvider\b"),
        ("csharp",),
    ),
    # -- Keys, certificates, SSH ------------------------------------------------------
    Rule(
        "pem-private-key", "{1}", "other", QV, "high", _r(r"-----BEGIN (RSA|EC|DSA) PRIVATE KEY-----"), (ANY,)
    ),
    Rule(
        "ssh-key",
        "{1}",
        "signature",
        QV,
        "medium",
        _r(r"\b(ssh-rsa|ssh-dss|ecdsa-sha2-nistp\d+|ssh-ed25519)\s+AAAA"),
        (ANY,),
        SIG,
    ),
    Rule(
        "ssh-kex-classical",
        "ECDH",
        "key-agree",
        QV,
        "medium",
        _r(r"^\s*KexAlgorithms\s+(?!.*(mlkem|sntrup)).*(curve25519|ecdh|diffie-hellman)", re.I),
        (ANY,),
        KEX,
    ),
    # -- TLS configuration --------------------------------------------------------------
    Rule(
        "tls-groups-classical",
        "ECDH",
        "key-agree",
        QV,
        "medium",
        _r(
            r"^\s*(ssl_ecdh_curve|ssl_conf_command\s+Groups|Groups|Curves|ecdhCurve|"
            r"SSLOpenSSLConfCmd\s+(Curves|Groups))\b\s*[=:]?\s*(?!.*MLKEM)(?=.*(X25519|P-?256|P-?384|secp|prime256))",
            re.I,
        ),
        ("config",),
        KEX,
    ),
    # -- CNSA 2.0 gaps and legacy ----------------------------------------------------------
    Rule(
        "aes-128",
        "AES-128",
        "block-cipher",
        "cnsa2-gap",
        "low",
        _r(r"\b(AES[-_]?128|aes128|AES_128_(GCM|CBC|CTR))\b", re.I),
        CODE_LANGS + ("config",),
        AES,
    ),
    Rule(
        "legacy-cipher",
        "{1}",
        "block-cipher",
        "legacy",
        "low",
        _r(r"\b(DES|3DES|TripleDES|DESede|RC4|ARC4|Blowfish)\b(?!\w)"),
        CODE_LANGS,
        LEGACY,
    ),
    Rule(
        "legacy-hash",
        "{1}",
        "hash",
        "legacy",
        "info",
        _r(r"\b(md5|MD5|sha1|SHA1|SHA-1)\s*\("),
        CODE_LANGS,
        LEGACY,
    ),
    # -- Quantum-safe (positive signals) --------------------------------------------------
    Rule(
        "pqc-algorithm",
        "{1}",
        "other",
        "quantum-safe",
        "info",
        _r(
            r"\b(ML[-_]?KEM[-_]?(?:512|768|1024)?|MLKEM\d*|Kyber(?:512|768|1024)?|ML[-_]?DSA[-_]?(?:44|65|87)?|"
            r"MLDSA\d*|Dilithium[2-5]?|SLH[-_]?DSA|SPHINCS\+?|FN[-_]?DSA|Falcon[-_]?(?:512|1024)|"
            r"X25519MLKEM768|SecP256r1MLKEM768|mlkem768x25519-sha256|sntrup761x25519-sha512|"
            r"\bLMS\b|\bXMSS\b|liboqs|crypto/mlkem)\b"
        ),
        (ANY,),
    ),
]

# Dependency manifests: libraries that provide cryptography. Informational —
# their presence tells you where to look, not that something is wrong.
MANIFESTS = {
    "requirements.txt",
    "requirements-dev.txt",
    "pyproject.toml",
    "Pipfile",
    "setup.py",
    "setup.cfg",
    "package.json",
    "go.mod",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "Cargo.toml",
    "Gemfile",
    "composer.json",
    "packages.config",
}
CRYPTO_LIBS = {
    # classical
    "cryptography": "classical",
    "pycryptodome": "classical",
    "pycryptodomex": "classical",
    "rsa": "classical",
    "ecdsa": "classical",
    "paramiko": "classical",
    "pyopenssl": "classical",
    "pyjwt": "classical",
    "python-jose": "classical",
    "pynacl": "classical",
    "node-forge": "classical",
    "jsonwebtoken": "classical",
    "elliptic": "classical",
    "node-rsa": "classical",
    "jose": "classical",
    "tweetnacl": "classical",
    "golang.org/x/crypto": "classical",
    "bcprov-jdk18on": "pqc-capable",
    "bcprov-jdk15on": "classical",
    "nimbus-jose-jwt": "classical",
    "ring": "classical",
    "p256": "classical",
    "ed25519-dalek": "classical",
    "openssl": "classical",
    "rustls": "pqc-capable",
    # post-quantum capable
    "liboqs-python": "pqc-capable",
    "oqs": "pqc-capable",
    "pqcrypto": "pqc-capable",
    "@noble/post-quantum": "pqc-capable",
    "ml-kem": "pqc-capable",
    "ml-dsa": "pqc-capable",
    "pqcrypto-mlkem": "pqc-capable",
    "github.com/cloudflare/circl": "pqc-capable",
}
