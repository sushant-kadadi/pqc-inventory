"""Inspect key and certificate files.

Uses the `cryptography` package when it's installed to report the real key
type and size (and certificate expiry, which matters for migration planning).
Without it, PEM headers are still caught by the text rules.
"""

from __future__ import annotations

from pathlib import Path

from .rules import KEX, PKE, SIG


def _finding(rel: str, algorithm: str, primitive: str, detail: str, line: int = 1):
    from .scanner import Finding, _fingerprint

    rec = {"signature": SIG, "key-agree": KEX}.get(primitive, PKE)
    quantum_safe = algorithm.upper().startswith(("ML-", "SLH-"))
    return Finding(
        "key-material",
        "quantum-safe" if quantum_safe else "quantum-vulnerable",
        "info" if quantum_safe else "high",
        algorithm,
        primitive,
        rel,
        line,
        detail,
        "" if quantum_safe else rec,
        detail=detail,
        fingerprint=_fingerprint("key-material", rel, detail),
    )


def _describe_key(key) -> tuple[str, str, str]:
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa, x448, x25519

    if isinstance(key, (rsa.RSAPublicKey, rsa.RSAPrivateKey)):
        return "RSA", "pke", f"RSA-{key.key_size}"
    if isinstance(key, (ec.EllipticCurvePublicKey, ec.EllipticCurvePrivateKey)):
        return "ECDSA", "signature", f"ECDSA {key.curve.name}"
    if isinstance(
        key,
        (ed25519.Ed25519PublicKey, ed25519.Ed25519PrivateKey, ed448.Ed448PublicKey, ed448.Ed448PrivateKey),
    ):
        return "EdDSA", "signature", "EdDSA"
    if isinstance(
        key, (x25519.X25519PublicKey, x25519.X25519PrivateKey, x448.X448PublicKey, x448.X448PrivateKey)
    ):
        return "X25519", "key-agree", "X25519/X448"
    if isinstance(key, (dsa.DSAPublicKey, dsa.DSAPrivateKey)):
        return "DSA", "signature", f"DSA-{key.key_size}"
    return type(key).__name__, "other", type(key).__name__


def inspect_key_file(path: Path, rel: str) -> list:
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
    except ImportError:
        return []
    try:
        data = path.read_bytes()
    except OSError:
        return []
    if len(data) > 1_000_000:
        return []

    findings = []
    # Certificates (PEM bundles may hold several)
    certs = []
    try:
        certs = (
            x509.load_pem_x509_certificates(data)
            if b"BEGIN CERTIFICATE" in data
            else [x509.load_der_x509_certificate(data)]
        )
    except Exception:  # noqa: BLE001 - not a certificate
        certs = []
    for cert in certs:
        try:
            alg, prim, desc = _describe_key(cert.public_key())
        except Exception:  # noqa: BLE001 - unsupported (possibly post-quantum) key type
            alg, prim, desc = "unknown", "other", "unrecognized public key"
        expiry = cert.not_valid_after_utc.date().isoformat()
        subject = cert.subject.rfc4514_string()[:80]
        findings.append(
            _finding(
                rel,
                alg,
                "signature" if prim == "pke" else prim,
                f"certificate {subject}: {desc}, expires {expiry}",
            )
        )
    if certs:
        return findings

    # Private and public keys
    loaders = (
        lambda d: serialization.load_pem_private_key(d, password=None),
        lambda d: serialization.load_pem_public_key(d),
        lambda d: serialization.load_der_private_key(d, password=None),
        lambda d: serialization.load_der_public_key(d),
        lambda d: serialization.load_ssh_private_key(d, password=None),
    )
    for load in loaders:
        try:
            key = load(data)
        except Exception:  # noqa: BLE001 - try the next format
            continue
        alg, prim, desc = _describe_key(key)
        private = "Private" in type(key).__name__
        detail = f"{desc} {'private key (secret committed to the repo?)' if private else 'public key'}"
        findings.append(_finding(rel, alg, prim, detail))
        break
    return findings
