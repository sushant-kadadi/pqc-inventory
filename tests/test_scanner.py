import json
import shutil
from pathlib import Path

import pytest

from pqc_inventory.cli import main
from pqc_inventory.formats import to_cbom, to_markdown, to_sarif
from pqc_inventory.rules import normalize_algorithm
from pqc_inventory.scanner import scan

FIXTURE = Path(__file__).parent / "fixtures" / "sample"


@pytest.fixture(scope="module")
def result():
    return scan(FIXTURE)


def hits(result, path):
    return {(f.algorithm, f.category) for f in result.findings if f.path == path}


@pytest.mark.parametrize(
    "path, expected",
    [
        (
            "py/signing.py",
            {
                ("RSA", "quantum-vulnerable"),
                ("ECDSA", "quantum-vulnerable"),
                ("EdDSA", "quantum-vulnerable"),
                ("ECDH", "quantum-vulnerable"),
                ("AES-128", "cnsa2-gap"),
                ("MD5", "legacy"),
            },
        ),
        (
            "js/auth.ts",
            {("RSA", "quantum-vulnerable"), ("ECDH", "quantum-vulnerable"), ("ECDSA", "quantum-vulnerable")},
        ),
        (
            "go/main.go",
            {("RSA", "quantum-vulnerable"), ("ECDSA", "quantum-vulnerable"), ("ML-KEM", "quantum-safe")},
        ),
        (
            "java/Signer.java",
            {
                ("RSA", "quantum-vulnerable"),
                ("ECDSA", "quantum-vulnerable"),
                ("ECDH", "quantum-vulnerable"),
                ("3DES", "legacy"),
            },
        ),
        ("c/tls.c", {("RSA", "quantum-vulnerable"), ("ECDSA", "quantum-vulnerable")}),
        ("py/pqc.py", {("ML-KEM-1024", "quantum-safe"), ("ML-DSA-87", "quantum-safe")}),
        ("config/hybrid.conf", {("X25519MLKEM768", "quantum-safe")}),
        ("config/sshd_config", {("ECDH", "quantum-vulnerable")}),
        ("keys/deploy.pub", {("EdDSA", "quantum-vulnerable")}),
    ],
)
def test_detects_algorithms(result, path, expected):
    assert hits(result, path) == expected


def test_classical_tls_groups_flagged_but_hybrid_is_not(result):
    nginx = [f for f in result.findings if f.path == "config/nginx.conf"]
    assert [f.rule_id for f in nginx] == ["tls-groups-classical"]
    assert not [
        f for f in result.findings if f.path == "config/hybrid.conf" and f.category == "quantum-vulnerable"
    ]


def test_certificates_and_keys_are_parsed(result):
    cert = next(f for f in result.findings if f.path == "keys/server.crt")
    assert cert.algorithm == "RSA" and "RSA-2048" in cert.detail and "expires" in cert.detail
    key = next(f for f in result.findings if f.path == "keys/signing.key")
    assert "secp256r1 private key" in key.detail
    # Parsed key files aren't double-counted by the PEM text rule.
    assert len([f for f in result.findings if f.path == "keys/signing.key"]) == 1


def test_ignore_marker_and_manifests(result):
    ignored_line = next(
        i
        for i, ln in enumerate((FIXTURE / "py" / "signing.py").read_text().splitlines(), 1)
        if "pqc-ignore" in ln
    )
    assert not [f for f in result.findings if f.path == "py/signing.py" and f.line == ignored_line]
    libs = {f.algorithm: f.detail for f in result.by_category("crypto-library")}
    assert libs["cryptography"] == "classical crypto library"
    assert libs["liboqs-python"] == "post-quantum capable"
    assert "requests" not in libs
    # A library name in a manifest is not counted as quantum-safe usage.
    assert not [f for f in result.by_category("quantum-safe") if f.path == "requirements.txt"]


def test_readiness(result):
    s = result.summary()
    assert s["counts"]["quantum-safe"] == 4
    assert s["readiness"] == round(4 / (4 + s["counts"]["quantum-vulnerable"]), 3)


@pytest.mark.parametrize(
    "raw, norm",
    [
        ("RS256", "RSA"),
        ("ES384", "ECDSA"),
        ("ssh-ed25519", "EdDSA"),
        ("ecdsa-sha2-nistp256", "ECDSA"),
        ("DESede", "3DES"),
        ("ec", "ECDSA"),
        ("x25519", "X25519"),
        ("ML-KEM-1024", "ML-KEM-1024"),
    ],
)
def test_normalize(raw, norm):
    assert normalize_algorithm(raw) == norm


def test_cbom_structure(result):
    bom = to_cbom(result, "sample")
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
    rsa = next(c for c in bom["components"] if c["name"] == "RSA" and c["type"] == "cryptographic-asset")
    props = rsa["cryptoProperties"]["algorithmProperties"]
    assert props["nistQuantumSecurityLevel"] == 0
    assert rsa["evidence"]["occurrences"][0]["line"] >= 1
    try:
        from cyclonedx.schema import SchemaVersion
        from cyclonedx.validation.json import JsonStrictValidator
    except ImportError:
        pytest.skip("cyclonedx-python-lib not installed")
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(bom)) is None


def test_sarif_only_reports_problems(result):
    sarif = to_sarif(result)
    results = sarif["runs"][0]["results"]
    assert results and all(
        r["ruleId"].split("/")[0] in ("quantum-vulnerable", "cnsa2-gap", "legacy") for r in results
    )
    assert all("pqcInventory/v1" in r["partialFingerprints"] for r in results)


def test_markdown_groups_and_recommends(result):
    md = to_markdown(result)
    assert "## Migration priorities" in md and "ML-DSA-87" in md and "ML-KEM-1024" in md


def test_skip_tests(tmp_path):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_keys.py").write_text("k = rsa.generate_private_key(65537, 2048)\n")
    (tmp_path / "app.py").write_text("k = rsa.generate_private_key(65537, 2048)\n")
    assert len(scan(tmp_path).by_category("quantum-vulnerable")) == 2
    assert len(scan(tmp_path, skip_tests=True).by_category("quantum-vulnerable")) == 1


def test_pqcignore(tmp_path):
    (tmp_path / "legacy").mkdir()
    (tmp_path / "legacy" / "old.py").write_text("k = rsa.generate_private_key(65537, 2048)\n")
    (tmp_path / ".pqcignore").write_text("legacy/\n")
    assert scan(tmp_path).by_category("quantum-vulnerable") == []


def test_cli_gate_any_and_baseline(tmp_path, capsys):
    repo = tmp_path / "repo"
    shutil.copytree(FIXTURE, repo)
    assert main(["scan", str(repo), "--fail-on", "any", "--format", "json"]) == 1
    assert main(["baseline", str(repo)]) == 0
    assert (repo / ".pqc-baseline.json").exists()
    # Nothing new since the baseline: gate passes.
    assert main(["scan", str(repo), "--fail-on", "new"]) == 0
    # Introduce a new quantum-vulnerable use: gate fails and names it.
    (repo / "py" / "new.py").write_text("k = ec.generate_private_key(ec.SECP384R1())\n")
    assert main(["scan", str(repo), "--fail-on", "new"]) == 1
    assert "py/new.py:1" in capsys.readouterr().err


def test_cli_output_dir(tmp_path):
    out = tmp_path / "out"
    assert main(["scan", str(FIXTURE), "--output-dir", str(out)]) == 0
    assert {p.name for p in out.iterdir()} == {
        "pqc-inventory.json",
        "cbom.cdx.json",
        "pqc-inventory.sarif",
        "pqc-inventory.md",
    }


def test_real_world_js_and_ssh_patterns(tmp_path):
    (tmp_path / "jwt.js").write_text(
        "const PUB_KEY_ALGS = ['RS256', 'RS384'];\n"
        "await crypto.subtle.decrypt('RSA-OAEP', key, data);\n"
        "var kp = forge.pki.rsa.generateKeyPair(2048);\n"
    )
    (tmp_path / "kex.py").write_text('KEX = ["ecdh-sha2-nistp256", "mlkem768x25519-sha256"]\n')
    r = scan(tmp_path)
    assert {(f.path, f.algorithm) for f in r.by_category("quantum-vulnerable")} == {
        ("jwt.js", "RSA"),
        ("kex.py", "ECDH"),
    }
    assert len([f for f in r.findings if f.path == "jwt.js"]) == 3
    assert len(r.by_category("quantum-safe")) == 1
