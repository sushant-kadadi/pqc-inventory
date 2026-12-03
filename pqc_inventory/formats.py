"""Output formats: CycloneDX 1.6 CBOM, SARIF 2.1.0, Markdown and plain text."""

from __future__ import annotations

import json
import uuid
from collections import defaultdict
from datetime import datetime, timezone

from . import __version__
from .scanner import Finding, ScanResult

TOOL_URL = "https://github.com/sushant-kadadi/pqc-inventory"
REPORTABLE = ("quantum-vulnerable", "cnsa2-gap", "legacy")
CATEGORY_LABEL = {
    "quantum-vulnerable": "Quantum-vulnerable",
    "cnsa2-gap": "CNSA 2.0 gap",
    "legacy": "Legacy / already weak",
    "quantum-safe": "Quantum-safe",
    "crypto-library": "Crypto library",
}

SHORT_REC = {
    "signature": "ML-DSA-87 (LMS/XMSS for firmware signing)",
    "key-agree": "ML-KEM-1024 (hybrid X25519MLKEM768 in TLS now)",
    "kem": "ML-KEM-1024",
    "pke": "ML-KEM-1024 for key establishment, ML-DSA-87 for signatures",
    "block-cipher": "AES-256 (AES-256-GCM)",
    "hash": "SHA-384 or SHA-512",
}


def short_rec(f: Finding) -> str:
    return SHORT_REC.get(f.primitive, "Review; follow CNSA 2.0")


# NIST post-quantum security categories (0 = broken by a quantum computer).
NIST_LEVEL = {
    "RSA": 0,
    "ECDSA": 0,
    "ECDH": 0,
    "EdDSA": 0,
    "X25519": 0,
    "X448": 0,
    "DSA": 0,
    "DH": 0,
    "AES-128": 1,
    "ML-KEM-512": 1,
    "ML-KEM-768": 3,
    "ML-KEM-1024": 5,
    "ML-DSA-44": 2,
    "ML-DSA-65": 3,
    "ML-DSA-87": 5,
}
CRYPTO_FUNCTIONS = {
    "signature": ["sign", "verify"],
    "key-agree": ["keygen"],
    "kem": ["encapsulate", "decapsulate"],
    "pke": ["encrypt", "decrypt"],
    "block-cipher": ["encrypt", "decrypt"],
    "hash": ["digest"],
}


# -- CycloneDX CBOM -----------------------------------------------------------


def to_cbom(result: ScanResult, name: str | None = None) -> dict:
    groups: dict[tuple[str, str], list[Finding]] = defaultdict(list)
    for f in result.findings:
        if f.category == "crypto-library":
            continue
        groups[(f.algorithm, f.primitive)].append(f)

    components = []
    for (algorithm, primitive), items in sorted(groups.items()):
        ref = f"crypto/algorithm/{algorithm.lower().replace(' ', '-')}@{primitive}"
        props: dict = {
            "primitive": primitive if primitive != "other" else "unknown",
            "cryptoFunctions": CRYPTO_FUNCTIONS.get(primitive, ["other"]),
        }
        level = NIST_LEVEL.get(algorithm.upper(), NIST_LEVEL.get(algorithm))
        if level is not None:
            props["nistQuantumSecurityLevel"] = level
        components.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": ref,
                "name": algorithm,
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
                "properties": [
                    {"name": "pqc-inventory:category", "value": items[0].category},
                    {"name": "pqc-inventory:recommendation", "value": items[0].recommendation},
                ],
                "evidence": {
                    "occurrences": [
                        {"location": f.path, "line": f.line, "additionalContext": f.snippet[:120]}
                        for f in items
                    ]
                },
            }
        )
    for f in result.by_category("crypto-library"):
        components.append(
            {
                "type": "library",
                "bom-ref": f"lib/{f.algorithm}@{f.path}",
                "name": f.algorithm,
                "properties": [
                    {"name": "pqc-inventory:note", "value": f.detail},
                    {"name": "pqc-inventory:location", "value": f"{f.path}:{f.line}"},
                ],
            }
        )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {
                "components": [{"type": "application", "name": "pqc-inventory", "version": __version__}]
            },
            "component": {
                "type": "application",
                "name": name or result.root.rsplit("/", 1)[-1],
                "bom-ref": "root",
            },
        },
        "components": components,
    }


# -- SARIF ----------------------------------------------------------------------

SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note", "info": "note"}
SECURITY_SEVERITY = {"high": "7.5", "medium": "5.0", "low": "3.0", "info": "1.0"}


def to_sarif(result: ScanResult) -> dict:
    findings = [f for f in result.findings if f.category in REPORTABLE]
    rules: dict[str, dict] = {}
    results = []
    for f in findings:
        rid = f"{f.category}/{f.algorithm}".replace(" ", "-")
        if rid not in rules:
            rules[rid] = {
                "id": rid,
                "name": f"{CATEGORY_LABEL[f.category]} {f.algorithm}",
                "shortDescription": {"text": f"{CATEGORY_LABEL[f.category]}: {f.algorithm} ({f.primitive})"},
                "help": {"text": f.recommendation or "Review this use of cryptography."},
                "properties": {
                    "tags": ["security", "cryptography", "post-quantum", f.category],
                    "security-severity": SECURITY_SEVERITY[f.severity],
                },
            }
        results.append(
            {
                "ruleId": rid,
                "level": SARIF_LEVEL[f.severity],
                "message": {
                    "text": f"{f.algorithm} {f.primitive} use"
                    + (f" ({f.detail})" if f.detail else "")
                    + f". {f.recommendation}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.path},
                            "region": {"startLine": f.line},
                        }
                    }
                ],
                "partialFingerprints": {"pqcInventory/v1": f.fingerprint},
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "pqc-inventory",
                        "version": __version__,
                        "informationUri": TOOL_URL,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


# -- Markdown -----------------------------------------------------------------


def condense(findings: list[Finding]) -> list[tuple[Finding, int]]:
    """Group repeat hits of the same algorithm in the same file: (first finding, count)."""
    groups: dict[tuple[str, str, str], list[Finding]] = {}
    for f in findings:
        groups.setdefault((f.path, f.algorithm, f.primitive), []).append(f)
    return [(items[0], len(items)) for items in groups.values()]


def _pct(v: float | None) -> str:
    return "n/a" if v is None else f"{v * 100:.0f}%"


def to_markdown(result: ScanResult, new: list[Finding] | None = None, limit: int = 50) -> str:
    s = result.summary()
    c = s["counts"]
    lines = [
        "# Post-quantum crypto inventory",
        "",
        f"**Files scanned:** {s['files_scanned']} · **Quantum-vulnerable:** {c['quantum-vulnerable']} · "
        f"**CNSA 2.0 gaps:** {c['cnsa2-gap']} · **Legacy:** {c['legacy']} · "
        f"**Quantum-safe:** {c['quantum-safe']} · **PQC readiness:** {_pct(s['readiness'])}",
        "",
    ]
    if new is not None:
        lines += [f"**New quantum-vulnerable findings vs. baseline:** {len(new)}", ""]
    if s["algorithms"]:
        lines += ["**Quantum-vulnerable algorithms in use:** " + ", ".join(s["algorithms"]), ""]

    vulnerable = [f for f in result.findings if f.category in REPORTABLE]
    if vulnerable:
        by_alg: dict[str, list[Finding]] = defaultdict(list)
        for f in vulnerable:
            by_alg[f"{f.algorithm} ({f.primitive})"].append(f)
        lines += [
            "## Migration priorities",
            "",
            "| Algorithm | Category | Occurrences | Move to |",
            "|---|---|---|---|",
        ]
        for key, items in sorted(by_alg.items(), key=lambda kv: (-len(kv[1]), kv[0])):
            rec = short_rec(items[0])
            lines.append(f"| {key} | {CATEGORY_LABEL[items[0].category]} | {len(items)} | {rec} |")
        grouped = condense(vulnerable)
        files = len({f.path for f in vulnerable})
        lines += [
            "",
            f"## Findings ({len(vulnerable)} occurrences in {files} files)",
            "",
            "| Severity | Location | Algorithm | Evidence |",
            "|---|---|---|---|",
        ]
        for f, n in grouped[:limit]:
            ev = (f.detail or f.snippet).replace("|", "\\|")[:90]
            more = f" (+{n - 1} more in file)" if n > 1 else ""
            lines.append(f"| {f.severity} | `{f.path}:{f.line}` | {f.algorithm}{more} | `{ev}` |")
        if len(grouped) > limit:
            lines.append(f"\n_…and {len(grouped) - limit} more locations. See the CBOM or SARIF output._")
    else:
        lines.append("No quantum-vulnerable or weak cryptography found. 🎉")

    safe = result.by_category("quantum-safe")
    if safe:
        lines += ["", "## Already quantum-safe", ""]
        lines += [f"- `{f.path}:{f.line}`: {f.algorithm}" for f in safe[:20]]
    libs = result.by_category("crypto-library")
    if libs:
        lines += ["", "## Crypto libraries in dependencies", ""]
        lines += [f"- `{f.algorithm}` in `{f.path}` ({f.detail})" for f in libs[:30]]
    lines += [
        "",
        f"_Generated by [pqc-inventory]({TOOL_URL}) {__version__}. "
        "Recommendations follow NSA CNSA 2.0 (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384+)._",
    ]
    return "\n".join(lines) + "\n"


def to_text(result: ScanResult) -> str:
    s = result.summary()
    out = [f"Scanned {s['files_scanned']} files in {result.root}"]
    for f, n in condense([f for f in result.findings if f.category in REPORTABLE]):
        more = f" (+{n - 1} more)" if n > 1 else ""
        out.append(
            f"  [{f.severity:6}] {f.path}:{f.line}  {f.algorithm} ({f.primitive}){more}  "
            f"{(f.detail or f.snippet)[:70]}"
        )
    c = s["counts"]
    out.append(
        f"Quantum-vulnerable: {c['quantum-vulnerable']} · CNSA 2.0 gaps: {c['cnsa2-gap']} · "
        f"Legacy: {c['legacy']} · Quantum-safe: {c['quantum-safe']} · "
        f"PQC readiness: {_pct(s['readiness'])}"
    )
    return "\n".join(out)


def to_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2)
