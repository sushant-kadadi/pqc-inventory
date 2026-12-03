"""Walk a directory and apply the rules."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .rules import (
    ANY,
    CRYPTO_LIBS,
    LANG_EXT,
    MANIFESTS,
    RULES,
    SEVERITY_ORDER,
    Rule,
    primitive_for,
    recommendation_for,
)

DEFAULT_EXCLUDES = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "vendor",
    "third_party",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    "dist",
    "build",
    "target",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".next",
}
# Not .md: documentation mentions algorithms without using them.
TEXT_EXT_EXTRA = {".pem", ".crt", ".cer", ".key", ".pub", ".txt", ".sh", ".xml", ""}
KEY_FILE_EXT = {".pem", ".crt", ".cer", ".key", ".der", ".p12", ".pfx"}
MAX_FILE_BYTES = 2_000_000
IGNORE_MARKER = "pqc-ignore"
TEST_PATTERNS = [
    "tests/*",
    "test/*",
    "*/tests/*",
    "*/test/*",
    "testdata/*",
    "*/testdata/*",
    "*_test.go",
    "test_*.py",
    "*/test_*.py",
    "*_test.py",
    "*.test.[jt]s",
    "*.spec.[jt]s",
    "*.test.[jt]sx",
    "*.spec.[jt]sx",
    "*Test.java",
    "*Tests.java",
]


@dataclass
class Finding:
    rule_id: str
    category: str
    severity: str
    algorithm: str
    primitive: str
    path: str
    line: int
    snippet: str
    recommendation: str = ""
    detail: str = ""
    fingerprint: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanResult:
    root: str
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0

    def by_category(self, category: str) -> list[Finding]:
        return [f for f in self.findings if f.category == category]

    @property
    def readiness(self) -> float | None:
        """Share of public-key crypto findings that are already quantum-safe."""
        safe = len(self.by_category("quantum-safe"))
        vulnerable = len(self.by_category("quantum-vulnerable"))
        return None if safe + vulnerable == 0 else round(safe / (safe + vulnerable), 3)

    def summary(self) -> dict:
        cats = ["quantum-vulnerable", "cnsa2-gap", "legacy", "quantum-safe", "crypto-library"]
        return {
            "files_scanned": self.files_scanned,
            "counts": {c: len(self.by_category(c)) for c in cats},
            "algorithms": sorted({f.algorithm for f in self.by_category("quantum-vulnerable")}),
            "readiness": self.readiness,
        }

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "summary": self.summary(),
            "findings": [f.to_dict() for f in self.findings],
        }


def _fingerprint(rule_id: str, path: str, text: str) -> str:
    normalized = re.sub(r"\s+", " ", text.strip())
    return hashlib.sha256(f"{rule_id}|{path}|{normalized}".encode()).hexdigest()[:16]


def _lang_for(path: Path) -> str | None:
    ext = path.suffix.lower()
    for lang, exts in LANG_EXT.items():
        if ext in exts:
            return lang
    return None


def load_ignore(root: Path) -> list[str]:
    f = root / ".pqcignore"
    if not f.exists():
        return []
    return [ln.strip() for ln in f.read_text().splitlines() if ln.strip() and not ln.startswith("#")]


def _ignored(rel: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(rel, p.rstrip("/") + "/*") for p in patterns)


def iter_files(root: Path, excludes: set[str], ignore: list[str]):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in excludes)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            rel = path.relative_to(root).as_posix()
            if _ignored(rel, ignore):
                continue
            yield path, rel


def _read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None
    return data.decode("utf-8", errors="replace")


def _rule_applies(rule: Rule, lang: str | None) -> bool:
    return ANY in rule.langs or (lang is not None and lang in rule.langs)


def scan_text(text: str, rel: str, lang: str | None) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    for lineno, line in enumerate(text.splitlines(), 1):
        if IGNORE_MARKER in line or len(line) > 2000:
            continue
        for rule in RULES:
            if not _rule_applies(rule, lang):
                continue
            m = rule.pattern.search(line)
            if not m or (rule.id, lineno) in seen:
                continue
            seen.add((rule.id, lineno))
            algorithm = rule.algorithm_for(m)
            primitive = rule.primitive if rule.primitive != "other" else primitive_for(algorithm)
            if rule.category == "quantum-safe":
                primitive = "kem" if re.search(r"KEM|Kyber|sntrup", algorithm, re.I) else "signature"
            rec = rule.recommendation or recommendation_for(primitive)
            findings.append(
                Finding(
                    rule.id,
                    rule.category,
                    rule.severity,
                    algorithm,
                    primitive,
                    rel,
                    lineno,
                    line.strip()[:200],
                    rec,
                    fingerprint=_fingerprint(rule.id, rel, line),
                )
            )
    return findings


def scan_manifest(text: str, rel: str) -> list[Finding]:
    findings = []
    for lineno, line in enumerate(text.splitlines(), 1):
        lowered = line.lower()
        for lib, kind in CRYPTO_LIBS.items():
            if re.search(rf"(?<![\w./@-]){re.escape(lib)}(?![\w-])", lowered):
                findings.append(
                    Finding(
                        "dependency",
                        "crypto-library",
                        "info",
                        lib,
                        "other",
                        rel,
                        lineno,
                        line.strip()[:200],
                        detail="post-quantum capable"
                        if kind == "pqc-capable"
                        else "classical crypto library",
                        fingerprint=_fingerprint("dependency", rel, lib),
                    )
                )
    return findings


def scan(
    root: str | Path, excludes: set[str] | None = None, inspect_certs: bool = True, skip_tests: bool = False
) -> ScanResult:
    root = Path(root).resolve()
    result = ScanResult(root=str(root))
    excludes = DEFAULT_EXCLUDES if excludes is None else excludes
    ignore = load_ignore(root) + (TEST_PATTERNS if skip_tests else [])
    from .certs import inspect_key_file  # local import: optional dependency

    for path, rel in iter_files(root, excludes, ignore):
        lang = _lang_for(path)
        ext = path.suffix.lower()
        if inspect_certs and ext in KEY_FILE_EXT:
            key_findings = inspect_key_file(path, rel)
            result.findings.extend(key_findings)
            result.files_scanned += 1
            # Parsed successfully (or binary): the structured finding replaces text matching.
            if key_findings or ext in {".der", ".p12", ".pfx"}:
                continue
        if lang is None and ext not in TEXT_EXT_EXTRA and path.name not in MANIFESTS:
            continue
        text = _read_text(path)
        if text is None:
            continue
        result.files_scanned += 1
        if path.name in MANIFESTS:
            result.findings.extend(scan_manifest(text, rel))
            continue
        if path.name.endswith(".lock") or path.name == "package-lock.json":
            continue
        result.findings.extend(scan_text(text, rel, lang))

    result.findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.path, f.line))
    return result


def load_result(path: str | Path) -> ScanResult:
    data = json.loads(Path(path).read_text())
    res = ScanResult(root=data.get("root", ""))
    res.findings = [Finding(**f) for f in data.get("findings", [])]
    res.files_scanned = data.get("summary", {}).get("files_scanned", 0)
    return res
