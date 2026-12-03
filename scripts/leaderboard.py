"""Build results/README.md (the readiness snapshot) from results/<repo>/pqc-inventory.json."""

from __future__ import annotations

import json
import sys
from datetime import date
from pathlib import Path


def load(results: Path) -> list[dict]:
    rows = []
    for path in sorted(results.glob("*/pqc-inventory.json")):
        data = json.loads(path.read_text())
        s = data["summary"]
        findings = data["findings"]
        vulnerable = [f for f in findings if f["category"] == "quantum-vulnerable"]
        safe = [f for f in findings if f["category"] == "quantum-safe"]
        rows.append(
            {
                "slug": path.parent.name,
                "repo": path.parent.name.replace("__", "/"),
                "files": s["files_scanned"],
                "vulnerable": len(vulnerable),
                "vulnerable_files": len({f["path"] for f in vulnerable}),
                "safe": len(safe),
                "safe_files": len({f["path"] for f in safe}),
                "readiness": s["readiness"],
                "algorithms": s["algorithms"],
                "pqc_algorithms": sorted({f["algorithm"] for f in safe}),
            }
        )
    return sorted(rows, key=lambda r: (-r["safe_files"], -len(r["pqc_algorithms"]), r["repo"]))


def status(r: dict) -> str:
    if r["safe_files"]:
        return "🟢 PQC in progress"
    if r["vulnerable"]:
        return "⚪ Not started"
    return "– No public-key crypto found"


def render(rows: list[dict], run_date: str) -> str:
    lines = [
        "# Post-quantum readiness snapshot of popular open-source projects",
        "",
        f"_Scanned {run_date} with [pqc-inventory](https://github.com/sushant-kadadi/pqc-inventory) "
        "(default branch, tests excluded)._",
        "",
        "**How to read this.** This shows where post-quantum cryptography already appears in each "
        "project's source and where classical public-key crypto (RSA, ECDSA, ECDH, EdDSA) is still "
        "referenced. It is a snapshot of the ecosystem's progress, not a security ranking: TLS and SSH "
        "implementations must reference classical algorithms to stay compatible, and seeing them is "
        "expected even in projects that lead on post-quantum support.",
        "",
        "| Project | Status | Post-quantum algorithms seen (files) | Classical public-key refs (files) "
        "| Classical algorithms | Report |",
        "|---|---|---|---|---|---|",
    ]
    for r in rows:
        pq = ", ".join(r["pqc_algorithms"][:4]) or "none"
        more = f" +{len(r['pqc_algorithms']) - 4}" if len(r["pqc_algorithms"]) > 4 else ""
        pq_cell = f"{pq}{more} ({r['safe_files']})" if r["safe_files"] else "none"
        algs = ", ".join(a for a in r["algorithms"][:6] if a) or "none"
        link = f"[details]({r['slug']}/pqc-inventory.md)"
        lines.append(
            f"| [{r['repo']}](https://github.com/{r['repo']}) | {status(r)} | {pq_cell} | "
            f"{r['vulnerable']} ({r['vulnerable_files']}) | {algs} | {link} |"
        )
    started = sum(1 for r in rows if r["safe_files"])
    with_crypto = sum(1 for r in rows if r["safe_files"] or r["vulnerable"])
    lines += [
        "",
        f"**{started} of {with_crypto} projects** that use public-key crypto already reference "
        "post-quantum algorithms.",
        "",
        "Detection is pattern-based. If something looks wrong, please "
        "[open an issue](https://github.com/sushant-kadadi/pqc-inventory/issues).",
        "",
    ]
    return "\n".join(lines)


def main(results_dir: str = "results") -> None:
    root = Path(results_dir)
    rows = load(root)
    (root / "README.md").write_text(render(rows, date.today().isoformat()))
    print(f"Leaderboard of {len(rows)} projects written to {root / 'README.md'}")


if __name__ == "__main__":
    main(*sys.argv[1:])
