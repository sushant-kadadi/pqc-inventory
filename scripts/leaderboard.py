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
                "readiness": s["readiness"],
                "algorithms": s["algorithms"],
                "pqc_algorithms": sorted({f["algorithm"] for f in safe}),
            }
        )
    return sorted(rows, key=lambda r: (-(r["readiness"] or 0), r["vulnerable_files"]))


def pct(v):
    return "n/a" if v is None else f"{v * 100:.0f}%"


def render(rows: list[dict], run_date: str) -> str:
    lines = [
        "# Post-quantum readiness snapshot of popular open-source projects",
        "",
        f"_Scanned {run_date} with [pqc-inventory](https://github.com/sushant-kadadi/pqc-inventory) "
        "(default branch, tests excluded)._",
        "",
        "**How to read this.** *PQC readiness* is the share of public-key crypto references that are "
        "already post-quantum (ML-KEM, ML-DSA, hybrids). It reflects what's visible in source, not how "
        "secure a project is: protocol implementations like SSH or TLS servers naturally reference "
        "classical algorithms because they must support them, and many are actively adding "
        "post-quantum options. Treat this as a snapshot of where the ecosystem is, not a ranking of "
        "quality.",
        "",
        "| Project | PQC readiness | Post-quantum algorithms seen | Quantum-vulnerable refs "
        "(files) | Classical algorithms | Report |",
        "|---|---|---|---|---|---|",
    ]
    for r in rows:
        pq = ", ".join(r["pqc_algorithms"][:4]) or "none"
        algs = ", ".join(r["algorithms"][:6]) or "none"
        link = f"[details]({r['slug']}/pqc-inventory.md)"
        lines.append(
            f"| [{r['repo']}](https://github.com/{r['repo']}) | {pct(r['readiness'])} | {pq} | "
            f"{r['vulnerable']} ({r['vulnerable_files']}) | {algs} | {link} |"
        )
    started = sum(1 for r in rows if r["safe"])
    lines += [
        "",
        f"**{started} of {len(rows)} projects** already reference post-quantum algorithms.",
        "",
        "Found something wrong? Detection is pattern-based; please "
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
