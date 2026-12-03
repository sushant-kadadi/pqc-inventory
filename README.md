# pqc-inventory

**Find quantum-vulnerable cryptography in your code, configs, keys and dependencies. Generate a CBOM, and stop new quantum-vulnerable crypto from entering your codebase in CI.**

On Dec 2, 2026, the NSA [advised an immediate transition to post-quantum cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/) for National Security Systems, recommending CNSA 2.0 and a three-step start: **inventory** cryptographic dependencies, **assess** risk, then **triage and implement**. Every organization that follows that guidance hits the same first problem: *where is all our crypto?*

`pqc-inventory` answers that for a codebase in seconds, and keeps the answer true over time.

```
$ pqc-inventory scan .
Scanned 412 files in /src/payments
  [high  ] auth/jwt.py:41        ECDSA (signature) (+6 more)   EllipticCurvePrivateKey,
  [high  ] certs/api.crt:1       RSA (signature)               certificate CN=api.example.com: RSA-2048, expires 2027-03-01
  [high  ] svc/handshake.go:7    ECDH (key-agree)              "crypto/ecdh"
  [medium] deploy/nginx.conf:14  ECDH (key-agree)              ssl_ecdh_curve X25519:prime256v1;
  [low   ] crypto/box.py:22      AES-128 (block-cipher)        cipher = algorithms.AES128(key)
Quantum-vulnerable: 18 · CNSA 2.0 gaps: 1 · Legacy: 3 · Quantum-safe: 2 · PQC readiness: 10%
```
<sub>Illustrative output. See [`examples/sample-report.md`](examples/sample-report.md) for a real report generated from the test fixtures.</sub>

## Ecosystem snapshot

How far along are popular open-source projects? [**See the PQC readiness snapshot →**](results/README.md)
It covers 21 projects, including Kubernetes, Vault, OpenSSH, curl, Envoy and Keycloak, and is refreshed weekly by a [GitHub Actions workflow](.github/workflows/snapshot.yml). Kubernetes (10,000+ files) scans in about 30 seconds.

## What it finds

| Category | Examples | Why it matters |
|---|---|---|
| **Quantum-vulnerable** | RSA, ECDSA, ECDH, EdDSA, X25519, DSA, DH | Broken by a large quantum computer; data encrypted today can be harvested now and decrypted later |
| **CNSA 2.0 gap** | AES-128 | CNSA 2.0 requires 256-bit symmetric keys |
| **Legacy** | MD5, SHA-1, DES/3DES, RC4 | Already weak today; fix while you're in there |
| **Quantum-safe** ✅ | ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS, hybrid `X25519MLKEM768` | Counted toward your PQC readiness score |
| **Crypto libraries** | `cryptography`, `node-forge`, `golang.org/x/crypto`, BouncyCastle, liboqs | Where crypto enters through dependencies |

**Where it looks**

- **Source code:** Python, JavaScript/TypeScript, Go, Java/Kotlin/Scala, C/C++ (OpenSSL), Rust, C#. It looks for real API calls and types (`rsa.generate_private_key`, `KeyPairGenerator.getInstance("EC")`, `"crypto/ecdsa"`, JWT `RS256`/`ES256`), not just the word "RSA".
- **Keys and certificates:** parses PEM/DER keys and X.509 certificates for the real algorithm, key size and expiry, and flags private keys committed to the repo.
- **SSH:** `ssh-rsa`, `ecdsa-sha2-*`, `ssh-ed25519` keys, and classical-only `KexAlgorithms`.
- **TLS config:** nginx, Apache and OpenSSL key-exchange groups without a post-quantum hybrid.
- **Dependency manifests:** `requirements.txt`, `pyproject.toml`, `package.json`, `go.mod`, `pom.xml`, `build.gradle`, `Cargo.toml`, and more.

Every finding comes with a CNSA 2.0-aligned recommendation:

| You have | Move to (CNSA 2.0) |
|---|---|
| RSA / ECDSA / EdDSA signatures | **ML-DSA-87** (FIPS 204); **LMS or XMSS** for firmware and code signing |
| ECDH / X25519 / DH key exchange | **ML-KEM-1024** (FIPS 203); enable hybrid **X25519MLKEM768** in TLS as a first step |
| RSA encryption | KEM-based key establishment with **ML-KEM-1024** |
| AES-128 | **AES-256** |
| SHA-256 in CNSA contexts | **SHA-384 / SHA-512** |

## Quick start

```bash
pip install git+https://github.com/sushant-kadadi/pqc-inventory.git

pqc-inventory scan .                         # human-readable summary
pqc-inventory scan . --output-dir reports/   # JSON + CBOM + SARIF + Markdown
pqc-inventory scan . --skip-tests            # ignore test keys and fixtures
```

### Outputs

| Format | File | Use it for |
|---|---|---|
| **CycloneDX 1.6 CBOM** | `cbom.cdx.json` | A Cryptography Bill of Materials: the standard format for crypto inventories, next to your SBOM |
| **SARIF 2.1.0** | `pqc-inventory.sarif` | GitHub code scanning alerts, inline on pull requests |
| **Markdown** | `pqc-inventory.md` | Migration priorities for humans, and the GitHub job summary |
| **JSON** | `pqc-inventory.json` | Dashboards and your own tooling |

The CBOM is validated against the official CycloneDX 1.6 schema in CI.

## Stop the problem from growing: the CI gate

Migrating a large codebase takes years. The first win is making sure it doesn't get *worse*.

```bash
pqc-inventory baseline .                  # record today's findings in .pqc-baseline.json (commit it)
pqc-inventory scan . --fail-on new        # fail only when a change adds NEW quantum-vulnerable crypto
```

Fingerprints ignore line numbers, so moving code around doesn't trip the gate. Use `--fail-on any` once you've migrated.

### GitHub Action

```yaml
# .github/workflows/pqc.yml
name: Post-quantum crypto check
on: [pull_request]
permissions:
  contents: read
  security-events: write   # only needed for upload-sarif
jobs:
  pqc:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: sushant-kadadi/pqc-inventory@main
        with:
          fail-on: new          # none | any | new
          upload-sarif: "true"  # show findings in GitHub code scanning
```

Each run writes the Markdown report to the job summary and uploads the CBOM-ready report directory.

## Suppressing findings

- **Per line:** add `pqc-ignore` in a comment on the line.
- **Per path:** list globs in `.pqcignore` (for example `legacy/` or `docs/*.md`).
- **Tests:** `--skip-tests` ignores test files, fixtures and `testdata`.

## How it works, and its limits

`pqc-inventory` is a fast, dependency-light static scanner: regular-expression rules tuned to real crypto APIs, plus real parsing for keys and certificates. That makes it quick enough for every pull request, but:

- It finds crypto that is **visible in source and config**. Crypto chosen at runtime, inside compiled binaries, or negotiated by remote services needs runtime or network discovery as well.
- Container images aren't scanned directly yet. Export a filesystem (`docker export`) and scan the directory in the meantime.
- Pattern matching can miss unusual wrappers and occasionally flag code that only *mentions* an algorithm. Use `pqc-ignore` and tell us via an issue.

Treat the results as a strong, continuously updated starting inventory, not a certification.

## Roadmap

- Scan container images and SBOMs directly
- `pq-tls-check`: test live endpoints for hybrid post-quantum key exchange
- Agent-assisted triage: draft migration pull requests for common patterns
- Export PQC readiness to [first-day](https://github.com/sushant-kadadi/first-day) metrics, OpenTelemetry and Splunk

## Development

```bash
pip install -e ".[dev]"
pytest -q
ruff check .
```

## License

Apache-2.0
