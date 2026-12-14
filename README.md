# CoreLink crypto scan

[![Marketplace](https://img.shields.io/badge/Marketplace-CoreLink%20crypto%20scan-blue?logo=github)](https://github.com/marketplace/actions/corelink-crypto-scan)
[![Release](https://img.shields.io/github/v/release/Tech-Blend-Consulting/corelink-crypto-scan)](https://github.com/Tech-Blend-Consulting/corelink-crypto-scan/releases)
[![Stars](https://img.shields.io/github/stars/Tech-Blend-Consulting/corelink-crypto-scan?style=social)](https://github.com/Tech-Blend-Consulting/corelink-crypto-scan/stargazers)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Finds the cryptography in your code that is already broken, and lists the
cryptography that a quantum computer will break, so you can plan the move to
post-quantum algorithms from a real inventory instead of a guess.

- **Fails the pull request** on broken or weak crypto: DES, 3DES, RC4 and
  Blowfish, ECB mode, RSA keys under 2048 bits, TLS below 1.2, certificate
  verification turned off, and non-cryptographic random numbers used for
  tokens, keys or passwords. MD5 and SHA-1 are reported as warnings.
- **Lists, without failing**, every use of quantum-vulnerable public-key
  crypto (RSA, ECDSA, ECDH, Diffie-Hellman, X25519, Ed25519, RS/ES/PS JWT
  algorithms), each with its NIST replacement: ML-KEM (FIPS 203) for key
  exchange, ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures.
- **Counts post-quantum crypto already in use**: ML-KEM, ML-DSA, SLH-DSA and
  hybrid TLS groups such as X25519MLKEM768.
- **Reads committed certificates**: key algorithm and size, signature
  algorithm, expiry and quantum status.
- **Writes a CBOM** (cryptography bill of materials) in CycloneDX 1.6, the
  format auditors and federal buyers are starting to ask for.

Python, Go, JavaScript and TypeScript, Java and Kotlin, C#, Ruby, PHP, Rust,
Swift and Scala. Free, open source, no account, no network calls. Standard
library Python only.

## Use it in GitHub Actions

```yaml
name: crypto scan
on: [pull_request, push]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Tech-Blend-Consulting/corelink-crypto-scan@v1.0.0
        with:
          cbom-file: crypto-cbom.json
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: crypto-cbom
          path: crypto-cbom.json
```

Weak crypto shows as annotations on the exact lines. The run summary lists
every quantum-vulnerable algorithm with its replacement, and every certificate
in the repository.

| Input | Default | What it does |
| --- | --- | --- |
| `fail-on` | `high` | Lowest severity that fails the check: `critical`, `high`, `medium` or `none`. Quantum-vulnerable uses never fail it. |
| `cbom-file` | empty | Write a CycloneDX 1.6 CBOM to this path. |
| `sarif-file` | empty | Write weak-crypto findings as SARIF, for code scanning. |

Outputs: `files`, `weak`, `failing`, `quantum-vulnerable`, `post-quantum`.

## Use it as a pre-commit hook

```yaml
repos:
  - repo: https://github.com/Tech-Blend-Consulting/corelink-crypto-scan
    rev: v1.0.0
    hooks:
      - id: corelink-crypto-scan
```

Or run it by hand: `python3 crypto_scan.py [FILE ...]`. With no files it
scans everything git tracks.

## Why post-quantum, and why now

A large enough quantum computer will break RSA and elliptic-curve
cryptography. Traffic recorded today can be decrypted then ("harvest now,
decrypt later"), and NIST's transition plan deprecates these algorithms in
the 2030s. NIST published the replacements in August 2024: ML-KEM, ML-DSA and
SLH-DSA. The first step for any team is knowing where RSA and ECC are used.
That's this list.

## Not a real problem?

This scan matches patterns line by line, so it flags patterns, not proven
weaknesses. MD5 for a cache key or SHA-1 for a Git object ID is fine.

- Add `corelink-crypto:allow` to the line, with a short reason. Lines marked
  `nosec` or `nolint:gosec` are also skipped.
- List path globs to skip in `.corelink-crypto-ignore`, one per line.
- `node_modules`, `vendor`, `dist`, `build` and `third_party` are always skipped.

## More free checks

- [CoreLink secret scan](https://github.com/marketplace/actions/corelink-secret-scan): leaked keys in any file a pull request changes.
- [CoreLink MCP scan](https://github.com/marketplace/actions/corelink-mcp-scan): keys hardcoded in AI agent MCP configs.
- [CoreLink workflow scan](https://github.com/marketplace/actions/corelink-workflow-scan): risky GitHub Actions workflows.

## Every repository and certificate, in one list

This action sees one repository.
[CoreLink Identity](https://usecorelink.com/?utm_source=github&utm_medium=crypto-scan-readme)
keeps the inventory across your organization: TLS certificate discovery and
expiry tracking, keys in your own KMS, Git repository scanning, and the
service accounts and machine credentials your systems use.
[Start a free trial](https://usecorelink.com/create-account?trial=1&utm_source=github&utm_medium=crypto-scan-readme).

## Useful?

If this caught something for you, star the repository so other teams can find it, and [open an issue](https://github.com/Tech-Blend-Consulting/corelink-crypto-scan/issues) with anything it missed or flagged wrongly. Using it in a public repository? Add the badge to your README:

```markdown
[![Scanned by CoreLink crypto scan](https://img.shields.io/badge/scanned%20by-CoreLink%20crypto%20scan-blue)](https://github.com/marketplace/actions/corelink-crypto-scan)
```

## License

MIT.
