# a2a-guard

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)](pyproject.toml)
[![Dependencies: Zero](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#installation)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-orange.svg)](#github-actions-marketplace)

**Institutional Security Gate & Cryptographic Verifier for Agent-to-Agent (A2A) v1.0 Agent Cards.**

`a2a-guard` defends multi-agent ecosystems against card spoofing, unauthorized endpoint hijacking, silent capability drift, and insecure delegation chains—using **zero external dependencies**.

---

## Executive Summary & Threat Context

Multi-agent interoperability protocols allow autonomous agents to discover and invoke remote peers through declarative JSON Agent Cards. Research into A2A governance gaps highlights that *after 6+ months of A2A being publicly available with an active extension ecosystem, zero governance extensions have been proposed or implemented* ([arXiv:2606.31498v1, Jun 2026](https://arxiv.org/html/2606.31498v1)).

Without verification before trust:
- **DNS / Endpoint Spoofing:** A tampered card redirects sensitive task payloads to an attacker-controlled host.
- **Rug-Pull Capability Drift:** A remote peer silently widens its advertised skills or authentication scheme after initial approval.
- **Unbound Delegation Chains:** Orchestrators pass tokens down a chain of untrusted cards with no integrity check.

`a2a-guard` closes this gap in CI/CD pipelines and runtime pre-flight hooks.

---

## Verification Architecture

```mermaid
flowchart LR
    Card["Remote A2A Agent Card\n(JSON Manifest)"] --> Canon["Canonicalizer\n(Sorted UTF-8 JSON)"]
    Canon --> Hash["SHA-256 Digest\n(vs. --pin-sha256)"]
    Canon --> Sig["HMAC-SHA256 Verifier\n(vs. --secret)"]
    Card --> Host["Host Allowlist Gate\n(--allow-host)"]
    Card --> Schema["Card Schema & Policy Checks"]
    Hash --> Result["CardValidationResult"]
    Sig --> Result
    Host --> Result
    Schema --> Result
    Result --> JSON["JSON Verdict"]
    Result --> SARIF["SARIF 2.1.0\n(GitHub Code Scanning)"]
```

---

## Formal Cryptographic Specification

### 1. Canonical Card Digest (`SHA-256`)

To eliminate whitespace and key-ordering malleability across languages, every card $A$ is canonicalized to $C(A)$ before hashing:

$$d(A) = \text{SHA-256}(C(A))$$

Pinning $d(A)$ via `--pin-sha256` guarantees byte-equivalent semantic immutability between security review and deployment.

### 2. Authenticity Tag (`HMAC-SHA256`)

```python
signed_card = sign_card(card, secret)
```

Computes $\tau = \text{HMAC-SHA256}(k, C(A))$ and embeds it under the card's signature metadata. `verify_signature(card, secret)` uses constant-time comparison to defeat timing side-channels.

### 3. Chain & Delegation Verification

- `verify_card_chain(cards, secret)` validates multi-hop peer trust chains sequentially.
- `check_delegation(parent_card, child_card)` enforces that delegated capability calls stay within allowed boundaries.

---

## Installation

```bash
git clone https://github.com/metopq/a2a-guard.git
cd a2a-guard
pip install -e .
```

Requires **Python 3.10+**. Zero third-party dependencies.

---

## Complete CLI Reference

| Command | Purpose | Exit Code |
| :--- | :--- | :--- |
| `a2a-guard verify <card.json> [--allow-host H] [--pin-sha256 D] [--secret K] [--format json\|sarif]` | Validate schema, host allowlist, pinned hash, and HMAC signature | `0` valid, `1` invalid |
| `a2a-guard sign <card.json> --secret K` | Output a canonically signed A2A Agent Card JSON | `0` |

### Quick CLI Example

```bash
a2a-guard sign examples/agent_card.json --secret "$A2A_SECRET" > signed_card.json
a2a-guard verify signed_card.json \
  --allow-host api.corp.example \
  --secret "$A2A_SECRET" \
  --format sarif
```

---

## Python SDK Reference

All public symbols in `a2a_guard.core`:

- `CardValidationResult` — Structured validation result object with `.valid` and `.to_dict()`.
- `canonical_card_hash(card) -> str` — Deterministic SHA-256 digest of a card dictionary.
- `sign_card(card, secret) -> dict` — Returns a copy of the card signed with HMAC-SHA256.
- `verify_signature(card, secret) -> bool` — Constant-time signature verification.
- `validate_agent_card(card, allowed_hosts=None, pinned_sha256=None, hmac_secret=None) -> CardValidationResult` — Full multi-control validation.
- `check_delegation(...)` — Verify delegation constraints between peer cards.
- `verify_card_chain(...)` — Validate an ordered sequence of Agent Cards.
- `to_sarif(result, artifact_uri) -> str` — Export validation findings as SARIF 2.1.0.

---

## GitHub Actions Marketplace

```yaml
name: Verify A2A Agent Cards
on: [pull_request, push]

jobs:
  a2a-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: metopq/a2a-guard@v0.2.0
        with:
          card: examples/agent_card.json
          allow_host: api.corp.example
          secret: ${{ secrets.A2A_CARD_SECRET }}
          format: sarif
```

---

## Compliance & Security Control Mapping

| Control Area | SOC 2 Type II | ISO/IEC 27001:2022 | NIST AI RMF 1.0 | Zero-Trust Principle |
| :--- | :--- | :--- | :--- | :--- |
| Host Allowlist Pinning | `CC6.6` | `A.8.20` | `MP2` | Explicit network destination trust |
| Canonical SHA-256 Pinning | `CC8.1` | `A.8.32` | `MG2` | Immutable artifact integrity |
| HMAC-SHA256 Signature | `CC6.1` | `A.8.24` | `GV1` | Cryptographic peer authenticity |
| Delegation Chain Check | `CC6.3` | `A.5.15` | `GV2` | Least-privilege transitive trust |

---

## Threat Model & Suite Integration

- **In Scope:** Pre-flight card verification, host pinning, hash pinning, HMAC authenticity, chain integrity, SARIF reporting.
- **Out of Scope:** Live TLS certificate inspection, runtime prompt firewalling, network packet capture.
- **Enterprise AI Governance Suite:** Pair with [`agent-passport`](https://github.com/metopq/agent-passport), [`shadow-ai-scan`](https://github.com/metopq/shadow-ai-scan), [`cost-per-outcome`](https://github.com/metopq/cost-per-outcome), and [`eval-gate`](https://github.com/metopq/eval-gate).

## Security & License

See [SECURITY.md](SECURITY.md) for responsible disclosure. MIT © 2026 Rashid ([metopq](https://github.com/metopq)).
