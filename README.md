# a2a-guard

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)](pyproject.toml)
[![Dependencies: Zero](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#installation)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-orange.svg)](#github-actions-marketplace)
[![CI: Passing](https://img.shields.io/badge/CI-Python%203.10%20%7C%203.11%20%7C%203.12-brightgreen.svg)](https://github.com/metopq/a2a-guard/actions)

**Institutional Cryptographic Verifier & Zero-Trust Policy Gate for Agent-to-Agent (A2A) v1.0 Agent Cards.**

`a2a-guard` prevents card spoofing, endpoint hijacking, silent capability rug-pulls, and unauthorized cross-agent delegation across multi-agent ecosystems—built with **zero external dependencies**.

---

## Executive Thesis & Research Gap

Multi-agent interoperability protocols enable autonomous agents to discover and invoke remote peers through declarative JSON Agent Cards. Yet independent research documents a glaring security void: *after 6+ months of A2A being publicly available with an active extension ecosystem, zero governance extensions have been proposed or implemented* ([arXiv:2606.31498v1, Jun 2026](https://arxiv.org/html/2606.31498v1)).

Meanwhile, enterprise autonomous execution has exploded:
- **76% of enterprise output tokens** now originate from agentic workloads—up from **3%** a year prior ([OpenAI, Dec 2026](https://openai.com/index/enterprise-ai-in-2027/)).
- **49.8% of organizations** reported an unauthorized agent action in the past 12 months ([AccuKnox / McKinsey / Gartner, Dec 2026](https://accuknox.com/blog/enterprise-ai-strategy-2027)).

`a2a-guard` establishes a **cryptographic pre-flight verification plane** before any orchestrator trusts, routes to, or delegates credentials to a remote Agent Card.

---

## Verification & Delegation Control Plane

```mermaid
flowchart LR
    Card["Remote A2A Agent Card\n(JSON Manifest)"] --> Canon["Canonicalizer C(A)\n(Sorted UTF-8 JSON)"]
    Canon --> Hash["SHA-256 Digest\n(vs. --pin-sha256)"]
    Canon --> MAC["HMAC-SHA256 Verifier\n(Constant-Time)"]
    Card --> Host["Host Allowlist Gate\n(--allow-host)"]
    Card --> Del["Delegation & Chain Checks\n(check_delegation / verify_card_chain)"]
    Hash --> Verdict["CardValidationResult\n(valid: true/false)"]
    MAC --> Verdict
    Host --> Verdict
    Del --> Verdict
    Verdict --> JSON["Structured JSON"]
    Verdict --> SARIF["SARIF 2.1.0\n(GitHub Code Scanning)"]
```

---

## Formal Cryptographic & Trust Invariants

### 1. Canonical Card Digest (`SHA-256`)

To eliminate formatting, whitespace, and key-ordering malleability across heterogeneous agent runtimes (Python, TypeScript, Go, Java), every card $A$ is canonicalized to $C(A)$ (UTF-8, sorted keys, compact separators) before hashing:

$$d(A) = \text{SHA-256}(C(A))$$

Pinning $d(A)$ via `--pin-sha256` guarantees byte-equivalent semantic immutability between security review and production execution.

### 2. Constant-Time Authenticity Tag (`HMAC-SHA256`)

$$\tau(A, k) = \text{HMAC-SHA256}(k, C(A))$$

Verification compares $\tau_{\text{expected}}$ and $\tau_{\text{actual}}$ in constant time (`hmac.compare_digest`), eliminating timing side-channels against key/MAC forgery.

### 3. Transitive Chain Verification (`verify_card_chain`)

For an ordered delegation sequence $A_0 \to A_1 \to \dots \to A_m$, trust holds **if and only if**:

$$\forall i \in \{0, \dots, m\}: \text{verify\_signature}(A_i, k) = \text{True}$$

$$\forall i \in \{0, \dots, m-1\}: \text{check\_delegation}(A_i, A_{i+1}) = \text{Valid}$$

A single tampered intermediate card invalidates the entire downstream chain.

---

## Adversarial Threat Matrix

| Attack Vector | Description | Defense Mechanism |
| :--- | :--- | :--- |
| **DNS / Endpoint Hijacking** | Card `url` swapped to attacker-controlled host | `--allow-host` strict domain pinning |
| **Silent Rug-Pull Drift** | Remote peer widens skills after review | `--pin-sha256` canonical digest pinning |
| **Forged Peer Identity** | Unauthenticated card impersonates internal agent | `sign_card` / `verify_signature` (HMAC-SHA256) |
| **Key-Order Malleability** | Attacker exploits JSON serialization differences | Canonical sorted-key UTF-8 hashing |
| **Transitive Escalation** | Intermediate hop requests disallowed delegation | `check_delegation` + `verify_card_chain` |

---

## Installation & Verification

```bash
git clone https://github.com/metopq/a2a-guard.git
cd a2a-guard
pip install -e .
python3 -m unittest discover -s tests -v
```

Requires **Python 3.10+**. Zero third-party dependencies.

---

## Complete CLI Reference

| Command | Purpose | Exit Code |
| :--- | :--- | :--- |
| `a2a-guard sign <card.json> --secret K` | Output canonically signed Agent Card JSON | `0` |
| `a2a-guard verify <card.json> [--allow-host H] [--pin-sha256 D] [--secret K] [--format json\|sarif]` | Validate host allowlist, SHA-256 pin, HMAC signature, and schema | `0` valid, `1` invalid |

```bash
a2a-guard sign examples/agent_card.json --secret "$A2A_SECRET" > signed.json
a2a-guard verify signed.json \
  --allow-host api.corp.example \
  --secret "$A2A_SECRET" \
  --format sarif > a2a.sarif
```

---

## Python SDK Reference (`a2a_guard.core`)

- `CardValidationResult` — Structured verdict object exposing `.valid` and `.to_dict()`.
- `canonical_card_hash(card) -> str` — Deterministic SHA-256 digest.
- `sign_card(card, secret) -> dict` — Signs a copy of an Agent Card with HMAC-SHA256.
- `verify_signature(card, secret) -> bool` — Constant-time signature verification.
- `validate_agent_card(card, allowed_hosts=None, pinned_sha256=None, hmac_secret=None) -> CardValidationResult` — Full multi-control pre-flight verifier.
- `check_delegation(...)` — Enforces delegation constraints across peer cards.
- `verify_card_chain(...)` — Validates ordered multi-hop card chains.
- `to_sarif(result, artifact_uri) -> str` — Exports `SARIF 2.1.0` for GitHub Code Scanning.

---

## GitHub Actions Marketplace

```yaml
name: A2A Card Verification Gate
on: [pull_request, push]

jobs:
  a2a-guard:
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

## Regulatory & Compliance Crosswalk

| Control Area | SOC 2 Type II | ISO/IEC 27001:2022 | NIST AI RMF 1.0 | OWASP ASI | EU AI Act |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Host Allowlist Pinning | `CC6.6` | `A.8.20` | `MP2` | `ASI-04` | — |
| Canonical SHA-256 Pinning | `CC8.1` | `A.8.32` | `MG2` | `ASI-04` | `Art. 12` |
| HMAC-SHA256 Authenticity | `CC6.1` | `A.8.24` | `GV1` | `ASI-03` | `Art. 15` |
| Delegation Chain Validation | `CC6.3` | `A.5.15` | `GV2` | `ASI-03` | `Art. 9` |

---

## Enterprise AI Governance Suite

Pair with [`agent-passport`](https://github.com/metopq/agent-passport) · [`shadow-ai-scan`](https://github.com/metopq/shadow-ai-scan) · [`cost-per-outcome`](https://github.com/metopq/cost-per-outcome) · [`eval-gate`](https://github.com/metopq/eval-gate) · [`enterprise-ai-50`](https://github.com/metopq/enterprise-ai-50) · [`numguard`](https://github.com/metopq/numguard)

## Security & License

See [SECURITY.md](SECURITY.md) for responsible disclosure. MIT © 2026 Rashid ([metopq](https://github.com/metopq)).
