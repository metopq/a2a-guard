# a2a-guard

Zero-dependency security, signature verification, and delegation governance gate for **A2A v1.0 Agent Cards**.

## What It Enforces
- **Canonical SHA-256 Pinning**: detects silent Agent Card drift before task delegation.
- **HMAC-SHA256 Signature Checks**: blocks spoofed or tampered Agent Cards.
- **HTTPS & Host Allowlists**: prevents SSRF and cross-vendor impersonation.
- **Delegation Policy Gate**: stops scope escalation, infinite agent-to-agent cycles, and runaway chain depth.

```bash
pip install -e .
a2a-guard verify agent_card.json --allow-host acme.com --pin-sha256 <digest>
```

MIT License — © 2026 Rashid (`metopq`).
