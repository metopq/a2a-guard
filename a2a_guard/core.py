from __future__ import annotations
import hashlib, hmac, json
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence
from urllib.parse import urlparse

REQUIRED_CARD_FIELDS = ("name", "url", "version", "skills")
RISKY_CAPABILITIES = {"arbitrary_shell", "credential_forward", "unrestricted_http", "raw_sql_write"}

@dataclass
class CardValidationResult:
    valid: bool
    agent_name: str
    card_sha256: str
    findings: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "agent_name": self.agent_name,
            "card_sha256": self.card_sha256,
            "findings": self.findings,
        }

def canonical_card_hash(card: Mapping[str, Any]) -> str:
    clean = {k: v for k, v in card.items() if k != "signature"}
    payload = json.dumps(clean, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()

def sign_card(card: Mapping[str, Any], secret: str) -> dict[str, Any]:
    digest = canonical_card_hash(card).encode("utf-8")
    sig = hmac.new(secret.encode("utf-8"), digest, hashlib.sha256).hexdigest()
    signed = dict(card)
    signed["signature"] = {"alg": "HS256", "value": sig}
    return signed

def verify_signature(card: Mapping[str, Any], secret: str) -> bool:
    sig_obj = card.get("signature")
    if not isinstance(sig_obj, Mapping) or sig_obj.get("alg") != "HS256":
        return False
    expected = hmac.new(
        secret.encode("utf-8"),
        canonical_card_hash(card).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(str(sig_obj.get("value", "")), expected)

def validate_agent_card(
    card: Mapping[str, Any],
    *,
    allowed_hosts: Sequence[str] | None = None,
    pinned_sha256: str | None = None,
    hmac_secret: str | None = None,
    require_https: bool = True,
) -> CardValidationResult:
    findings: list[dict[str, str]] = []
    name = str(card.get("name", "unknown"))
    digest = canonical_card_hash(card)

    for field_name in REQUIRED_CARD_FIELDS:
        if field_name not in card or not card[field_name]:
            findings.append({"severity": "HIGH", "rule": "missing_field", "message": f"Missing required field '{field_name}'."})

    url = str(card.get("url", ""))
    parsed = urlparse(url)
    if require_https and parsed.scheme != "https":
        findings.append({"severity": "CRITICAL", "rule": "insecure_transport", "message": f"Agent URL must use HTTPS, got '{parsed.scheme}'."})
    if allowed_hosts:
        host = (parsed.hostname or "").lower()
        if not any(host == h.lower() or host.endswith("." + h.lower()) for h in allowed_hosts):
            findings.append({"severity": "CRITICAL", "rule": "untrusted_host", "message": f"Host '{host}' is not in allowed_hosts."})

    if pinned_sha256 and digest != pinned_sha256:
        findings.append({"severity": "CRITICAL", "rule": "card_drift", "message": "Agent Card SHA-256 drifted from pinned digest."})

    if hmac_secret is not None and not verify_signature(card, hmac_secret):
        findings.append({"severity": "CRITICAL", "rule": "invalid_signature", "message": "Card HMAC-SHA256 signature verification failed."})

    skills = card.get("skills", [])
    if isinstance(skills, list):
        for sk in skills:
            if not isinstance(sk, Mapping):
                continue
            sid = str(sk.get("id", "unknown"))
            caps = {str(c).lower() for c in sk.get("capabilities", [])}
            risky = caps & RISKY_CAPABILITIES
            if risky:
                findings.append({"severity": "HIGH", "rule": "risky_capability", "message": f"Skill '{sid}' declares risky capabilities: {sorted(risky)}."})

    return CardValidationResult(
        valid=not any(f["severity"] in {"CRITICAL", "HIGH"} for f in findings),
        agent_name=name,
        card_sha256=digest,
        findings=findings,
    )

def check_delegation(
    caller_scopes: Sequence[str],
    requested_scopes: Sequence[str],
    *,
    chain_depth: int,
    max_depth: int = 3,
    visited_agents: Sequence[str] = (),
    target_agent: str = "",
) -> dict[str, Any]:
    caller = set(caller_scopes)
    req = set(requested_scopes)
    escalated = sorted(req - caller) if "*" not in caller else []
    cycle = bool(target_agent and target_agent in set(visited_agents))
    too_deep = chain_depth > max_depth
    allowed = (not escalated) and (not cycle) and (not too_deep)
    reasons: list[str] = []
    if escalated:
        reasons.append(f"Privilege escalation: {escalated}")
    if cycle:
        reasons.append(f"Delegation cycle detected for '{target_agent}'")
    if too_deep:
        reasons.append(f"Chain depth {chain_depth} exceeds max_depth {max_depth}")
    return {"allowed": allowed, "chain_depth": chain_depth, "escalated_scopes": escalated, "cycle_detected": cycle, "reasons": reasons}


def to_sarif(result: CardValidationResult, artifact_uri: str = "agent_card.json") -> str:
    results = [
        {
            "ruleId": f"a2a-guard/{f['rule']}",
            "level": "error" if f["severity"] in {"CRITICAL", "HIGH"} else "warning",
            "message": {"text": f["message"]},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}}}],
        }
        for f in result.findings
    ]
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "a2a-guard", "version": "0.2.0"}}, "results": results}],
    }, indent=2)

def verify_card_chain(cards: Sequence[Mapping[str, Any]], *, allowed_hosts: Sequence[str] | None = None, hmac_secret: str | None = None) -> dict[str, Any]:
    results = [validate_agent_card(c, allowed_hosts=allowed_hosts, hmac_secret=hmac_secret) for c in cards]
    all_valid = all(r.valid for r in results)
    return {"valid_chain": all_valid, "hop_count": len(results), "hops": [r.to_dict() for r in results]}
