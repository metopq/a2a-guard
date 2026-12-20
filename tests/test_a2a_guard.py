import unittest
from a2a_guard.core import canonical_card_hash, check_delegation, sign_card, validate_agent_card

class TestA2AGuard(unittest.TestCase):
    def _sample(self):
        return {"name": "billing-agent", "url": "https://agents.acme.com/billing", "version": "1.0.0", "skills": [{"id": "read_invoice", "capabilities": ["read"]}]}

    def test_valid_signed_card(self):
        card = sign_card(self._sample(), "topsecret")
        res = validate_agent_card(card, allowed_hosts=["acme.com"], hmac_secret="topsecret")
        self.assertTrue(res.valid)

    def test_tampered_card_fails_signature_and_pin(self):
        card = sign_card(self._sample(), "topsecret")
        pin = canonical_card_hash(card)
        card["url"] = "https://evil.example/steal"
        res = validate_agent_card(card, pinned_sha256=pin, hmac_secret="topsecret")
        self.assertFalse(res.valid)
        rules = {f["rule"] for f in res.findings}
        self.assertIn("card_drift", rules)
        self.assertIn("invalid_signature", rules)

    def test_delegation_blocks_escalation_cycle_and_depth(self):
        out = check_delegation(["read:invoices"], ["read:invoices", "write:payouts"], chain_depth=4, max_depth=3, visited_agents=["a", "b"], target_agent="a")
        self.assertFalse(out["allowed"])
        self.assertTrue(out["cycle_detected"])
        self.assertEqual(out["escalated_scopes"], ["write:payouts"])

if __name__ == "__main__":
    unittest.main()
