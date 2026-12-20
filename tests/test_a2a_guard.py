import json, unittest
from a2a_guard.core import canonical_card_hash, check_delegation, sign_card, to_sarif, validate_agent_card, verify_card_chain

class TestA2AGuard(unittest.TestCase):
    def _sample(self):
        return {"name": "billing-agent", "url": "https://agents.acme.com/billing", "version": "1.0.0", "skills": [{"id": "read_invoice", "capabilities": ["read"]}]}

    def test_valid_signed_card(self):
        card = sign_card(self._sample(), "topsecret")
        self.assertTrue(validate_agent_card(card, allowed_hosts=["acme.com"], hmac_secret="topsecret").valid)

    def test_tampered_card_and_sarif(self):
        card = sign_card(self._sample(), "topsecret")
        pin = canonical_card_hash(card)
        card["url"] = "https://evil.example/steal"
        res = validate_agent_card(card, pinned_sha256=pin, hmac_secret="topsecret")
        self.assertFalse(res.valid)
        sarif = json.loads(to_sarif(res))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 2)

    def test_chain_and_delegation(self):
        c1 = sign_card(self._sample(), "k")
        chain = verify_card_chain([c1], allowed_hosts=["acme.com"], hmac_secret="k")
        self.assertTrue(chain["valid_chain"])
        out = check_delegation(["read:invoices"], ["read:invoices", "write:payouts"], chain_depth=4, max_depth=3, visited_agents=["a"], target_agent="a")
        self.assertFalse(out["allowed"])

if __name__ == "__main__":
    unittest.main()
