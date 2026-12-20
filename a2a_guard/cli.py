from __future__ import annotations
import argparse, json, sys
from pathlib import Path
from a2a_guard.core import sign_card, to_sarif, validate_agent_card

def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="a2a-guard", description="Validate and sign A2A v1.0 Agent Cards.")
    sub = p.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify", help="Validate an Agent Card JSON file.")
    v.add_argument("card_json")
    v.add_argument("--allow-host", action="append", default=[])
    v.add_argument("--pin-sha256", default=None)
    v.add_argument("--secret", default=None)
    v.add_argument("--format", choices=["json", "sarif"], default="json")
    s = sub.add_parser("sign", help="Sign an Agent Card JSON file with HMAC-SHA256.")
    s.add_argument("card_json")
    s.add_argument("--secret", required=True)
    args = p.parse_args(argv)
    card = json.loads(Path(args.card_json).read_text(encoding="utf-8"))
    if args.cmd == "sign":
        print(json.dumps(sign_card(card, args.secret), indent=2))
        return 0
    res = validate_agent_card(card, allowed_hosts=args.allow_host or None, pinned_sha256=args.pin_sha256, hmac_secret=args.secret)
    print(to_sarif(res, artifact_uri=args.card_json) if args.format == "sarif" else json.dumps(res.to_dict(), indent=2))
    return 0 if res.valid else 1

if __name__ == "__main__":
    sys.exit(main())
