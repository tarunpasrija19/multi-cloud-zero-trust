"""Replay fresh authorisation checks at four identity lifecycle checkpoints."""
import argparse
import json
from datetime import datetime, timedelta

from access import GRANTS, audit, load

PROVIDERS = ("aws", "entra", "gcp")
# Hours since the fixture's effective time, stage, account state, group assignments.
STAGES = (
    (0, "Pending", True, ()),
    (1, "Joiner", True, ("aws", "entra")),
    (3, "Mover", True, ("entra", "gcp")),
    (5, "Leaver", False, ("entra", "gcp")),
)


def decisions():
    fixture = load("cases.json")
    identity = fixture["identity"]
    start = datetime.fromisoformat(identity["timestamp"].replace("Z", "+00:00"))
    for hours, stage, active, memberships in STAGES:
        moment = start + timedelta(hours=hours)
        groups = [GRANTS[p]["group"] for p in memberships]
        for provider in PROVIDERS:
            request = {**identity, **fixture["requests"][provider],
                       "case": f"{stage}-{provider}", "provider": provider,
                       "timestamp": moment.isoformat().replace("+00:00", "Z"),
                       "active": active, "groups": groups, "age_seconds": 0}
            yield {"stage": stage, **audit(request)}


def render():
    rows = list(decisions())
    lines = [
        "# Joiner, mover and leaver walkthrough",
        "",
        f"**{rows[0]['timestamp'][:10]} · {rows[0]['subject']} · simulated time in UTC**",
        "",
        "The same analyst requests a fresh audit read at each checkpoint. "
        "Each column uses a different relying party, role and scope. "
        "The device stays compliant and the MFA check stays satisfied.",
        "",
        "| Time | Stage | AWS | Entra ID | Google Cloud |",
        "|---|---|---|---|---|",
    ]
    for _, stage, _, _ in STAGES:
        entries = {r["provider"]: r for r in rows if r["stage"] == stage}
        time = entries["aws"]["timestamp"][11:16]
        results = []
        for provider in PROVIDERS:
            entry = entries[provider]
            detail = entry["role"] or entry["reason"]
            results.append(f"{entry['decision']} · {detail}")
        lines.append(f"| {time} | {stage} | " + " | ".join(results) + " |")
    lines.extend([
        "",
        "## What changed?",
        "",
        "1. **Pending.** An active identity alone grants no access.",
        "2. **Joiner.** The analyst receives AWS and Entra group memberships.",
        "3. **Mover.** Remove AWS access and add Google Cloud access. "
        "The Entra role remains. Check both removal and addition.",
        "4. **Leaver.** Disable the identity while deliberately retaining the "
        "last two groups in the input. The inactive check denies every new request.",
        "",
        "The last row tests the order of policy checks. It cannot establish when "
        "a provider stops accepting an existing session. In a sandbox, measure "
        "group propagation and session expiry independently.",
        "",
        "Run `python lifecycle.py --jsonl` to review all 12 decisions with their "
        "case IDs, timestamps and policy version. Compare with the separate "
        "[15-case matrix](cases.json) and [validation guide](VALIDATION.md).",
    ])
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jsonl", action="store_true", help="Print one audit record per line")
    if parser.parse_args().jsonl:
        for entry in decisions():
            print(json.dumps(entry, sort_keys=True))
    else:
        print(render(), end="")
