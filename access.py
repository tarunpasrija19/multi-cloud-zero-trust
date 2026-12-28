"""Evaluate already-normalised identity evidence. Never use this as an authenticator."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def load(path):
    return json.loads((ROOT / path).read_text(encoding="utf-8"))


POLICY = load("policy.json")
GRANTS = POLICY["grants"]


def decide(request):
    """Policy decision in a trusted simulator. Missing evidence fails closed."""
    provider = request.get("provider")
    if not isinstance(provider, str) or provider not in GRANTS:
        return "unknown_provider"
    grant = GRANTS[provider]
    if request.get("tenant") != POLICY["tenant"]:
        return "tenant_mismatch"
    if not isinstance(request.get("subject"), str) or not request["subject"].strip():
        return "missing_subject"
    if request.get("active") is not True:
        return "inactive"
    if request.get("protocol") != grant["protocol"] or request.get("audience") != grant["audience"]:
        return "wrong_relying_party"
    age = request.get("age_seconds")
    if type(age) is not int or not 0 <= age < POLICY["ttl_seconds"]:
        return "invalid_session_age"
    if request.get("mfa") is not True:
        return "mfa_required"
    if request.get("compliant") is not True:
        return "device_required"
    groups = request.get("groups")
    if not isinstance(groups, list) or not all(isinstance(g, str) for g in groups):
        return "incomplete_groups"
    if grant["group"] not in groups:
        return "missing_group"
    if request.get("scope") != grant["scope"]:
        return "wrong_scope"
    if request.get("action") != grant["action"]:
        return "outside_role"
    return "granted"


def audit(request):
    reason = decide(request)
    allowed = reason == "granted"
    entry = {k: request.get(k) for k in
             ("case", "timestamp", "subject", "provider", "scope", "action")}
    return dict(entry, policy=POLICY["version"], reason=reason,
                decision="ALLOW" if allowed else "DENY",
                role=GRANTS[request["provider"]]["role"] if allowed else None)


def scenarios():
    fixture = load("cases.json")
    for case in fixture["cases"]:
        request = dict(fixture["identity"], **fixture["requests"][case["provider"]])
        request.update(case.get("override", {}))
        request.update(case=case["id"], provider=case["provider"])
        yield request, case["expected"]


if __name__ == "__main__":
    for row, expected in scenarios():
        entry = audit(row)
        if entry["reason"] != expected:
            raise SystemExit(f"Unexpected outcome for {entry['case']}")
        print(json.dumps(entry, sort_keys=True))
