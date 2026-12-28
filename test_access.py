import json
import unittest

from access import GRANTS, ROOT, POLICY, audit, decide, load, scenarios


class AccessTests(unittest.TestCase):
    def setUp(self):
        self.valid = [r for r, reason in scenarios() if reason == "granted"]

    def test_matrix(self):
        self.assertEqual(len(self.valid), 3)
        for request, reason in scenarios():
            with self.subTest(case=request["case"]):
                self.assertEqual(decide(request), reason)

    def test_remove_required_fields(self):
        for r in self.valid:
            for key in set(r) - {"case", "timestamp"}:
                self.assertNotEqual(decide({k: v for k, v in r.items() if k != key}), "granted", key)

    def test_bad_types(self):
        for key, value in [("mfa", "true"), ("active", 1), ("compliant", "yes"),
                           ("age_seconds", True), ("groups", "all"), ("subject", " ")]:
            self.assertNotEqual(decide(dict(self.valid[0], **{key: value})), "granted")

    def test_boundary(self):
        for age in [-1, 0, 3599, 3600]:
            self.assertEqual(decide(dict(self.valid[0], age_seconds=age)) == "granted", 0 <= age < 3600)

    def test_mover_and_leaver(self):
        for r in self.valid:
            other = [g for g in r["groups"] if g != GRANTS[r["provider"]]["group"]]
            self.assertEqual(decide(dict(r, groups=other)), "missing_group")
            self.assertEqual(decide(dict(r, active=False)), "inactive")

    def test_relying_party_isolation(self):
        for r in self.valid:
            for t in self.valid:
                if t is not r:
                    self.assertEqual(decide(dict(r, audience=t["audience"])), "wrong_relying_party")

    def test_minimal_audit(self):
        self.assertNotIn("token", audit(dict(self.valid[0], token="dummy")))
        self.assertNotIn("groups", audit(self.valid[0]))
        rows = [audit(r) for r, _ in scenarios()]
        self.assertEqual(len(set(r["case"] for r in rows)), 15)
        self.assertEqual(rows, [json.loads(s) for s in (ROOT / "audit.jsonl").read_text().splitlines()])

    def test_aws_assignment(self):
        data = load("templates/aws-identity-center.json")["Resources"]
        props = data["TrailLookup"]["Properties"]
        self.assertEqual(props["SessionDuration"], "PT1H")
        self.assertEqual(props["Name"], GRANTS["aws"]["role"])
        self.assertEqual(props["InlinePolicy"]["Statement"], [
            {"Effect": "Allow", "Action": ["cloudtrail:LookupEvents"], "Resource": "*"}])
        self.assertNotIn("ManagedPolicies", props)
        assignment = data["Assignment"]["Properties"]
        self.assertEqual(assignment["PrincipalType"], "GROUP")
        self.assertEqual(assignment["TargetId"], {"Ref": "AccountId"})

    def test_entra_pilot(self):
        policy = load("templates/entra-report-only.json")
        self.assertEqual(policy["state"], "enabledForReportingButNotEnforced")
        users = policy["conditions"]["users"]
        self.assertEqual(set(users["includeGroups"]), {g["group"] for g in GRANTS.values()})
        self.assertEqual(len(set(users["excludeUsers"])), 2)
        self.assertEqual(policy["grantControls"], {"operator": "AND", "builtInControls": ["mfa", "compliantDevice"]})
        role = load("templates/entra-role.json")
        self.assertEqual(role["principalId"], GRANTS["entra"]["group"])
        self.assertEqual(role["roleDefinitionId"], "4a5d8f65-41da-4de4-8968-e035b65339cf")

    def test_gcp_tenant_and_group(self):
        g = load("templates/gcp-workforce.json")
        self.assertEqual(g["issuerUri"], f"https://login.microsoftonline.com/{POLICY['tenant']}/v2.0")
        self.assertEqual(g["attributeCondition"], f"assertion.tid == '{POLICY['tenant']}'")
        self.assertEqual(g["clientId"], GRANTS["gcp"]["audience"])
        self.assertEqual(g["project"], GRANTS["gcp"]["scope"])
        self.assertEqual(g["binding"]["role"], "roles/logging.viewer")
        prefix = "principalSet://iam.googleapis.com/locations/global/workforcePools/"
        self.assertEqual(g["binding"]["members"], [prefix + g["pool"] + "/group/" + GRANTS["gcp"]["group"]])

    def test_workload_scope(self):
        self.assertEqual(load("templates/aws-workload.json")["Statement"], [
            {"Effect": "Allow", "Action": "s3:GetObject",
             "Resource": "arn:aws:s3:::replace-example-audit-lab/redacted/*"}])


class LifecycleTests(unittest.TestCase):
    def test_access_changes(self):
        from lifecycle import decisions
        rows = list(decisions())
        self.assertEqual(len(rows), 12)
        self.assertEqual(len({r["case"] for r in rows}), 12)
        self.assertEqual({(r["stage"], r["provider"]) for r in rows
                          if r["decision"] == "ALLOW"},
                         {("Joiner", "aws"), ("Joiner", "entra"),
                          ("Mover", "entra"), ("Mover", "gcp")})
        for row in rows:
            if row["decision"] == "DENY":
                self.assertIsNone(row["role"])
                expected = "inactive" if row["stage"] == "Leaver" else "missing_group"
                self.assertEqual(row["reason"], expected)

    def test_audit_sequence(self):
        from lifecycle import decisions
        rows = list(decisions())
        times = [r["timestamp"] for r in rows]
        self.assertEqual(times, sorted(times))
        self.assertEqual(len(set(times)), 4)
        for row in rows:
            self.assertEqual(row["subject"], "analyst-17")
            self.assertNotIn("groups", row)
            self.assertEqual(row["policy"], POLICY["version"])

    def test_lifecycle_report(self):
        from lifecycle import render
        self.assertEqual(render(), (ROOT / "LIFECYCLE.md").read_text(encoding="utf-8"))
