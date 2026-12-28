# Multi-cloud Zero Trust

**Identity lab · 2026 · Microsoft Entra ID, AWS and Google Cloud**

An analyst needs to read audit records without being able to change IAM policies or disable logging. The lab tests an access decision for each provider and records why it was allowed or denied.

**Evidence boundary** — This is an offline policy simulator with example provider configurations. No live sign-in, cloud deployment, token validation or log ingestion was performed. All IDs and requests are synthetic. The conditional access template is in report-only mode.

[Joiner, mover and leaver timeline](LIFECYCLE.md) · [Policy](policy.json) · [15 cases](cases.json) · [Decision log](audit.jsonl) · [Sandbox validation guide](VALIDATION.md)

~~~mermaid
flowchart TD
    A["Analyst on managed device"] --> B["Entra ID • MFA and device checks"]
    B -->|SAML| C["AWS IAM Identity Center"]
    B -->|OIDC| D["Google Workforce Identity Federation"]
    B --> E["Entra Reports Reader"]
    B -. SCIM provisioning .-> C
    C --> F["CloudTrail event history"]
    D --> G["Cloud Logging"]
    E --> H["Entra audit reports"]
~~~

## Run the policy checks

From this folder use Python 3.10+ with no external dependencies.

~~~sh
python access.py
python lifecycle.py
python -m unittest discover -v
~~~

The 15-case replay in `access.py` yields three allows and twelve denials. Every case checks its expected reason and emits one JSON line. The tests also remove required fields, substitute other audiences, expire sessions and check the templates for unintended changes.

| Case | Intended access | Examples denied |
|---|---|---|
| AWS-01 to 05 | CloudTrail history in one account | Stop logging, wrong account, missing MFA, 3,600-second session |
| ENT-01 to 05 | Entra directory audit reports | Delete user, leaver, unmanaged device, wrong tenant |
| GCP-01 to 05 | Standard project logs | Change IAM, wrong audience, wrong group, missing group claim |

**Follow a role change.** The [lifecycle replay](LIFECYCLE.md) runs 12 additional checks. At 12:00 UTC the analyst moves teams. AWS access ends, Entra access remains and Google Cloud access begins. At 14:00 the account is disabled while two groups are still present. Inspect the denial reasons with `python lifecycle.py --jsonl`.

## Threat model and limits

The [NIST Zero Trust model](https://csrc.nist.gov/pubs/sp/800/207/final) informs the decision to evaluate subject, device and resource for each request. The simulator trusts normalised evidence supplied by the fixture. Real service providers must authenticate assertions, bind the correct issuer and audience, and check lifetime and replay protections. The mock audiences and one-hour limit are local design choices. Report-only mode evaluates impact and does not enforce access.

The allowlist models one action per provider. Real roles may grant additional actions or be limited by resource policies, organisation controls, inherited permissions and explicit denies. Existing sessions may survive group changes. The log contains selected fields only and does not provide tamper resistance. Never send raw tokens to this script.

## Reviewer exercise

[What survives a transfer?](REVIEW.md) Follow the evidence, challenge one assumption and document your decision.
