# Multi-cloud Zero Trust

**Identity lab · 2026 · Microsoft Entra ID, AWS and Google Cloud**

An analyst needs to read audit records without being able to change IAM policies or disable logging. The lab tests an access decision for each provider and records why it was allowed or denied.

**Evidence boundary** — This is an offline policy simulator with example provider configurations. No live sign-in, cloud deployment, token validation or log ingestion was performed. All IDs and requests are synthetic. The conditional access template is in report-only mode.

[Policy](policy.json) · [15 cases](cases.json) · [Decision log](audit.jsonl) · [Sandbox validation guide](VALIDATION.md)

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
python -m unittest discover -v
~~~

The replay yields three allows and twelve denials. Every case checks its expected reason and emits one JSON line. The tests also remove required fields, substitute other audiences, expire sessions and check the templates for unintended changes.

| Case | Intended access | Examples denied |
|---|---|---|
| AWS-01 to 05 | CloudTrail history in one account | Stop logging, wrong account, missing MFA, 3,600-second session |
| ENT-01 to 05 | Entra directory audit reports | Delete user, leaver, unmanaged device, wrong tenant |
| GCP-01 to 05 | Standard project logs | Change IAM, wrong audience, wrong group, missing group claim |

**Try a mover.** Remove the group beginning with 4444 from a copy of the test identity. Run the suite. GCP-01 should fail its expected allow while AWS-01 and ENT-01 retain their roles. Restore the fixture after the experiment.

## Threat model and limits

The [NIST Zero Trust model](https://csrc.nist.gov/pubs/sp/800/207/final) informs the decision to evaluate subject, device and resource for each request. The simulator trusts normalised evidence supplied by the fixture. Real service providers must authenticate assertions, bind the correct issuer and audience, and check lifetime and replay protections. The mock audiences and one-hour limit are local design choices. Report-only mode evaluates impact and does not enforce access.

The allowlist models one action per provider. Real roles may grant additional actions or be limited by resource policies, organisation controls, inherited permissions and explicit denies. Existing sessions may survive group changes. The log contains selected fields only and does not provide tamper resistance. Never send raw tokens to this script.
