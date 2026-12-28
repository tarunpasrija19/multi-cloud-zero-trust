# From local checks to an isolated sandbox

These steps describe a future validation. Use separate test accounts and synthetic records. Record the actual principal, target, UTC time, decision, request ID and independent log reference for each exercise. Redact identifiers before publishing. Keep a working emergency administrator outside the pilot and check access before changes.

## 1. Establish the identity boundary

- Create three independent pilot groups. Only the Entra directory role group must be role-assignable. Use a test analyst and an unassigned negative control. Verify licensing, device registration and emergency accounts.
- Review the [Graph Conditional Access body](templates/entra-report-only.json) with the [grant control schema](https://learn.microsoft.com/en-us/graph/api/resources/conditionalaccessgrantcontrols?view=graph-rest-1.0). Replace every example ID. It scopes all apps for the pilot groups and excludes two sample emergency IDs. Inspect [report-only results](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-report-only) for managed and unmanaged devices. An observed report-only failure is not proof of blocking.
- The [directory assignment](templates/entra-role.json) models [Reports Reader](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference#reports-reader) at tenant scope. Compare [Graph assignment fields](https://learn.microsoft.com/en-us/graph/api/rbacapplication-post-roleassignments) with the tenant. The role can see more than one audit stream. Reassess tenant-wide visibility before any use.

## 2. Connect AWS

Use the [AWS integration guide](https://docs.aws.amazon.com/singlesignon/latest/userguide/idp-microsoft-entra.html) in a dedicated Identity Center organisation instance. Replacing an existing identity source can interrupt access. Exchange SAML metadata, agree on NameID mapping and provision a scoped pilot group through SCIM. Keep provisioning secrets out of the repository. SCIM synchronises assignments and membership separately from SAML authentication.

Review the [CloudFormation template](templates/aws-identity-center.json). Supply the Identity Center instance ARN, the **AWS identity store** group ID after provisioning and a sandbox account ID. An Entra group object ID cannot substitute for the AWS group ID. The [permission set](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-sso-permissionset.html) uses a one-hour session. [LookupEvents](https://docs.aws.amazon.com/service-authorization/latest/reference/list_cloudtrail.html) does not support resource-level scoping, so the statement uses * and the assignment limits the target account. Test service access via API because a console may need extra permissions.

The [separate workload policy](templates/aws-workload.json) limits a hypothetical export reader to redacted objects. Use a dedicated runtime role with a reviewed service trust relationship and temporary credentials. The fragment alone creates neither a role nor a trust relationship. Test a permitted object and an adjacent prefix with a policy simulator. Never reuse a human assignment.

## 3. Connect Google Cloud

Use [Workforce Identity Federation with Microsoft Entra ID](https://docs.cloud.google.com/iam/docs/workforce-sign-in-microsoft-entra-id) for people. [The configuration worksheet](templates/gcp-workforce.json) combines settings for a pool, OIDC provider and one project binding. It is not an API request. Register a tenant-specific issuer and client, configure the exact callback and use the documented code flow. Keep the client secret in an approved secret store.

Map the immutable object ID to the subject, restrict tenant ID, and emit group object IDs. Check group overage and test an absent groups claim. Use a dedicated pool so another provider cannot assert the same group identifier. Merge only the group binding into the target project. Check quota project prerequisites for the selected client. [Logs Viewer](https://docs.cloud.google.com/logging/docs/audit) excludes Data Access logs in the default bucket. Avoid broadening the role just to make a demo succeed.

## 4. Collect independent evidence

| Source | Validation | Gap to check |
|---|---|---|
| Entra | Correlate sign-in Conditional Access details with directory changes in [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs). | A successful login alone says nothing about the downstream assignment. |
| AWS | Inspect [CloudTrail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-user-guide.html) for the role session and a benign management event. Match account, Region and session issuer. | Event history is regional. Verify trail delivery separately. |
| Google | Find the project IAM change in Admin Activity and inspect principalSubject or principalEmail. | Many Data Access streams require explicit configuration and may incur cost. |

Example Entra review query for a workspace with the directory logs exported.

~~~kusto
AuditLogs
| where TimeGenerated > ago(24h)
| where Category in ("RoleManagement", "GroupManagement")
| project TimeGenerated, ActivityDisplayName, Result, InitiatedBy, TargetResources, CorrelationId
| order by TimeGenerated desc
~~~

Example Logs Explorer filter scoped to the sandbox project.

~~~text
logName="projects/audit-lab-example/logs/cloudaudit.googleapis.com%2Factivity"
protoPayload.methodName:"SetIamPolicy"
~~~

## 5. Offboard and verify

Remove the test group membership, check propagation separately at each provider and re-test with a fresh session. Measure old session survival until expiry or approved revocation. Check failed requests with a permission simulator or a harmless read outside scope. Do not disable real logging as a negative test. Remove pilot assignments before deleting permission sets and providers. Retain redacted logs according to the sandbox retention policy. Record any access remaining after expected expiry as a failed control.
