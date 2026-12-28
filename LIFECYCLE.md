# Joiner, mover and leaver walkthrough

**2026-12-28 · analyst-17 · simulated time in UTC**

The same analyst requests a fresh audit read at each checkpoint. Each column uses a different relying party, role and scope. The device stays compliant and the MFA check stays satisfied.

| Time | Stage | AWS | Entra ID | Google Cloud |
|---|---|---|---|---|
| 09:00 | Pending | DENY · missing_group | DENY · missing_group | DENY · missing_group |
| 10:00 | Joiner | ALLOW · TrailLookup | ALLOW · Reports Reader | DENY · missing_group |
| 12:00 | Mover | DENY · missing_group | ALLOW · Reports Reader | ALLOW · roles/logging.viewer |
| 14:00 | Leaver | DENY · inactive | DENY · inactive | DENY · inactive |

## What changed?

1. **Pending.** An active identity alone grants no access.
2. **Joiner.** The analyst receives AWS and Entra group memberships.
3. **Mover.** Remove AWS access and add Google Cloud access. The Entra role remains. Check both removal and addition.
4. **Leaver.** Disable the identity while deliberately retaining the last two groups in the input. The inactive check denies every new request.

The last row tests the order of policy checks. It cannot establish when a provider stops accepting an existing session. In a sandbox, measure group propagation and session expiry independently.

Run `python lifecycle.py --jsonl` to review all 12 decisions with their case IDs, timestamps and policy version. Compare with the separate [15-case matrix](cases.json) and [validation guide](VALIDATION.md).
