# AWS Identity Hunt Lab

[![Tests](https://github.com/jayvpatel75/aws-identity-hunt-lab/actions/workflows/tests.yml/badge.svg)](https://github.com/jayvpatel75/aws-identity-hunt-lab/actions/workflows/tests.yml)

Reconstruct identity activity from offline CloudTrail logs. Five hunts identify credential creation, permission changes, logging changes, repeated authentication failures, and an ordered multi-event sequence.

**Scope:** AI-assisted defensive portfolio lab using synthetic CloudTrail records. No AWS account, credentials, infrastructure deployment, or paid service is required. Individual configuration changes can be legitimate.

## Run

Python 3.11+; standard library only. From this repository directory:

```sh
python hunter.py data/cloudtrail-demo.json --output reports/aws-hunt.json
python -m unittest discover -s tests -v
```

Expected: **12 events, 5 findings across 5 rules**. See [example report](examples/aws-hunt.md), [expected findings](data/expected.json), and [validation](docs/validation.md).

| Rule | Behavior / hypothesis | ATT&CK | Interpretation |
|---|---|---|---|
| AWS-001 | Successful CreateAccessKey | T1098.001 | Credential creation; verify authorization |
| AWS-002 | Successful policy attachment/inline-policy or group changes | T1098.003 | Permission change; policy meaning requires review |
| AWS-003 | Successful CloudTrail logging configuration change | T1562.008 | Potential defense impairment; UpdateTrail is not inherently disabling |
| AWS-004 | 3 failed ConsoleLogin events within 10 minutes for one identity | T1110 | Possible guessing or user error |
| AWS-005 | Credential creation → permission change → logging change within 30 minutes | T1098 | Same acting principal/session; not proof the new key was used |

```mermaid
flowchart LR
  A[CloudTrail Records] --> B[Validate, normalize, sort]
  B --> C[Service and outcome checks]
  C --> D[Account plus principal/session correlation]
  D --> E[Evidence-linked findings]
  E --> F[Human investigation]
```

## Identity and outcome decisions

Correlation keys combine account and `userIdentity.principalId` (falling back to ARN). Separate assumed-role sessions are not merged by issuer role. Missing identity fields do not establish shared identity and are excluded from sequence/login correlation. Failed API attempts do not establish successful changes. Logins use their `responseElements.ConsoleLogin` outcome.

The sequence follows the **acting identity**, not the user named in `requestParameters` and not the newly created credential. It supports a hypothesis of suspicious administration, not a proven access-key takeover. All three stages must be in strict timestamp order; uncertain equal-time ordering is excluded.

## Input

Accepts a JSON array or `{ "Records": [...] }` from authorized CloudTrail exports. Required: `eventID`, `eventTime` with timezone, `eventName`, `eventSource`. Identity and account fields improve correlation. Decompress `.json.gz` before use. Duplicate account/event references are rejected.

```sh
python hunter.py private-data/cloudtrail.json --output reports/private-hunt.json
```

Create `private-data/` first, and keep real exports and generated reports private. No changes to IAM, CloudTrail, or logging are made by this program.

## Interview material

- [Case study](docs/case-study.md)
- [Demo and interview guide](docs/interview-guide.md)
- [Report schema](docs/report-contract.md)

Pairs with the [Windows toolkit](https://github.com/jayvpatel75/windows-threat-hunting-toolkit) and [AI investigation assistant](https://github.com/jayvpatel75/evidence-based-ai-investigation-assistant). The projects demonstrate complementary telemetry; they do not claim that unrelated Windows and AWS fixtures represent one cross-domain intrusion.

## Limits and roadmap

No IAM policy evaluation, baseline learning, region/geo anomaly detection, resource impact assessment, or campaign attribution. MFA context and credential ownership require analyst review. ConsoleLogin records without a stable identity are not grouped by IP because shared IPs are not identities. One threshold alert per identity is emitted per input batch. The in-memory implementation is not designed for enterprise event volume.

Next: separate attempted defense impairment into its own hunt, add authorization context and credential-use tracking, and validate with independently labeled lab telemetry. Fixture success is not production detection efficacy.

## Sources

- [AWS CloudTrail event record contents](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)
- [AWS CloudTrail identity fields](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html)
- [MITRE additional cloud credentials](https://attack.mitre.org/techniques/T1098/001/)
- [MITRE additional cloud roles](https://attack.mitre.org/techniques/T1098/003/)
- [MITRE disable or modify cloud logs](https://attack.mitre.org/techniques/T1562/008/)

MIT license. Built with AI assistance; understand and reproduce its identity-correlation decisions before presenting it.
