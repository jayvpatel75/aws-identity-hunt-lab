# Validation

Validated locally on Windows with Python 3.14.7 on 2026-12-03.

- `python -m unittest discover -s tests -v`: **19 tests passed**.
- Demo CLI: **12 events, 5 findings across 5 rules**; exact rule/final-event pairs match `data/expected.json`.
- Sequence tests cover reversed input ordering, distinct role sessions, accounts, missing identities/accounts, equal timestamps, and the 30-minute boundary.
- Outcome tests distinguish failed API calls, null console-login outcomes, successful logins, and repeated failures inside/outside a 10-minute window.
- Duplicate event references and missing required fields are rejected.

The fixtures are authored alongside the detectors. They demonstrate defined behavior, not independent detection efficacy or real-world precision/recall. No cloud resources were created or modified, and no live CloudTrail collection was performed.

GitHub Actions is configured for Python 3.11/3.14 on Windows and Ubuntu. Consult the workflow badge for remote execution status rather than assuming local success establishes it.
