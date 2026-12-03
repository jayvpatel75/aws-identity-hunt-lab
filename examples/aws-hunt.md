# AWS identity hunt report

Hunt leads require analyst review; no attribution is inferred.

## AWS-001: Access key created
Severity: medium; ATT&CK: T1098.001
Evidence: 111122223333:aws-01

## AWS-004: Repeated failed console authentication
Severity: medium; ATT&CK: T1110
Evidence: 111122223333:login-1, 111122223333:login-2, 111122223333:login-3

## AWS-002: Identity permissions changed
Severity: medium; ATT&CK: T1098.003
Evidence: 111122223333:aws-02

## AWS-003: CloudTrail logging configuration changed
Severity: high; ATT&CK: T1562.008
Evidence: 111122223333:aws-03

## AWS-005: Credential creation followed by permission and logging changes
Severity: high; ATT&CK: T1098
Evidence: 111122223333:aws-01, 111122223333:aws-02, 111122223333:aws-03

## Visibility and limits
- Configuration changes can be legitimate administration; policy semantics are not evaluated.
- Correlation follows the acting principal/session, not the target user or newly created key.
- Unknown identities are never correlated. Different assumed-role sessions remain separate.
- Failed API calls do not establish successful changes; ConsoleLogin failures use a 10-minute window.
