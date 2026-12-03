# Case study: suspicious cloud administration sequence

## Hypothesis
A compromised acting identity may create credentials, change permissions, and impair logging during the same session.

## Timeline
| UTC | Event | Evidence |
|---|---|---|
| 11:00 | CreateAccessKey for lab-target | 111122223333:aws-01 |
| 11:05 | AttachUserPolicy | 111122223333:aws-02 |
| 11:10 | StopLogging | 111122223333:aws-03 |

The same account and acting principal/session connect all three events within 30 minutes. AWS-005 records all three references. Separate ConsoleLogin failures form another case; they are not automatically attributed to the session.

## What remains unknown
Whether actions were approved; whether the policy attachment increased effective permissions; whether the newly created key was used; what resources were accessed; and whether logging was impaired in other regions/accounts. The failed StopLogging attempt at 11:14 is not treated as a successful change.

## Analyst next steps
Check approved changes and principal ownership, inspect effective IAM policies and key-use records, verify trail state and event selectors, and collect surrounding management/data events. Do not infer that a trail configuration change guarantees loss of all telemetry.

## Executive summary
The lab shows one identity creating credentials, changing permissions, and stopping a trail in a short period. This sequence warrants investigation because it combines persistence-related changes with potential loss of visibility. Confirm authorization and scope before deciding on credential revocation or other response actions. This tool performs no remediation.
