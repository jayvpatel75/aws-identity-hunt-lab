# Five-minute demonstration

1. Explain the credential → permission → logging hypothesis.
2. Run the CLI and open AWS-005; trace its three event references.
3. Show the failed StopLogging event and explain why success and attempt are different.
4. Show tests for different role sessions, accounts, order, and time-window boundaries.
5. Explain how approved administration can resemble this pattern.

## Questions to practice
- Principal or target user? The actor is the caller; the user being changed is a separate entity.
- Why not join every session of a role? Shared roles can represent different users; overjoining invents a story.
- Does AttachUserPolicy prove escalation? No; policy contents and effective permissions require analysis.
- Does StopLogging prove exfiltration? No; it is a visibility-related action, not evidence of data theft.
- Why keep failed events? They can support an attempted-action hunt, although this version only alerts successful configuration changes.
- What is missing for production? Independent validation, query/backend integration, policy context, scalable state, and operational tuning.

Resume wording: Built five offline CloudTrail hunts with account/session-aware sequence correlation, successful-action checks, and evidence-linked investigation reports; tested identity separation and timing boundaries on synthetic data.
