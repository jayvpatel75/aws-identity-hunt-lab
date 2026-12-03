"""Offline CloudTrail identity hunts. No AWS credentials or account changes required."""
from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

RULES = {
    "AWS-001": ("Access key created", "T1098.001", "medium"),
    "AWS-002": ("Identity permissions changed", "T1098.003", "medium"),
    "AWS-003": ("CloudTrail logging configuration changed", "T1562.008", "high"),
    "AWS-004": ("Repeated failed console authentication", "T1110", "medium"),
    "AWS-005": ("Credential creation followed by permission and logging changes", "T1098", "high"),
}
PERMISSIONS = {"AttachUserPolicy", "AttachRolePolicy", "PutUserPolicy", "PutRolePolicy", "AddUserToGroup"}
LOGGING = {"StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"}


def timestamp(value):
    result = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if result.tzinfo is None:
        raise ValueError("CloudTrail timestamps must include a timezone")
    return result.astimezone(timezone.utc)


def actor_key(row):
    identity = row.get("userIdentity") or {}
    # Assumed-role sessions stay distinct. Issuer role alone is not sufficient evidence.
    principal = identity.get("principalId") or identity.get("arn")
    if not principal:
        return None
    account = identity.get("accountId") or row.get("recipientAccountId")
    return f"{account}:{principal}" if account else None


def load_events(path):
    payload = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    rows = payload.get("Records") if isinstance(payload, dict) else payload
    if not isinstance(rows, list):
        raise ValueError("Expected CloudTrail Records array")
    events, seen = [], set()
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("CloudTrail records must be objects")
        for field in ("userIdentity", "requestParameters", "responseElements"):
            if row.get(field) is not None and not isinstance(row[field], dict):
                raise ValueError(f"{field} must be an object or null")
        for field in ("eventID", "eventTime", "eventName", "eventSource"):
            if not row.get(field):
                raise ValueError(f"Missing required CloudTrail field: {field}")
        account = row.get("recipientAccountId") or (row.get("userIdentity") or {}).get("accountId", "unknown")
        ref = f"{account}:{row['eventID']}"
        if ref in seen:
            raise ValueError(f"Duplicate event reference: {ref}")
        seen.add(ref)
        events.append({"id": ref, "timestamp": timestamp(row["eventTime"]).isoformat(),
                       "actor": actor_key(row), "data": row})
    return sorted(events, key=lambda x: (timestamp(x["timestamp"]), x["id"]))


def hunt(events):
    findings, history, failures = [], defaultdict(list), defaultdict(list)
    emitted_failures = set()

    def emit(rule, evidence, actor):
        title, technique, severity = RULES[rule]
        ids = [event["id"] for event in evidence]
        digest = hashlib.sha256((rule + "|" + "|".join(ids)).encode()).hexdigest()[:12]
        findings.append({"id": f"{rule}-{digest}", "rule_id": rule, "title": title,
                         "technique": technique, "severity": severity, "actor": actor or "unresolved",
                         "evidence_ids": ids, "timestamp": evidence[-1]["timestamp"], "status": "needs_review"})

    for event in sorted(events, key=lambda x: timestamp(x["timestamp"])):
        data, actor = event["data"], event["actor"]
        name, source = data["eventName"], data["eventSource"]
        now = timestamp(event["timestamp"])
        success = not data.get("errorCode") and not data.get("errorMessage")
        if source == "signin.amazonaws.com" and name == "ConsoleLogin":
            if actor and (data.get("responseElements") or {}).get("ConsoleLogin") == "Failure":
                failures[actor] = [e for e in failures[actor] if (now - timestamp(e["timestamp"])).total_seconds() <= 600]
                failures[actor].append(event)
                if len(failures[actor]) >= 3 and actor not in emitted_failures:
                    emit("AWS-004", failures[actor][-3:], actor)
                    emitted_failures.add(actor)
            continue
        if not success:
            continue
        kind = None
        if source == "iam.amazonaws.com" and name == "CreateAccessKey":
            kind = "key"
            emit("AWS-001", [event], actor)
        elif source == "iam.amazonaws.com" and name in PERMISSIONS:
            kind = "permissions"
            emit("AWS-002", [event], actor)
        elif source == "cloudtrail.amazonaws.com" and name in LOGGING:
            kind = "logging"
            emit("AWS-003", [event], actor)
        if actor and kind:
            history[actor] = [(k, e) for k, e in history[actor] if (now - timestamp(e["timestamp"])).total_seconds() <= 1800]
            if kind == "logging":
                # Require strict chronological key -> permissions -> logging order.
                permission = next((e for k, e in reversed(history[actor]) if k == "permissions" and timestamp(e["timestamp"]) < now), None)
                key = next((e for k, e in reversed(history[actor]) if k == "key" and permission and timestamp(e["timestamp"]) < timestamp(permission["timestamp"])), None)
                if key and permission:
                    emit("AWS-005", [key, permission, event], actor)
            history[actor].append((kind, event))
    return {"schema_version": "1.0", "source": "aws", "events": events, "findings": findings,
            "limitations": ["Configuration changes can be legitimate administration; policy semantics are not evaluated.",
                            "Correlation follows the acting principal/session, not the target user or newly created key.",
                            "Unknown identities are never correlated. Different assumed-role sessions remain separate.",
                            "Failed API calls do not establish successful changes; ConsoleLogin failures use a 10-minute window."]}


def markdown(report):
    lines = ["# AWS identity hunt report", "", "Hunt leads require analyst review; no attribution is inferred.", ""]
    for finding in report["findings"]:
        lines += [f"## {finding['rule_id']}: {finding['title']}",
                  f"Severity: {finding['severity']}; ATT&CK: {finding['technique']}",
                  "Evidence: " + ", ".join(finding["evidence_ids"]), ""]
    lines += ["## Visibility and limits", *[f"- {x}" for x in report["limitations"]]]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--output", type=Path, default=Path("reports/hunt.json"))
    args = parser.parse_args()
    try:
        report = hunt(load_events(args.input))
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        args.output.with_suffix(".md").write_text(markdown(report), encoding="utf-8")
    except (ValueError, KeyError, TypeError, OSError) as exc:
        parser.exit(2, f"Input/output error: {exc}\n")
    print(f"Analyzed {len(report['events'])} events; {len(report['findings'])} hunt leads -> {args.output}")


if __name__ == "__main__":
    main()
