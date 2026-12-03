import copy
import json
from pathlib import Path
import tempfile
import unittest

from hunter import actor_key, hunt, load_events


def event(ref="1", name="CreateAccessKey", minute=0, principal="A:session", account="111122223333", source=None, **extra):
    row = {"eventID": ref, "eventTime": f"2026-12-01T10:{minute:02d}:00Z", "eventName": name,
           "eventSource": source or ("cloudtrail.amazonaws.com" if name in {"StopLogging", "UpdateTrail"} else "iam.amazonaws.com"),
           "recipientAccountId": account, "userIdentity": {"type": "AssumedRole", "principalId": principal, "accountId": account}}
    row.update(extra)
    return {"id": f"{account}:{ref}", "timestamp": row["eventTime"], "actor": actor_key(row), "data": row}


class CloudHunts(unittest.TestCase):
    def rules(self, events):
        return [x["rule_id"] for x in hunt(events)["findings"]]

    def chain(self, **kwargs):
        return [event("1", minute=0, **kwargs), event("2", "AttachUserPolicy", minute=5, **kwargs), event("3", "StopLogging", minute=10, **kwargs)]

    def test_individual_hunts_and_chain(self):
        self.assertEqual(["AWS-001", "AWS-002", "AWS-003", "AWS-005"], self.rules(self.chain()))

    def test_unsorted_events(self):
        self.assertIn("AWS-005", self.rules(list(reversed(self.chain()))))

    def test_failed_actions_not_success(self):
        for field in ("errorCode", "errorMessage"):
            with self.subTest(field=field):
                self.assertEqual([], self.rules([event(**{field: "AccessDenied"})]))

    def test_wrong_service_not_accepted(self):
        self.assertEqual([], self.rules([event(source="example.amazonaws.com")]))

    def test_different_role_sessions_not_joined(self):
        rows = self.chain()
        rows[1] = event("2", "AttachUserPolicy", minute=5, principal="A:other-session")
        self.assertNotIn("AWS-005", self.rules(rows))

    def test_cross_account_not_joined(self):
        rows = self.chain()
        rows[1] = event("2", "AttachUserPolicy", minute=5, account="444455556666")
        self.assertNotIn("AWS-005", self.rules(rows))

    def test_unknown_identities_not_joined(self):
        rows = self.chain()
        for row in rows:
            row["actor"] = None
        self.assertNotIn("AWS-005", self.rules(rows))

    def test_missing_account_not_correlated(self):
        self.assertIsNone(actor_key({"userIdentity": {"principalId": "some-session"}}))

    def test_null_login_outcome(self):
        self.assertEqual([], self.rules([event(name="ConsoleLogin", source="signin.amazonaws.com", responseElements=None)]))

    def test_window_expires(self):
        rows = self.chain()
        rows[-1] = event("3", "StopLogging", minute=31)
        self.assertNotIn("AWS-005", self.rules(rows))

    def test_window_boundary(self):
        rows = self.chain()
        rows[-1] = event("3", "StopLogging", minute=30)
        self.assertIn("AWS-005", self.rules(rows))

    def test_wrong_order(self):
        rows = [event("1", "AttachUserPolicy", minute=0), event("2", minute=5), event("3", "StopLogging", minute=10)]
        self.assertNotIn("AWS-005", self.rules(rows))

    def test_equal_timestamps_not_sequence(self):
        rows = [event("1"), event("2", "AttachUserPolicy"), event("3", "StopLogging")]
        self.assertNotIn("AWS-005", self.rules(rows))

    def test_login_threshold_and_deduplication(self):
        rows = [event(str(i), "ConsoleLogin", minute=i, source="signin.amazonaws.com", responseElements={"ConsoleLogin": "Failure"}) for i in range(4)]
        self.assertEqual([], self.rules(rows[:2]))
        self.assertEqual(["AWS-004"], self.rules(rows))

    def test_login_outside_window(self):
        rows = [event(str(i), "ConsoleLogin", minute=i, source="signin.amazonaws.com", responseElements={"ConsoleLogin": "Failure"}) for i in (0, 11, 22)]
        self.assertEqual([], self.rules(rows))

    def test_successful_login_not_counted(self):
        rows = [event(str(i), "ConsoleLogin", minute=i, source="signin.amazonaws.com", responseElements={"ConsoleLogin": "Success"}) for i in range(4)]
        self.assertEqual([], self.rules(rows))

    def test_duplicate_references_and_missing_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.json"
            for rows in ([event()["data"]] * 2, [{"eventID": "one"}]):
                path.write_text(json.dumps({"Records": rows}))
                with self.assertRaises(ValueError):
                    load_events(path)

    def test_no_input_mutation(self):
        rows = self.chain()
        original = copy.deepcopy(rows)
        self.assertEqual(hunt(rows), hunt(rows))
        self.assertEqual(original, rows)

    def test_fixture_expected_rule_event_pairs(self):
        root = Path(__file__).resolve().parents[1]
        report = hunt(load_events(root / "data/cloudtrail-demo.json"))
        actual = sorted((f["rule_id"], f["evidence_ids"][-1]) for f in report["findings"])
        expected = json.loads((root / "data/expected.json").read_text())
        self.assertEqual([list(x) for x in actual], expected)


if __name__ == "__main__":
    unittest.main()
