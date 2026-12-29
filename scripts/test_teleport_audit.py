"""Offline checks for the Teleport audit export filter."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from teleport_audit import forward, project


class TeleportExport(unittest.TestCase):
    def test_lock_target_and_mfa_projection(self):
        request = "530c5afb-e81e-4419-b05d-81a51a92d673"
        identifier = "c5b2201a-2909-4efe-bcd0-adbec9efd5a7"
        start = {"event": "session.start", "with_mfa": identifier, "access_requests": [request]}
        result = project(start, "test")
        self.assertTrue(result["mfa_present"])
        self.assertNotIn(identifier, str(result))
        for invalid in ("123456", True, "00000000-0000-0000-0000-000000000000"):
            with self.assertRaises(ValueError):
                project({**start, "with_mfa": invalid}, "test")
        target = {"access_request": request}
        lock = {"event": "lock.created", "lock": {"target": target}, "user": "reviewer"}
        self.assertEqual(project(lock, "test"), {
            "event": "lock.created", "cluster_name": "test", "lock_request": request,
        })
        self.assertEqual(project({"event": "lock.deleted", "target": target}, "test")["lock_request"], request)
        for extra in ({"target": {"access_request": identifier}}, {"sid": identifier},
                      {"lock": {"target": {"user": "other"}}},
                      {"lock": {"target": {**target, "role": "other"}}}):
            with self.assertRaises(ValueError):
                project({**lock, **extra}, "test")

    def test_only_selected_fields(self):
        start = {"event": "session.start", "identity": {"access_requests": ["r"], "token": "secret"},
                 "command": "hidden", "url": "hidden", "sid": "s"}
        self.assertEqual(project(start, "test"), {
            "event": "session.start", "cluster_name": "test", "access_requests": ["r"], "sid": "s"
        })
        self.assertIsNone(project({"event": "exec", "command": "ignored"}, "test"))
        for bad in ({"cluster_name": "elsewhere"}, {"access_requests": ["other"]},
                    {"identity": {}}, {"success": False}, {"sid": ["invalid"]}):
            with self.assertRaises(ValueError):
                project({**start, **bad}, "test")

    @patch("http.client.HTTPSConnection")
    def test_no_redirect_and_no_key_in_body(self, https):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "key"
            path.write_text("a" * 64)
            path.chmod(0o600)
            origin = "https://example.invalid"
            lines = [json.dumps({"event": "session.end", "sid": "s"})]
            conn = https.return_value
            conn.getresponse.return_value.status = 302
            with self.assertRaises(SystemExit):
                forward(origin, path, "test", lines)
            conn.request.assert_called_once()
            self.assertNotIn("a" * 64, conn.request.call_args.args[2])
            for bad in ("http://example.invalid", "https://name@example.invalid", origin + "/path"):
                with self.assertRaises(ValueError):
                    forward(bad, path, "test", lines)
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                forward(origin, path, "test", lines)


if __name__ == "__main__":
    unittest.main()
