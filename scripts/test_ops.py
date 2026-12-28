"""Local checks for the first-install handoff. All identities and keys are disposable."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import demo
import ops


class Onboarding(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.base = Path(root.name)
        self.doc = self.base / "enrollment.json"
        self.out = self.base / "new"
        self.device = "dev_" + "1" * 32
        demo.broker_files(self.base, 8883)
        demo.identity(self.base, self.device)
        self.leaf = self.base / (self.device + ".crt")
        self.ca = self.base / "ca.crt"
        self.spec = {
            "format": ops.FORMAT,
            "org_id": "org_01",
            "target": "linux_x86_64",
            "asset_code": "pump 01",
            "device_id": self.device,
            "epoch": 1,
        }
        self.buffer = io.StringIO()
        output = contextlib.redirect_stdout(self.buffer)
        output.__enter__()
        self.addCleanup(output.__exit__, None, None, None)

    def prepare(self, host="broker.example.org", version="0.2.2"):
        self.doc.write_text(json.dumps(self.spec))
        ops.prepare(self.doc, self.ca, self.leaf, host, 8883, version, self.out)

    def test_platforms_and_separate_files(self):
        for target in sorted(ops.TARGETS):
            self.out = self.base / target
            self.spec["target"] = target
            self.prepare()
            self.assertEqual({f.name for f in self.out.iterdir()}, {"agent.env", "provision.env"})
            agent = ops.read_env(self.out / "agent.env")
            self.assertEqual(agent["OPS_DEVICE_ID"], self.device)
            self.assertEqual(agent["MQTT_HOST"], "broker.example.org")
            self.assertEqual(agent["MQTT_CA"].startswith("C:"), target.startswith("windows"))
            self.assertNotIn("OPS_ORG_ID", agent)
            admin = (self.out / "provision.env").read_text()
            self.assertIn("OPS_DEPLOYMENT_ID=" + agent["OPS_DEPLOYMENT_ID"], admin)
            self.assertIn("OPS_TARGET=" + target, admin)
            self.assertNotIn("PRIVATE KEY", admin)
            self.assertNotIn("DATABASE_URL", admin)
            with self.assertRaises(ValueError):
                self.prepare()
            self.assertEqual((self.out / "provision.env").read_text(), admin)

    def test_invalid_handoff(self):
        for key, value in [
            ("org_id", "o\nextra"),
            ("target", "invalid"),
            ("epoch", True),
            ("epoch", 2),
            ("unexpected", "abc"),
            ("device_id", "dev_" + "0" * 32),
        ]:
            original = self.spec
            self.spec = {**original, key: value}
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.prepare()
            self.spec = original
            self.assertFalse(self.out.exists())

    def test_endpoint_and_version(self):
        for host in ["host\nMQTT_KEY=/tmp/file", "broker.example.invalid", "https://host/", "1.2.3.999"]:
            with self.assertRaises(ValueError):
                self.prepare(host=host)
        with self.assertRaises(ValueError):
            self.prepare(version="0.2.2\nOTHER=value")
        self.assertFalse(self.out.exists())

    def test_agent_preflight(self):
        self.prepare()
        file = self.out / "agent.env"
        config = ops.read_env(file)
        config.update(
            MQTT_CA=self.ca,
            MQTT_CERT=self.leaf,
            MQTT_KEY=self.leaf.with_suffix(".key"),
            OPS_STATE_DIR=self.base / "new-state",
        )

        def write(**override):
            file.write_text("".join(f"{k}={v}\n" for k, v in {**config, **override}.items()))

        write()
        ops.check_agent(file)
        other = self.base / "separate-ca"
        other.mkdir()
        demo.broker_files(other, 8883)
        write(MQTT_CA=other / "ca.crt")
        with self.assertRaises(ValueError):
            ops.check_agent(file)
        ops.check_agent(file, self.ca)
        self.assertFalse((self.base / "new-state").exists())
        for name, value in [
            ("MQTT_KEY", self.base / "broker.key"),
            ("MQTT_PORT", "0"),
            ("OPS_IDENTITY_EPOCH", "2"),
            ("OPS_PROBES", '{"x":"http://example.org/"}'),
            ("OPS_PROBE_INTERVAL_SECS", "3"),
            ("DATABASE_URL", "must-not-log"),
        ]:
            write(**{name: value})
            with self.subTest(name=name), self.assertRaises(ValueError) as err:
                ops.check_agent(file)
            self.assertNotIn("must-not-log", str(err.exception))
        write()
        with file.open("a") as f:
            f.write("MQTT_PORT=1883\n")
        with self.assertRaises(ValueError):
            ops.check_agent(file)


class Status(unittest.TestCase):
    @patch.dict("os.environ", {"OPS_METRICS_TOKEN": "s" * 32})
    @patch("http.client.HTTPConnection")
    def test_status_and_dependency_failures(self, connection):
        text = io.StringIO()
        reply = connection.return_value.getresponse.return_value
        reply.status = 200
        reply.read.return_value = (
            b"ops_db_up 1\nops_mqtt_up 1\nops_mqtt_leader 0\n"
            b"ops_notification_due 1\nops_notification_failed_24h 0\n"
            b"ops_operations_unconfirmed 0\nops_partitions_missing 0\n"
        )
        with contextlib.redirect_stdout(text):
            ops.status(8080, True)
            connection.assert_called_with("127.0.0.1", 8080, timeout=5)
            calls = connection.return_value.request.call_args_list
            self.assertEqual(len(calls), 3)
            self.assertEqual(calls[0].kwargs["headers"], {})
            self.assertEqual(calls[1].kwargs["headers"], {})
            self.assertEqual(calls[2].args[1], "/metrics")
            reply.read.return_value = b"ops_db_up 0\n"
            with self.assertRaisesRegex(ValueError, "数据库查询失败"):
                ops.status(8080, True)
            reply.status = 302
            with self.assertRaisesRegex(ValueError, "存活检查"):
                ops.status(8080, True)
        self.assertIn("备用实例", text.getvalue())
        self.assertNotIn("s" * 32, text.getvalue())


if __name__ == "__main__":
    unittest.main()
