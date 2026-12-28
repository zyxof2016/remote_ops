import hashlib
import json
import unittest
from repair_preflight import validate


class ReadOnlyCheck(unittest.TestCase):
    def setUp(self):
        self.der = bytes.fromhex("302a300506032b6570032100") + bytes(range(32))
        self.digest = hashlib.sha256(self.der).hexdigest()
        self.cfg = """OPS_IDENTITY_EPOCH=1
OPS_PROBES='{"test":"http://127.0.0.1:18080/health","test2":"http://[::1]:9010/health"}'
"""

    def check(self, extra=""):
        return validate(self.der, self.digest, self.cfg + extra)

    def test_upgrade_and_no_secret_output(self):
        result = self.check()
        self.assertFalse(result["configured"])
        token = "ae"*32
        cfg = "OPS_REPAIR_PIN=" + result["pin"] + "\nOPS_RESTART_TOKENS=" + json.dumps({"test": token})
        result = self.check(cfg)
        self.assertTrue(result["configured"])
        self.assertEqual(["test"], result["restart"])
        self.assertNotIn(token, str(result))
        self.assertNotIn("127.0.0.1", str(result))

    def test_native_bindings(self):
        unit = {"service":"orders.service","start":True}
        setting = "OPS_NATIVE_SERVICES="
        v = validate(self.der, self.digest, "OPS_IDENTITY_EPOCH=1\n"+setting+json.dumps({"orders":unit}))
        self.assertEqual(v["native"], ["orders"])
        for mapping in [{"a":unit,"b":unit},{"a":dict(unit, restart=True)},{"a":dict(unit,args=[])},
                        {"a":dict(unit,start=1)},{"a":dict(unit,service="x/y")}]:
            with self.assertRaises(ValueError):
                self.check(setting+json.dumps(mapping))
        with self.assertRaises(ValueError):
            self.check(setting+json.dumps({"test":unit})+"\nOPS_RESTART_TOKENS="+json.dumps({"test":"aa"*32}))

    def test_reject_mismatches(self):
        for extra in ["OPS_REPAIR_PIN=other", "OPS_IDENTITY_EPOCH=1",
                      'OPS_RESTART_TOKENS={"other":"token"}',
                      'OPS_RESTART_TOKENS={"test":"token"}',
                      "OPS_RESTART_TOKENS="+json.dumps({"test": "00"*32, "test2": "00"*32})]:
            with self.assertRaises(ValueError):
                self.check(extra)
        with self.assertRaises(ValueError):
            validate(self.der, "00"*32, self.cfg)
        with self.assertRaises(ValueError):
            validate(self.der, self.digest, self.cfg.replace("127.0.0.1", "192.0.2.1"))


if __name__ == "__main__":
    unittest.main()
