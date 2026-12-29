"""Keep the closed commissioning profile and live policy checks in sync."""
import importlib.util
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[1] / "deploy/teleport"
spec = importlib.util.spec_from_file_location("tpverify", ROOT / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class Commissioning(unittest.TestCase):
    def test_explicit_pilot_ca_only(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(verify, "ROOT", Path(tmp)), \
                patch.object(verify.subprocess, "run") as run:
            run.return_value.stdout = b"[]"
            verify.tctl("get", "users")
            self.assertNotIn("SSL_CERT_FILE", run.call_args.kwargs["env"])
            ca = Path(tmp) / "tls/pilot-ca.crt"
            ca.parent.mkdir()
            ca.touch()
            verify.tctl("get", "users")
            self.assertEqual(run.call_args.kwargs["env"]["SSL_CERT_FILE"], str(ca))

    def test_closed_profile(self):
        unit = (ROOT / "remote-ops-teleport.service").read_text().splitlines()
        for value in ("PrivateNetwork=yes", "NoNewPrivileges=yes", "User=rops-tp",
                      "CapabilityBoundingSet=", "MemorySwapMax=0"):
            self.assertIn(value, unit)
        config = yaml.safe_load((ROOT / "teleport.yaml").read_text())
        self.assertEqual(config["ssh_service"]["enabled"], "no")
        self.assertEqual(config["proxy_service"]["web_listen_addr"], "127.0.0.1:19443")
        auth = config["auth_service"]
        self.assertEqual(auth["listen_addr"], "127.0.0.1:19025")
        self.assertEqual(auth["session_recording_config"]["mode"], "node-sync")
        self.assertFalse(auth["authentication"]["local_auth"])
        self.assertTrue(auth["authentication"]["require_session_mfa"])
        self.assertEqual(auth["authentication"]["locking_mode"], "strict")

    def test_effective_settings(self):
        ping = {"server_version": "19.1.0", "edition": "community", "cluster_name": "ops-pam.test",
                "proxy": {"ssh": {"public_addr": verify.HOST + ":19443"}},
                "auth": {"webauthn": {"rp_id": verify.HOST}}}
        cap = {"type": "local", "disconnect_expired_cert": True, "allow_local_auth": False,
               "allow_passwordless": False, "allow_headless": False, "require_session_mfa": True,
               "locking_mode": "strict", "default_session_ttl": "15m0s",
               "second_factors": ["webauthn"], "webauthn": {"rp_id": verify.HOST}}
        rec = {"mode": "node-sync", "proxy_checks_host_keys": True}
        net = {"client_idle_timeout": "5m0s"}
        verify.policy(ping, cap, rec, net)
        for field, value in ((cap, {"allow_local_auth": True}), (cap, {"require_session_mfa": False}),
                             (cap, {"second_factors": ["otp"]}), (cap, {"locking_mode": "best_effort"}),
                             (rec, {"mode": "node"}), (ping, {"cluster_name": "other"})):
            with patch.dict(field, value), self.assertRaises(SystemExit):
                verify.policy(ping, cap, rec, net)

    def test_never_probe_real_users_or_nodes(self):
        empty = [{"spec": {}}]
        for users, nodes in ((["person"], []), ([], ["node"])):
            with patch.object(verify, "private_network"), patch.object(verify, "run_json"), \
                    patch.object(verify, "policy"), patch.object(verify, "lock_probe") as probe, \
                    patch.object(verify, "tctl", side_effect=[empty, empty, empty, users, nodes]):
                with self.assertRaises(SystemExit):
                    verify.main(True)
                probe.assert_not_called()


if __name__ == "__main__":
    unittest.main()
