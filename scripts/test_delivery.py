"""Test signed release staging using only local builds and a temporary signing key."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

import distribute
import stage_server


class Delivery(unittest.TestCase):
    def setUp(self):
        self.bin = Path(os.environ.get("CARGO_TARGET_DIR", "target")) / "debug"
        t = tempfile.TemporaryDirectory(dir=self.bin)
        self.addCleanup(t.cleanup)
        self.path = Path(t.name)
        self.private = self.path / "test.key"
        self.key = self.path / "test.der"
        subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", self.private], check=True)
        subprocess.run(
            ["openssl", "pkey", "-in", self.private, "-pubout", "-outform", "DER", "-out", self.key],
            check=True,
        )

    def sign(self, message, signature):
        subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-sign",
                "-inkey",
                self.private,
                "-rawin",
                "-in",
                message,
                "-out",
                signature,
            ],
            check=True,
        )

    def test_agent(self):
        src = self.path / "candidate"
        out = self.path / "deployed"
        v = distribute.version()
        distribute.pack("linux_x86_64", self.bin / "ops-agent", src)
        for f, s in [("bundle.json", "bundle.sig"), ("agent.manifest", "agent.sig")]:
            self.sign(src / f, src / s)
        with self.assertRaises(ValueError):
            distribute.stage("linux_arm64", v, src, self.key, out)
        self.assertFalse(out.exists())
        distribute.stage("linux_x86_64", v, src, self.key, out)
        self.assertEqual(
            subprocess.check_output([out / "ops-agent", "--version"], text=True).strip(),
            f"ops-agent {v} linux x86_64",
        )
        (src / "agent.sig").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            distribute.stage("linux_x86_64", v, src, self.key, self.path / "bad")
        self.assertFalse((self.path / "bad").exists())

    def test_server(self):
        source = self.path / "controller"
        root = self.path / "releases"
        root.mkdir(mode=0o755)
        (source / "server").mkdir(parents=True)
        binary = source / "server" / "ops-server"
        binary.write_bytes((self.bin / "ops-server").read_bytes())
        sums = source / "SHA256SUMS"
        sig = source / "sums.sig"
        sums.write_text(distribute.digest(binary.read_bytes()) + "  server/ops-server\n")
        self.sign(sums, sig)
        release = stage_server.install(source, sig, self.key, root)
        self.assertFalse((root / "current").exists())
        stage_server.install(source, sig, self.key, root, True)
        self.assertEqual((root / "current").resolve(), release)
        extra = release / "untracked.py"
        extra.write_text("# Unexpected file")
        with self.assertRaisesRegex(ValueError, "inventory changed"):
            stage_server.install(source, sig, self.key, root, True)
        extra.unlink()
        binary.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            stage_server.install(source, sig, self.key, root, True)
        self.assertEqual((root / "current").resolve(), release)
        sums.write_text("a" * 64 + "  server/../bad\n")
        self.sign(sums, sig)
        with self.assertRaises(ValueError):
            stage_server.install(source, sig, self.key, root, True)
        self.assertFalse((root / "bad").exists())


if __name__ == "__main__":
    unittest.main()
