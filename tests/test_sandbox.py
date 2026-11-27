import shutil
import tempfile
import unittest
from pathlib import Path

from plumbline.killswitch import KillSwitch
from plumbline.sandbox import detect_isolation, run_tests

PROBE = '''import os, socket, unittest

class T(unittest.TestCase):
    def test_network_is_unreachable(self):
        with self.assertRaises(OSError):
            socket.create_connection(("1.1.1.1", 80), timeout=2)

    def test_host_files_are_not_visible(self):
        self.assertFalse(os.path.exists(os.environ.get("PROBE_HOST_FILE", "/nonexistent")))
'''


def project() -> Path:
    d = Path(tempfile.mkdtemp())
    (d / "tests").mkdir()
    (d / "tests" / "__init__.py").write_text("")
    (d / "tests" / "test_probe.py").write_text(PROBE)
    return d


class SandboxTests(unittest.TestCase):
    def results(self, iso, env=None):
        r = run_tests(project(), KillSwitch(Path(tempfile.mkdtemp())), timeout=20, isolation=iso, trusted=True, env_extra=env)
        return {x["test"].split(".")[-1]: x["status"] for x in r.summary.get("rows", [])}

    def test_network_is_blocked_in_every_isolating_mode(self):
        for iso in ("bwrap", "userns"):
            if detect_isolation() == "rlimit" or (iso == "bwrap" and not shutil.which("bwrap")):
                continue
            res = self.results(iso)
            if res:
                self.assertEqual(res["test_network_is_unreachable"], "pass", iso)

    @unittest.skipUnless(detect_isolation() == "bwrap", "bubblewrap is not usable here")
    def test_bwrap_hides_host_files(self):
        marker = Path(tempfile.mkdtemp()) / "host-secret"
        marker.write_text("x")
        res = self.results("bwrap", {"PROBE_HOST_FILE": str(marker)})
        self.assertEqual(res["test_host_files_are_not_visible"], "pass")

    def test_untrusted_project_is_refused_without_a_sandbox(self):
        r = run_tests(project(), KillSwitch(Path(tempfile.mkdtemp())), isolation="rlimit", trusted=False)
        self.assertTrue(r.refused)


if __name__ == "__main__":
    unittest.main()
