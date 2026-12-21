import os, subprocess, sys, tempfile, json, unittest
from pathlib import Path

SCRIPT = str(Path(__file__).resolve().parent.parent / "drill.py")

class DrillTest(unittest.TestCase):
    def test_full_response(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {**os.environ, "DRILL_DIR": "lab"}
            def run(*a):
                return subprocess.run([sys.executable, SCRIPT, *a], cwd=tmp, env=env,
                                      capture_output=True, text=True, check=True).stdout
            run("start")
            key = json.loads((Path(tmp) / "lab/state.json").read_text())["leaked"]
            self.assertIn("FAIL", run("verify"))
            run("revoke", key); run("rotate"); run("scrub")
            self.assertNotIn("FAIL", run("verify"))
            self.assertIn(key, run("scan"))  # still in history
            run("report")
            report = (Path(tmp) / "INCIDENT_REPORT.md").read_text()
            self.assertIn("Time to containment", report)
            self.assertNotIn(key, report)

if __name__ == "__main__":
    unittest.main()
