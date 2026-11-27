"""Runs inside the sandbox. Discovers and runs the unittest suite in the current directory and writes
a JSON summary to the path in argv[1]. Kept tiny on purpose: the suite is untrusted code."""

import json
import sys
import time
import unittest


class Collect(unittest.TextTestResult):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.rows = []

    def _row(self, test, status, err=None):
        self.rows.append({"test": test.id(), "status": status, "trace": self._exc_info_to_string(err, test) if err else ""})

    def addSuccess(self, test):
        super().addSuccess(test); self._row(test, "pass")

    def addFailure(self, test, err):
        super().addFailure(test, err); self._row(test, "fail", err)

    def addError(self, test, err):
        super().addError(test, err); self._row(test, "error", err)

    def addSkip(self, test, reason):
        super().addSkip(test, reason); self._row(test, "skip")


def main(out_path, start_dir="tests"):
    t0 = time.time()
    summary = {"ok": False, "rows": [], "load_error": ""}
    try:
        suite = unittest.defaultTestLoader.discover(start_dir, top_level_dir=".")
        runner = unittest.TextTestRunner(stream=open("/dev/null", "w"), resultclass=Collect, verbosity=0)
        res = runner.run(suite)
        summary.update(ok=res.wasSuccessful(), rows=res.rows)
    except BaseException as e:  # noqa: BLE001 - the suite is untrusted, report anything
        summary["load_error"] = f"{type(e).__name__}: {e}"[:500]
    summary["seconds"] = round(time.time() - t0, 3)
    with open(out_path, "w") as f:
        json.dump(summary, f)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "tests")
