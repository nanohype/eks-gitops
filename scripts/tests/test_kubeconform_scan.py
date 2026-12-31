"""Unit tests for scripts/kubeconform-scan.sh, run against a scripted kubeconform.

The script captures kubeconform's output to read the summary, so what reaches
the log on a rejection is the script's doing rather than kubeconform's. These
run the real script with a stub named kubeconform first on PATH, and hold what
a reader of a failed CI job depends on: the scan output naming the manifest, the
status kubeconform exited with, and the two catalog commits the run read. The stub
records the arguments it was given, so the commits printed are held to be the
commits kubeconform was pointed at.

They hold when the script runs kubeconform again, too: while schemas the host did
not hand over are all that is wrong, and never over a manifest it rejected. Each
call to the stub prints the next scripted run, and a stub named sleep records the
waits between them.
"""

from __future__ import annotations

import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

import yaml
from shellgate import setting

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
SCRIPT = ROOT / "scripts" / "kubeconform-scan.sh"
CI = ROOT / ".github" / "workflows" / "ci.yml"

# The tools the script runs besides the two stubbed ones.
TOOLS = ("grep", "head", "sed")

ATTEMPTS = setting(SCRIPT, "ATTEMPTS")
PAUSE = setting(SCRIPT, "PAUSE")

KUBECONFORM = """#!{bash}
n=0; [ -f '{bin}/calls' ] && n=$(<'{bin}/calls')
n=$((n + 1)); echo "$n" > '{bin}/calls'
printf '%s\\0' "$@" > '{bin}/argv'$n
printf '%s\\n' "$(<'{bin}/run'$n.out)"
exit "$(<'{bin}/run'$n.rc)"
"""

SLEEP = """#!{bash}
printf '%s\\n' "$1" >> '{bin}/slept'
"""

CLEAN = ("Summary: 3 resources found in 2 files - Valid: 3, Invalid: 0, Errors: 0, Skipped: 0", 0)

# The ways kubeconform reports a schema the host did not hand over.
URL = "https://raw.githubusercontent.com/yannh/kubernetes-json-schema/0/configmap.json"
REFUSED = f'failed downloading schema at {URL}: Get "{URL}": GET {URL} giving up after 3 attempt(s)'
STATUS = f"error while downloading schema at {URL} - received HTTP status"
CUT_OFF = f"failed parsing schema from {URL}: unexpected EOF"
NOT_GIVEN = (REFUSED, f"{STATUS} 403", f"{STATUS} 408", f"{STATUS} 501", CUT_OFF)

# The ways it reports one no run can be given, for the kind or version a manifest names.
UNKNOWN = "could not find schema for Widget"
NO_SUCH = (
    UNKNOWN,
    f'failed downloading schema at {URL}%: parse "{URL}%": invalid URL escape "%"',
    f"{STATUS} 400",
    f"{STATUS} 414",
)


def ended(*errors: str, invalid: str = "") -> tuple[str, int]:
    """A run that found `errors`, and `invalid` if given, beside one valid resource."""
    lines = [
        f"rendered/{n}.yaml - ConfigMap a failed validation: {e}" for n, e in enumerate(errors)
    ]
    if invalid:
        lines.append(f"rendered/bad.yaml - ConfigMap b is invalid: {invalid}")
    counts = f"Valid: 1, Invalid: {int(bool(invalid))}, Errors: {len(errors)}, Skipped: 0"
    found = len(lines) + 1
    lines.append(f"Summary: {found} resources found in {found} files - {counts}")
    return "\n".join(lines), 1


def _ref(name: str) -> str:
    """The commit the script pins a schema catalog to, read from the script."""
    found = re.search(rf'^{name}="([0-9a-f]{{40}})"$', SCRIPT.read_text(), re.M)
    assert found, f"{SCRIPT.name} pins no {name}"
    return found.group(1)


class KubeconformScan(unittest.TestCase):
    def setUp(self):
        bash = shutil.which("bash")
        if bash is None:
            self.skipTest("bash is not on PATH")
        self.bash = bash
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.bin = pathlib.Path(tmp.name)
        # Only the directories of the tools the script calls, so a kubeconform
        # installed beside them cannot answer in the stub's place.
        tools = {pathlib.Path(p).parent for p in map(shutil.which, TOOLS) if p}
        self.path = os.pathsep.join([str(self.bin), *sorted(map(str, tools))])
        for d in tools:
            if (d / "kubeconform").exists():
                self.skipTest(f"a real kubeconform sits in {d}, which the script needs")
        self.stub("sleep", SLEEP)

    def stub(self, name: str, body: str) -> None:
        exe = self.bin / name
        exe.write_text(body.format(bash=self.bash, bin=self.bin))
        exe.chmod(0o755)

    def scan(
        self,
        *runs: tuple[str, int],
        stub: bool = True,
        paths: tuple[str, ...] = ("rendered/",),
        **env: str,
    ) -> tuple[int, str]:
        if stub:
            self.stub("kubeconform", KUBECONFORM)
        for record in ("calls", "slept"):
            (self.bin / record).unlink(missing_ok=True)
        # The last scripted run answers every call after it.
        for n in range(1, ATTEMPTS + 2):
            out, rc = runs[min(n, len(runs)) - 1] if runs else ("", 0)
            (self.bin / f"run{n}.out").write_text(out)
            (self.bin / f"run{n}.rc").write_text(str(rc))
        proc = subprocess.run(
            [self.bash, str(SCRIPT), *paths],
            capture_output=True,
            text=True,
            env={"PATH": self.path, "HOME": str(self.bin), **env},
            timeout=60,
        )
        return proc.returncode, proc.stdout + proc.stderr

    def recorded(self, name: str) -> list[str]:
        path = self.bin / name
        return path.read_text().splitlines() if path.exists() else []

    def calls(self) -> int:
        return int((self.recorded("calls") or ["0"])[0])

    def argv(self, call: int = 1) -> list[str]:
        return (self.bin / f"argv{call}").read_text().split("\0")[:-1]

    def assert_refs(self, said: str):
        self.assertIn("Schema catalogs pinned for this run:", said)
        self.assertIn(f"yannh/kubernetes-json-schema@{_ref('K8S_SCHEMA_REF')}", said)
        self.assertIn(f"datreeio/CRDs-catalog@{_ref('CRD_CATALOG_REF')}", said)


class WhatTheScanLeavesInTheLog(KubeconformScan):
    """Every way the scan exits non-zero leaves the log something to act on."""

    def test_a_rejected_manifest_reaches_the_log_with_the_refs(self):
        """The status is collected with `||`, so `set -e` cannot exit before the print."""
        rejected = "rendered/bad.yaml - ConfigMap rv is invalid: got number, want string"
        rc, said = self.scan(
            (f"{rejected}\nSummary: 1 resource found in 1 file - Valid: 0, Invalid: 1", 1)
        )
        self.assertEqual(rc, 1, said)
        self.assertIn(rejected, said)
        self.assertIn("FAIL  kubeconform exited 1.", said)
        self.assertLess(said.index(rejected), said.index("Schema catalogs pinned"))
        self.assert_refs(said)

    def test_a_status_other_than_1_is_passed_through(self):
        rc, said = self.scan(("Get https://raw.githubusercontent.com/...: timeout", 3))
        self.assertEqual(rc, 3, said)
        self.assertIn("FAIL  kubeconform exited 3.", said)
        self.assert_refs(said)

    def test_a_scan_that_validated_nothing_names_the_refs_too(self):
        rc, said = self.scan(("Summary: 0 resource found in 0 file - Valid: 0, Invalid: 0", 0))
        self.assertEqual(rc, 2, said)
        self.assertIn("validated 0 resources", said)
        self.assert_refs(said)

    def test_a_scan_with_no_summary_cannot_run(self):
        rc, said = self.scan(("something other than a summary", 0))
        self.assertEqual(rc, 2, said)
        self.assertIn("printed no summary", said)

    def test_no_kubeconform_cannot_run(self):
        rc, said = self.scan(stub=False)
        self.assertEqual(rc, 2, said)
        self.assertIn("kubeconform is not on PATH", said)

    def test_kubeconform_reads_only_the_pinned_catalogs(self):
        rc, said = self.scan(CLEAN)
        self.assertEqual(rc, 0, said)
        argv = self.argv()
        locations = [argv[i + 1] for i, a in enumerate(argv) if a == "-schema-location"]
        self.assertEqual(len(locations), 2, argv)
        k8s = f"/yannh/kubernetes-json-schema/{_ref('K8S_SCHEMA_REF')}/"
        crds = f"/datreeio/CRDs-catalog/{_ref('CRD_CATALOG_REF')}/"
        self.assertEqual([k8s in loc for loc in locations], [True, False], locations)
        self.assertEqual([crds in loc for loc in locations], [False, True], locations)
        self.assertNotIn("default", locations)

    def test_a_clean_scan_passes_without_the_refs(self):
        rc, said = self.scan(CLEAN)
        self.assertEqual(rc, 0, said)
        self.assertNotIn("Schema catalogs pinned", said)


class ASchemaTheHostDidNotHandOver(KubeconformScan):
    """Says nothing about the manifest, so the scan runs again and never calls it a finding."""

    def test_each_way_kubeconform_reports_one_is_run_again(self):
        for why in NOT_GIVEN:
            with self.subTest(why=why):
                rc, said = self.scan(ended(why), CLEAN)
                self.assertEqual(rc, 0, said)
                self.assertEqual(self.calls(), 2, said)
                self.assertEqual(self.recorded("slept"), [str(PAUSE)])

    def test_the_log_carries_every_run_and_why_the_scan_waited(self):
        refused = ended(REFUSED, CUT_OFF)
        rc, said = self.scan(refused, CLEAN)
        self.assertEqual(rc, 0, said)
        waited = f"Run 1 of {ATTEMPTS}: 2 resource(s) were not validated"
        for line in (refused[0], waited, f"the scan runs again in {PAUSE}s.", CLEAN[0]):
            self.assertIn(line, said)
        self.assertLess(said.index(waited), said.index(CLEAN[0]))

    def test_one_no_run_was_given_cannot_run(self):
        """Each wait doubles the one before it."""
        rc, said = self.scan(ended(REFUSED, REFUSED), ended(REFUSED))
        self.assertEqual(rc, 2, said)
        self.assertEqual(self.calls(), ATTEMPTS)
        waits = [str(PAUSE * 2**n) for n in range(ATTEMPTS - 1)]
        self.assertEqual(self.recorded("slept"), waits)
        self.assertIn("Cannot run: 1 resource(s) were not validated", said)
        self.assertIn(f"the last of {ATTEMPTS}\nruns", said)
        self.assertNotIn("FAIL", said)
        self.assert_refs(said)

    def test_a_manifest_rejected_beside_one_fails_at_once(self):
        rc, said = self.scan(ended(REFUSED, invalid="got number, want string"), CLEAN)
        self.assertEqual(rc, 1, said)
        self.assertEqual(self.calls(), 1)
        self.assertEqual(self.recorded("slept"), [])
        self.assertIn("got number, want string", said)
        self.assertIn("FAIL  kubeconform exited 1.", said)

    def test_a_manifest_rejected_by_a_later_run_fails_there(self):
        """The first run never judged it, so the run that does decides."""
        rc, said = self.scan(ended(REFUSED), ended(invalid="got number, want string"), CLEAN)
        self.assertEqual(rc, 1, said)
        self.assertEqual(self.calls(), 2)
        self.assertIn("got number, want string", said)

    def test_an_error_of_another_kind_beside_one_fails_at_once(self):
        """No catalog having the schema is an answer, and asking again gets it again."""
        for other in (
            *NO_SUCH,
            "error unmarshalling resource: yaml: line 3: mapping values are not allowed",
        ):
            with self.subTest(other=other):
                rc, said = self.scan(ended(REFUSED, other), CLEAN)
                self.assertEqual(rc, 1, said)
                self.assertEqual(self.calls(), 1)
                self.assertIn(other, said)

    def test_a_schema_no_run_can_be_given_is_a_finding(self):
        """The manifest names a kind or a version no catalog could have a schema for."""
        for why in NO_SUCH:
            with self.subTest(why=why):
                rc, said = self.scan(ended(why), CLEAN)
                self.assertEqual(rc, 1, said)
                self.assertEqual(self.calls(), 1)
                self.assertNotIn("Cannot run", said)

    def test_one_among_ten_errors_is_not_read_as_the_only_one(self):
        rc, said = self.scan(ended(REFUSED, *[UNKNOWN] * 9), CLEAN)
        self.assertEqual(rc, 1, said)
        self.assertEqual(self.calls(), 1)

    def test_a_run_that_printed_no_count_of_its_errors_is_not_repeated(self):
        rc, said = self.scan((ended(REFUSED)[0].partition("Summary")[0], 1), CLEAN)
        self.assertEqual(rc, 1, said)
        self.assertEqual(self.calls(), 1)

    def test_every_run_scans_everything_with_the_callers_cache(self):
        paths = ("rendered/", "applicationsets/")
        rc, said = self.scan(ended(REFUSED), CLEAN, paths=paths, KUBECONFORM_CACHE="/schemas")
        self.assertEqual(rc, 0, said)
        first, second = self.argv(1), self.argv(2)
        self.assertEqual(first, second)
        self.assertEqual(tuple(first[-2:]), paths)
        self.assertEqual(first[first.index("-cache") + 1], "/schemas")

    def test_the_waits_leave_the_job_time_for_the_runs(self):
        """The waits between runs take at most a quarter of the time a scanning job has.

        How long a run itself takes is the host's to decide: one that is slow to
        refuse each request can hold four of them past the job's end, when the log
        ends on the last wait rather than on the script's own diagnostic.
        """
        waits = PAUSE * (2 ** (ATTEMPTS - 1) - 1)
        self.assertGreater(waits, 0)
        jobs = {
            name: job["timeout-minutes"]
            for name, job in yaml.safe_load(CI.read_text())["jobs"].items()
            if any(SCRIPT.name in str(step.get("run")) for step in job.get("steps", []))
        }
        self.assertEqual(set(jobs), {"appsets", "validate"})
        for name, minutes in jobs.items():
            self.assertLess(4 * waits, minutes * 60, name)


if __name__ == "__main__":
    unittest.main()
