#!/usr/bin/env python3
"""Fail-closed checks for the offline syscall observer."""

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import signal
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_offline


EXECVE = (
    'execve("./offline_control_plane", '
    '["./offline_control_plane", "--test-threads=1"], 0x1 /* 1 var */) = 0\n'
)
THREAD_FLAGS = (
    "CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM|"
    "CLONE_SETTLS|CLONE_PARENT_SETTID|CLONE_CHILD_CLEARTID"
)


def clone3(thread_id):
    return (
        "clone3({flags=" + THREAD_FLAGS + ", child_tid=0x11, parent_tid=0x11, "
        "exit_signal=0, stack=0x21, stack_size=0x31, tls=0x41} => "
        "{parent_tid=[" + str(thread_id) + "]}, 88) = " + str(thread_id) + "\n"
    )


def write_traces(directory, files):
    paths = []
    for name, text in files.items():
        path = directory / name
        path.write_text(text)
        paths.append(path)
    return sorted(paths)


def alive(pid):
    try:
        stat = Path(f"/proc/{pid}/stat").read_bytes().decode("utf-8", "surrogateescape")
    except OSError:
        return False
    end = stat.rfind(")")
    if end < 0:
        return True
    state = stat[end + 2:].split(maxsplit=1)[0]
    return state not in {"Z", "X"}


class TraceInspectionTests(unittest.TestCase):
    def test_missing_worker_trace_is_a_violation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = write_traces(root, {
                "case.10": EXECVE + clone3(21) + clone3(23) + "exit_group(0) = ?\n",
                "case.21": "exit(0) = ?\n",
            })
            report = verify_offline.inspect_trace(paths, threads=True)
        self.assertEqual(report["violations"], [
            "case.10:3: clone3: missing trace for thread 23",
        ])

    def test_untraced_clone_is_rejected_even_when_its_file_exists(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            leader = (
                EXECVE
                + "clone(child_stack=0x51, flags=CLONE_VM|CLONE_FS|CLONE_FILES|"
                "CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM|CLONE_UNTRACED, "
                "parent_tidptr=0x61, tls=0x71, child_tidptr=0x81) = 22\n"
                + "exit_group(0) = ?\n"
            )
            paths = write_traces(root, {"case.10": leader, "case.22": "exit(0) = ?\n"})
            report = verify_offline.inspect_trace(paths, threads=True)
        self.assertEqual(report["violations"], ["case.10:2: clone: untraced clone"])

    def test_untraced_clone_without_a_file_reports_both_holes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            leader = (
                EXECVE
                + "clone(child_stack=0x51, flags=CLONE_THREAD|CLONE_UNTRACED, "
                "parent_tidptr=0x61, tls=0x71, child_tidptr=0x81) = 22\n"
                + "exit_group(0) = ?\n"
            )
            paths = write_traces(root, {"case.10": leader})
            report = verify_offline.inspect_trace(paths, threads=True)
        self.assertEqual(report["violations"], [
            "case.10:2: clone: untraced clone",
            "case.10:2: clone: missing trace for thread 22",
        ])

    def test_traced_clone_and_clone3_have_no_violations(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            leader = (
                EXECVE
                + clone3(21)
                + "clone(child_stack=0x51, flags=CLONE_VM|CLONE_FS|CLONE_FILES|"
                "CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM, parent_tidptr=0x61, "
                "tls=0x71, child_tidptr=0x81) = 22\n"
                + "exit_group(0) = ?\n"
            )
            paths = write_traces(root, {
                "case.10": leader,
                "case.21": "exit(0) = ?\n",
                "case.22": "exit(0) = ?\n",
            })
            report = verify_offline.inspect_trace(paths, threads=True)
        self.assertEqual(report["violations"], [])

    def test_failed_clone_does_not_require_a_trace(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            leader = (
                EXECVE
                + "clone(child_stack=0x51, flags=" + THREAD_FLAGS + ", "
                "parent_tidptr=0x61, tls=0x71, child_tidptr=0x81) = -1 EAGAIN "
                "(Resource temporarily unavailable)\n"
                + "exit_group(0) = ?\n"
            )
            paths = write_traces(root, {"case.10": leader})
            report = verify_offline.inspect_trace(paths, threads=True)
        self.assertEqual(report["violations"], [])

    def test_resumed_clone_requires_a_trace(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            leader = (
                EXECVE
                + "clone(child_stack=0x51, flags=CLONE_VM|CLONE_FS|CLONE_FILES|"
                "CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM, parent_tidptr=0x61, "
                "tls=0x71, child_tidptr=0x81 <unfinished ...>\n"
                + "<... clone resumed>) = 22\n"
                + "exit_group(0) = ?\n"
            )
            paths = write_traces(root, {"case.10": leader})
            report = verify_offline.inspect_trace(paths, threads=True)
        self.assertEqual(report["violations"], [
            "case.10:3: clone: missing trace for thread 22",
        ])

    def test_cli_mode_rejects_a_traced_clone_thread(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = write_traces(root, {
                "case.10": EXECVE + clone3(21) + "exit_group(0) = ?\n",
                "case.21": "exit(0) = ?\n",
            })
            report = verify_offline.inspect_trace(paths, threads=False)
        self.assertEqual(report["violations"], [
            "case.10:2: clone3: process creation or unexpected thread",
        ])

    def test_unnamed_clone_bits_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            leader = (
                EXECVE
                + "clone(child_stack=0x51, flags=CLONE_THREAD|0x00800000, "
                "parent_tidptr=0x61, tls=0x71, child_tidptr=0x81) = 22\n"
                + "exit_group(0) = ?\n"
            )
            paths = write_traces(root, {"case.10": leader, "case.22": "exit(0) = ?\n"})
            report = verify_offline.inspect_trace(paths, threads=True)
        self.assertEqual(report["violations"], ["case.10:2: clone: undecoded clone flags"])

    def test_prlimit64_query_is_read_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            leader = (
                EXECVE
                + "prlimit64(0, RLIMIT_STACK, NULL, {rlim_cur=8192*1024, "
                "rlim_max=RLIM64_INFINITY}) = 0\n"
                + "exit_group(0) = ?\n"
            )
            paths = write_traces(root, {"case.10": leader})
            report = verify_offline.inspect_trace(paths, threads=False)
        self.assertEqual(report["violations"], [])

    def test_prlimit64_new_limit_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            leader = (
                EXECVE
                + "prlimit64(0, RLIMIT_NOFILE, {rlim_cur=1024, rlim_max=1024}, NULL) = 0\n"
                + "exit_group(0) = ?\n"
            )
            paths = write_traces(root, {"case.10": leader})
            report = verify_offline.inspect_trace(paths, threads=False)
        self.assertEqual(report["violations"], [
            "case.10:2: prlimit64: resource limit change",
        ])

    def test_real_thread_clones_match_trace_files(self):
        strace = shutil.which("strace")
        self.assertIsNotNone(strace, "strace is required")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            work = root / "work"
            work.mkdir()
            report, _, _ = verify_offline.observe(
                strace,
                [sys.executable, "-c", "import threading; threading.Thread(target=lambda: None).start()"],
                root / "threads",
                work,
                30,
                threads=True,
            )
        clone_violations = [
            item for item in report["violations"] if ": clone" in item or ": clone3:" in item
        ]
        self.assertEqual(clone_violations, [])
        self.assertFalse(report["timeout"])
        self.assertEqual(report["exit_code"], 0)
        self.assertGreaterEqual(
            report["syscalls"].get("clone", 0) + report["syscalls"].get("clone3", 0),
            1,
        )


class TerminationTests(unittest.TestCase):
    def test_process_parent_ignores_parentheses_in_comm(self):
        self.assertEqual(verify_offline.parent_pid("42 (python3) S 7 42 42 0"), 7)
        self.assertEqual(verify_offline.parent_pid("42 (a) b) S 9 1 1"), 9)
        self.assertIsNone(verify_offline.parent_pid("42 (no closing paren S 9"))
        self.assertIsNone(verify_offline.parent_pid("42 (python3) S not-a-pid"))

    def test_trace_pids_come_from_filenames_and_clone_results(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            prefix = root / "case"
            write_traces(root, {
                "case.40": (
                    "clone3({flags=" + THREAD_FLAGS + "}, 88) = 41\n"
                    "<... clone resumed>) = 42\n"
                    "clone(child_stack=0, flags=CLONE_THREAD) = -1 EAGAIN (Resource temporarily unavailable)\n"
                    'execve("/bin/clone", ["/bin/clone"], 0x1 /* 1 var */) = 0\n'
                ),
                "case.1": "exit(0) = ?\n",
                "case.stdout": "not a trace\n",
                "case.40extra": "exit(0) = ?\n",
            })
            paths = verify_offline.trace_paths(prefix)
            self.assertEqual([path.name for path in paths], ["case.1", "case.40"])
            self.assertEqual(verify_offline.traced_pids(paths), {40})
            self.assertEqual(verify_offline.pids_recorded_in_traces(paths), {41, 42})

    def test_timeout_kills_setsid_descendant_and_returns(self):
        strace = shutil.which("strace")
        self.assertIsNotNone(strace, "strace is required")
        marker = f"openquick-observer-descendant-{os.getpid()}-{time.time_ns()}"
        script = """
import os
import sys
import time
work = sys.argv[1]
marker = sys.argv[2]
if os.fork() == 0:
    os.setsid()
    with open(os.path.join(work, "descendant.pid"), "w", encoding="ascii") as handle:
        handle.write("%d %d\\n" % (os.getpid(), os.getsid(0)))
    sys.stdout.write(marker + "\\n")
    sys.stdout.flush()
    sys.stderr.write(marker + "\\n")
    sys.stderr.flush()
    open(os.path.join(work, "ready"), "w", encoding="ascii").close()
    time.sleep(120)
    os._exit(0)
deadline = time.time() + 5
while time.time() < deadline and not os.path.exists(os.path.join(work, "ready")):
    time.sleep(0.01)
if not os.path.exists(os.path.join(work, "ready")):
    os._exit(3)
time.sleep(120)
""".lstrip()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            work = root / "work"
            work.mkdir()
            def interrupt(_signum, _frame):
                raise TimeoutError("observe hung while a descendant held the pipes")

            previous = signal.signal(signal.SIGALRM, interrupt)
            signal.alarm(20)
            try:
                started = time.monotonic()
                report, stdout, stderr = verify_offline.observe(
                    strace,
                    [sys.executable, "-u", "-c", script, str(work), marker],
                    root / "timeout-case",
                    work,
                    2,
                )
                elapsed = time.monotonic() - started
                details = (work / "descendant.pid").read_text(encoding="ascii").split()
                pid, sid = int(details[0]), int(details[1])
                descendant_alive = alive(pid)
            finally:
                signal.alarm(0)
                signal.signal(signal.SIGALRM, previous)
                self.kill_marked(marker)
        self.assertEqual(pid, sid)
        self.assertFalse(descendant_alive)
        self.assertTrue(report["timeout"])
        self.assertIn("execution timed out", report["violations"])
        self.assertLess(elapsed, 12)
        self.assertIn(marker, stdout)
        self.assertIn(marker, stderr)

    def kill_marked(self, marker):
        encoded = marker.encode()
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            try:
                cmdline = Path(f"/proc/{entry}/cmdline").read_bytes()
            except OSError:
                continue
            if encoded in cmdline:
                try:
                    os.kill(int(entry), signal.SIGKILL)
                except OSError:
                    pass


class ReportTests(unittest.TestCase):
    def run_observer(self, output, extra):
        argv = [
            "verify_offline.py",
            "--binary",
            "/bin/true",
            "--output-dir",
            str(output),
            "--timeout",
            "30",
            *extra,
        ]
        previous = sys.argv
        stdout = io.StringIO()
        sys.argv = argv
        try:
            with contextlib.redirect_stdout(stdout):
                code = verify_offline.main()
        finally:
            sys.argv = previous
        summary = json.loads((output / "summary.json").read_text())
        return code, summary, stdout.getvalue()

    def test_summary_records_e2e_binary_sha256(self):
        digest = hashlib.sha256(Path("/bin/true").read_bytes()).hexdigest()
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "out"
            output.mkdir()
            code, summary, printed = self.run_observer(output, ["--e2e-binary", "/bin/true"])
        self.assertEqual(summary["e2e_binary_sha256"], digest, printed)
        self.assertEqual(summary["binary_sha256"], digest)
        self.assertTrue(summary["results"]["negative-control"]["passed"], printed)
        self.assertTrue(summary["results"]["process-control"]["passed"], printed)
        self.assertNotEqual(code, 0)

    def test_summary_omits_e2e_hash_without_the_flag(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "out"
            output.mkdir()
            _, summary, printed = self.run_observer(output, [])
        self.assertNotIn("e2e_binary_sha256", summary, printed)
        self.assertEqual(
            summary["binary_sha256"],
            hashlib.sha256(Path("/bin/true").read_bytes()).hexdigest(),
        )


if __name__ == "__main__":
    unittest.main()
