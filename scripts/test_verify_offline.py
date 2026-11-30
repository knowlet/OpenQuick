#!/usr/bin/env python3
"""Fail-closed checks for the offline syscall observer."""

import contextlib
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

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
DONE = "+++ exited with 0 +++\n"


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
                "case.10": EXECVE + clone3(21) + clone3(23) + "exit_group(0) = ?\n" + DONE,
                "case.21": "exit(0) = ?\n" + DONE,
            })
            report = verify_offline.inspect_trace(paths, threads=True)
        self.assertEqual(report["violations"], [
            "case.10:3: clone3: missing trace for thread 23",
        ])

    def test_empty_worker_trace_is_a_violation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = write_traces(root, {
                "case.10": EXECVE + clone3(21) + "exit_group(0) = ?\n" + DONE,
                "case.21": "",
            })
            report = verify_offline.inspect_trace(paths, threads=True)
        self.assertEqual(report["violations"], ["case.21: missing terminal record"])

    def test_truncated_worker_trace_is_a_violation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = write_traces(root, {
                "case.10": EXECVE + clone3(21) + "exit_group(0) = ?\n" + DONE,
                "case.21": "exit(0) = ?\n",
            })
            report = verify_offline.inspect_trace(paths, threads=True)
        self.assertEqual(report["violations"], ["case.21: missing terminal record"])

    def test_untraced_clone_is_rejected_even_when_its_file_exists(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            leader = (
                EXECVE
                + "clone(child_stack=0x51, flags=CLONE_VM|CLONE_FS|CLONE_FILES|"
                "CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM|CLONE_UNTRACED, "
                "parent_tidptr=0x61, tls=0x71, child_tidptr=0x81) = 22\n"
                + "exit_group(0) = ?\n" + DONE
            )
            paths = write_traces(root, {"case.10": leader, "case.22": "exit(0) = ?\n" + DONE})
            report = verify_offline.inspect_trace(paths, threads=True)
        self.assertEqual(report["violations"], ["case.10:2: clone: untraced clone"])

    def test_untraced_clone_without_a_file_reports_both_holes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            leader = (
                EXECVE
                + "clone(child_stack=0x51, flags=CLONE_THREAD|CLONE_UNTRACED, "
                "parent_tidptr=0x61, tls=0x71, child_tidptr=0x81) = 22\n"
                + "exit_group(0) = ?\n" + DONE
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
                + "exit_group(0) = ?\n" + DONE
            )
            paths = write_traces(root, {
                "case.10": leader,
                "case.21": "exit(0) = ?\n" + DONE,
                "case.22": "exit(0) = ?\n" + DONE,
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
                + "exit_group(0) = ?\n" + DONE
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
                + "exit_group(0) = ?\n" + DONE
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
                "case.10": EXECVE + clone3(21) + "exit_group(0) = ?\n" + DONE,
                "case.21": "exit(0) = ?\n" + DONE,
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
                + "exit_group(0) = ?\n" + DONE
            )
            paths = write_traces(root, {"case.10": leader, "case.22": "exit(0) = ?\n" + DONE})
            report = verify_offline.inspect_trace(paths, threads=True)
        self.assertEqual(report["violations"], ["case.10:2: clone: undecoded clone flags"])

    def test_prlimit64_query_is_read_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            leader = (
                EXECVE
                + "prlimit64(0, RLIMIT_STACK, NULL, {rlim_cur=8192*1024, "
                "rlim_max=RLIM64_INFINITY}) = 0\n"
                + "exit_group(0) = ?\n" + DONE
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
                + "exit_group(0) = ?\n" + DONE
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

    def test_trace_paths_ignore_non_pid_names(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            prefix = root / "case"
            write_traces(root, {
                "case.40": "exit(0) = ?\n",
                "case.1": "exit(0) = ?\n",
                "case.stdout": "not a trace\n",
                "case.40extra": "exit(0) = ?\n",
            })
            paths = verify_offline.trace_paths(prefix)
        self.assertEqual([path.name for path in paths], ["case.1", "case.40"])

    def test_cleanup_does_not_signal_a_pid_that_only_appears_in_a_trace(self):
        unrelated = subprocess.Popen(["/bin/sleep", "60"])
        observed = subprocess.Popen(["/bin/sleep", "60"], start_new_session=True)
        pin = None
        killed = []
        try:
            self.assertTrue(alive(unrelated.pid))
            self.assertTrue(alive(observed.pid))
            pin = verify_offline.pin_task(observed.pid)
            self.assertIsNotNone(pin)
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                trace = root / f"case.{unrelated.pid}"
                trace.write_text(
                    "clone(child_stack=0, flags=CLONE_THREAD) = "
                    + str(unrelated.pid) + "\n",
                    encoding="ascii",
                )
                real_kill = os.kill
                real_killpg = os.killpg

                def reject_kill(pid, sig, *_args):
                    killed.append(("kill", pid, sig))
                    raise AssertionError(f"os.kill {pid}")

                def reject_killpg(pid, sig, *_args):
                    killed.append(("killpg", pid, sig))
                    raise AssertionError(f"os.killpg {pid}")

                def reject_read(*_args, **_kwargs):
                    raise AssertionError("cleanup read a trace")

                with mock.patch.object(os, "kill", reject_kill), \
                        mock.patch.object(os, "killpg", reject_killpg), \
                        mock.patch.object(verify_offline, "read_trace", reject_read):
                    verify_offline.terminate_observation(observed, pin)
            # Delivery of the pidfd signal is asynchronous. Wait for that task,
            # not for an unrelated process whose PID only appeared in a trace.
            observed.wait(timeout=2)
            self.assertFalse(alive(observed.pid))
            self.assertTrue(alive(unrelated.pid))
            self.assertEqual(killed, [])
        finally:
            if pin is not None:
                os.close(pin.fd)
            for process in (observed, unrelated):
                if process.poll() is None:
                    os.kill(process.pid, signal.SIGKILL)
                process.wait(timeout=5)

    def test_trace_open_rejects_fifo_and_symlink_without_blocking(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fifo = root / "case.4"
            os.mkfifo(fifo)
            regular = root / "regular"
            regular.write_text("execve\n", encoding="ascii")
            link = root / "case.5"
            link.symlink_to(regular)
            started = time.monotonic()

            def interrupt(_signum, _frame):
                raise TimeoutError("trace open blocked")

            previous = signal.signal(signal.SIGALRM, interrupt)
            signal.alarm(3)
            try:
                fifo_text, fifo_error = verify_offline.read_trace(fifo)
                link_text, link_error = verify_offline.read_trace(link)
                good = root / "case.6"
                good.write_text(EXECVE + DONE, encoding="ascii")
                good_text, good_error = verify_offline.read_trace(good)
            finally:
                signal.alarm(0)
                signal.signal(signal.SIGALRM, previous)
        self.assertLess(time.monotonic() - started, 2)
        self.assertIsNone(fifo_text)
        self.assertEqual(fifo_error, "case.4: trace is not a regular file")
        self.assertIsNone(link_text)
        self.assertIn("case.5: unreadable trace", link_error)
        self.assertIsNone(good_error)
        self.assertIn("execve", good_text)

    def test_timeout_stops_tasks_before_reading_traces(self):
        strace = shutil.which("strace")
        self.assertIsNotNone(strace, "strace is required")
        marker = f"openquick-observer-fifo-{os.getpid()}-{time.time_ns()}"
        events = []
        real_terminate = verify_offline.terminate_observation
        real_inspect = verify_offline.inspect_trace

        def terminate(process, tracer):
            events.append("terminate")
            real_terminate(process, tracer)

        def inspect(paths, threads=False):
            events.append("inspect")
            return real_inspect(paths, threads)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            work = root / "work"
            work.mkdir()
            os.mkfifo(root / "case.77")

            def interrupt(_signum, _frame):
                raise TimeoutError("timeout cleanup blocked on a trace")

            previous = signal.signal(signal.SIGALRM, interrupt)
            signal.alarm(15)
            try:
                with mock.patch.object(verify_offline, "terminate_observation", terminate), \
                        mock.patch.object(verify_offline, "inspect_trace", inspect):
                    started = time.monotonic()
                    report, _, _ = verify_offline.observe(
                        strace,
                        [sys.executable, "-c", f"import time\ntime.sleep(30)\n# {marker}"],
                        root / "case",
                        work,
                        1,
                    )
                    elapsed = time.monotonic() - started
            finally:
                signal.alarm(0)
                signal.signal(signal.SIGALRM, previous)
                self.kill_marked(marker)
        self.assertEqual(events[:2], ["terminate", "inspect"])
        self.assertTrue(report["timeout"])
        self.assertIn("case.77: trace is not a regular file", report["violations"])
        self.assertLess(elapsed, 10)

    def test_keyboard_interrupt_reaps_the_tracer(self):
        strace = shutil.which("strace")
        self.assertIsNotNone(strace, "strace is required")
        marker = f"openquick-observer-interrupt-{os.getpid()}-{time.time_ns()}"
        procs = []
        real_popen = verify_offline.subprocess.Popen

        def popen(*args, **kwargs):
            proc = real_popen(*args, **kwargs)
            procs.append(proc)

            def communicate(timeout=None):
                raise KeyboardInterrupt

            proc.communicate = communicate
            return proc

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            work = root / "work"
            work.mkdir()

            def interrupt(_signum, _frame):
                raise TimeoutError("interrupt cleanup hung")

            previous = signal.signal(signal.SIGALRM, interrupt)
            signal.alarm(15)
            try:
                with mock.patch.object(verify_offline.subprocess, "Popen", popen):
                    started = time.monotonic()
                    with self.assertRaises(KeyboardInterrupt):
                        verify_offline.observe(
                            strace,
                            [sys.executable, "-c", f"import time\ntime.sleep(60)\n# {marker}"],
                            root / "case",
                            work,
                            30,
                        )
                    elapsed = time.monotonic() - started
                self.assertEqual(len(procs), 1)
                proc = procs[0]
                self.assertIsNotNone(proc.returncode)
                self.assertFalse(alive(proc.pid))
                self.assertFalse(self.marked_alive(marker))
                self.assertLess(elapsed, 10)
            finally:
                signal.alarm(0)
                signal.signal(signal.SIGALRM, previous)
                self.kill_marked(marker)

    def test_keyboard_interrupt_during_pin_reaps_the_tracer(self):
        strace = shutil.which("strace")
        self.assertIsNotNone(strace, "strace is required")
        marker = f"openquick-observer-pin-{os.getpid()}-{time.time_ns()}"
        procs = []
        real_popen = verify_offline.subprocess.Popen

        def popen(*args, **kwargs):
            proc = real_popen(*args, **kwargs)
            procs.append(proc)
            return proc

        def pin(_pid):
            raise KeyboardInterrupt

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            work = root / "work"
            work.mkdir()

            def interrupt(_signum, _frame):
                raise TimeoutError("pin cleanup hung")

            previous = signal.signal(signal.SIGALRM, interrupt)
            signal.alarm(15)
            try:
                with mock.patch.object(verify_offline.subprocess, "Popen", popen), \
                        mock.patch.object(verify_offline, "pin_task", pin):
                    started = time.monotonic()
                    with self.assertRaises(KeyboardInterrupt):
                        verify_offline.observe(
                            strace,
                            [sys.executable, "-c", f"import time\ntime.sleep(60)\n# {marker}"],
                            root / "case",
                            work,
                            30,
                        )
                    elapsed = time.monotonic() - started
                self.assertEqual(len(procs), 1)
                proc = procs[0]
                self.assertIsNotNone(proc.returncode)
                self.assertFalse(alive(proc.pid))
                self.assertFalse(self.marked_alive(marker))
                self.assertLess(elapsed, 10)
            finally:
                signal.alarm(0)
                signal.signal(signal.SIGALRM, previous)
                self.kill_marked(marker)

    def test_failed_identity_reread_drops_the_pidfd(self):
        proc = subprocess.Popen(["/bin/sleep", "60"])
        try:
            identity = verify_offline.task_identity(proc.pid)
            self.assertIsNotNone(identity)
            before = set(os.listdir("/proc/self/fd"))
            with mock.patch.object(verify_offline, "task_identity", return_value=None):
                pinned = verify_offline.open_verified_pidfd(proc.pid, identity[0])
            after = set(os.listdir("/proc/self/fd"))
            self.assertIsNone(pinned)
            self.assertEqual(before, after)
            self.assertTrue(alive(proc.pid))
        finally:
            if proc.poll() is None:
                os.kill(proc.pid, signal.SIGKILL)
            proc.wait(timeout=5)

    def test_task_identity_turns_emfile_into_none(self):
        with mock.patch.object(Path, "read_bytes", side_effect=OSError(errno.EMFILE, "Too many open files")):
            self.assertIsNone(verify_offline.task_identity(os.getpid()))

    def test_timeout_kills_reparented_worker(self):
        strace = shutil.which("strace")
        self.assertIsNotNone(strace, "strace is required")
        marker = f"openquick-observer-reparent-{os.getpid()}-{time.time_ns()}"
        script = """
import os
import sys
import time
work = sys.argv[1]
if os.fork() == 0:
    parent_path = os.path.join(work, "parent")
    deadline = time.time() + 5
    while time.time() < deadline and not os.path.exists(parent_path):
        time.sleep(0.01)
    parent = int(open(parent_path, encoding="ascii").read())
    while time.time() < deadline and os.getppid() == parent:
        time.sleep(0.01)
    with open(os.path.join(work, "proof"), "w", encoding="ascii") as handle:
        handle.write("%d %d %d\\n" % (os.getpid(), parent, os.getppid()))
    time.sleep(120)
    os._exit(0)
with open(os.path.join(work, "parent"), "w", encoding="ascii") as handle:
    handle.write(str(os.getpid()))
os._exit(0)
""".lstrip()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            work = root / "work"
            work.mkdir()

            def interrupt(_signum, _frame):
                raise TimeoutError("reparented worker survived the timeout")

            previous = signal.signal(signal.SIGALRM, interrupt)
            signal.alarm(20)
            try:
                started = time.monotonic()
                report, _, _ = verify_offline.observe(
                    strace,
                    [sys.executable, "-c", script, str(work), marker],
                    root / "reparent",
                    work,
                    4,
                )
                elapsed = time.monotonic() - started
                worker, parent, ppid = (int(part) for part in (work / "proof").read_text(encoding="ascii").split())
                worker_alive = alive(worker)
            finally:
                signal.alarm(0)
                signal.signal(signal.SIGALRM, previous)
                self.kill_marked(marker)
        self.assertEqual(ppid, 1)
        self.assertNotEqual(parent, ppid)
        self.assertFalse(worker_alive)
        self.assertTrue(report["timeout"])
        self.assertIn("execution timed out", report["violations"])
        self.assertLess(elapsed, 15)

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

    def marked_alive(self, marker):
        encoded = marker.encode()
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            try:
                cmdline = Path(f"/proc/{entry}/cmdline").read_bytes()
            except OSError:
                continue
            if encoded in cmdline and alive(int(entry)):
                return True
        return False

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
    def run_observer(self, output, binary, extra):
        argv = [
            "verify_offline.py",
            "--binary",
            str(binary),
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

    def test_summary_hashes_staged_copies_of_distinct_binaries(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cli = root / "cli-src"
            e2e = root / "e2e-src"
            shutil.copy("/bin/true", cli)
            shutil.copy("/bin/false", e2e)
            cli.chmod(0o755)
            e2e.chmod(0o755)
            cli_hash = hashlib.sha256(cli.read_bytes()).hexdigest()
            e2e_hash = hashlib.sha256(e2e.read_bytes()).hexdigest()
            self.assertNotEqual(cli_hash, e2e_hash)
            output = root / "out"
            output.mkdir()
            replaced = {"done": False}
            real_observe = verify_offline.observe

            def observe(*args, **kwargs):
                if not replaced["done"]:
                    cli.write_bytes(e2e.read_bytes())
                    replaced["done"] = True
                return real_observe(*args, **kwargs)

            with mock.patch.object(verify_offline, "observe", observe):
                code, summary, printed = self.run_observer(
                    output, cli, ["--e2e-binary", str(e2e)],
                )
            self.assertTrue(replaced["done"])
            self.assertEqual(summary["binary_sha256"], cli_hash, printed)
            self.assertEqual(summary["e2e_binary_sha256"], e2e_hash, printed)
            self.assertNotEqual(summary["binary_sha256"], summary["e2e_binary_sha256"])
            staged_cli = Path(summary["results"]["status"]["command"][0])
            staged_e2e = Path(summary["results"]["e2e"]["command"][0])
            self.assertNotEqual(staged_cli.resolve(), cli.resolve())
            self.assertNotEqual(staged_e2e.resolve(), e2e.resolve())
            self.assertFalse(verify_offline.within(staged_cli, output))
            self.assertFalse(verify_offline.within(staged_e2e, output))
            self.assertNotIn("noexec", verify_offline.mount_options(staged_cli.parent))
            self.assertEqual(hashlib.sha256(staged_cli.read_bytes()).hexdigest(), cli_hash)
            self.assertEqual(hashlib.sha256(staged_e2e.read_bytes()).hexdigest(), e2e_hash)
            self.assertNotEqual(hashlib.sha256(cli.read_bytes()).hexdigest(), cli_hash)
            for name in ("status", "demo", "gateway", "unknown", "extra-argument"):
                self.assertEqual(summary["results"][name]["command"][0], str(staged_cli))
                self.assertEqual(summary["results"][name]["exit_code"], 0)
            self.assertEqual(summary["results"]["e2e"]["exit_code"], 1)
            self.assertTrue(summary["results"]["negative-control"]["passed"], printed)
            self.assertTrue(summary["results"]["process-control"]["passed"], printed)
            self.assertNotEqual(code, 0)

    def test_stage_rejects_cleared_execute_bits_and_keeps_source_mode(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            blocked = root / "blocked"
            shutil.copy("/bin/true", blocked)
            blocked.chmod(0o644)
            with self.assertRaises(OSError) as caught:
                verify_offline.stage_executable(blocked, root / "staged-blocked")
            self.assertIn("not executable", str(caught.exception))
            self.assertFalse((root / "staged-blocked").exists())
            source = root / "owned"
            shutil.copy("/bin/true", source)
            source.chmod(0o700)
            destination, digest = verify_offline.stage_executable(source, root / "staged-owned")
            self.assertEqual(stat.S_IMODE(destination.stat().st_mode), 0o700)
            self.assertEqual(digest, hashlib.sha256(source.read_bytes()).hexdigest())
            self.assertTrue(os.access(destination, os.X_OK))

    def test_stage_rejects_a_fifo_without_blocking(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fifo = root / "fifo"
            os.mkfifo(fifo, 0o644)
            started = time.monotonic()

            def interrupt(_signum, _frame):
                raise TimeoutError("staging a FIFO blocked")

            previous = signal.signal(signal.SIGALRM, interrupt)
            signal.alarm(3)
            try:
                with self.assertRaises(OSError) as caught:
                    verify_offline.stage_executable(fifo, root / "staged-fifo")
            finally:
                signal.alarm(0)
                signal.signal(signal.SIGALRM, previous)
            self.assertLess(time.monotonic() - started, 2)
            self.assertIn("not a regular file", str(caught.exception))
            self.assertFalse((root / "staged-fifo").exists())

    def test_mount_options_see_noexec(self):
        self.assertIn("noexec", verify_offline.mount_options("/dev/pts"))
        self.assertNotIn("noexec", verify_offline.mount_options("/"))

    def test_staging_directory_skips_noexec_and_reports_when_none_remain(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory)

            def options(path):
                resolved = Path(path).resolve()
                if verify_offline.within(resolved, evidence):
                    return {"rw", "noexec"}
                return {"rw"}

            with mock.patch.object(verify_offline, "mount_options", options):
                staged = verify_offline.staging_directory(evidence)
            try:
                self.assertFalse(verify_offline.within(staged, evidence))
            finally:
                os.rmdir(staged)
        with mock.patch.object(verify_offline, "mount_options", return_value={"rw", "noexec"}):
            with self.assertRaises(OSError) as caught:
                verify_offline.staging_directory(Path("/tmp"))
        self.assertIn("executable filesystem", str(caught.exception))
        self.assertIn("noexec", str(caught.exception))

    def test_summary_omits_e2e_hash_without_the_flag(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "out"
            output.mkdir()
            _, summary, printed = self.run_observer(output, "/bin/true", [])
        self.assertNotIn("e2e_binary_sha256", summary, printed)
        self.assertEqual(
            summary["binary_sha256"],
            hashlib.sha256(Path("/bin/true").read_bytes()).hexdigest(),
        )


class AcceptanceCommandTests(unittest.TestCase):
    def test_acceptance_block_is_fresh_and_stops_on_failure(self):
        text = Path(__file__).resolve().parents[1].joinpath("docs", "acceptance.md").read_text()
        blocks = []
        remaining = text
        while "```sh\n" in remaining:
            remaining = remaining.split("```sh\n", 1)[1]
            block, remaining = remaining.split("```", 1)
            blocks.append(block)
        block = next(item for item in blocks if "verify_offline.py" in item)
        self.assertTrue(block.startswith("set -e\n"))
        self.assertIn("evidence=$(mktemp -d)\n", block)
        self.assertIn('--output-dir "$evidence"\n', block)
        self.assertLess(block.index("set -e\n"), block.index("verify_offline.py"))
        self.assertLess(block.index("mktemp -d"), block.index("verify_offline.py"))
        self.assertLess(block.index("verify_offline.py"), block.index("test_verify_offline.py"))
        self.assertNotIn("/tmp/openquick-offline-evidence", block)


if __name__ == "__main__":
    unittest.main()
