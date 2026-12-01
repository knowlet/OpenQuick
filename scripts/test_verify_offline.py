#!/usr/bin/env python3
"""Fail-closed checks for the offline syscall observer."""

import contextlib
import errno
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import select
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import threading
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


@contextlib.contextmanager
def executable_directory(evidence):
    """A directory on an executable mount, outside evidence.

    Production staging uses the same choice. Evidence stays where the caller
    put it, including on a noexec temporary directory.
    """
    path = verify_offline.staging_directory(evidence)
    try:
        yield path
    finally:
        shutil.rmtree(path)


def mode_bits_allow_execute(info):
    """Owner/group/other execute bits, ignoring ACLs. Used to build fixtures."""
    mode = stat.S_IMODE(info.st_mode)
    if os.geteuid() == 0:
        return bool(mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
    if info.st_uid == os.geteuid():
        return bool(mode & stat.S_IXUSR)
    groups = set(os.getgroups())
    groups.add(os.getegid())
    if info.st_gid in groups:
        return bool(mode & stat.S_IXGRP)
    return bool(mode & stat.S_IXOTH)


def passwordless_sudo():
    try:
        result = subprocess.run(["sudo", "-n", "true"], capture_output=True, check=False)
    except OSError:
        return False
    return result.returncode == 0


def foreign_caller_ids():
    """Uid and gid that will act as the caller for a foreign-owned fixture.

    Root drops to an unprivileged account. Any other user needs passwordless
    sudo to chown the fixture to root. Neither available is a failure, not a
    skipped test.
    """
    if os.geteuid() == 0:
        try:
            import pwd
            entry = pwd.getpwnam("nobody")
            uid, gid = entry.pw_uid, entry.pw_gid
        except KeyError:
            uid, gid = 65534, 65534
        if uid == 0 or gid == 0:
            raise AssertionError(
                "prerequisite: no unprivileged uid and gid are available to drop to from root"
            )
        return uid, gid
    if not passwordless_sudo():
        raise AssertionError(
            "prerequisite: foreign-owner staging needs root or passwordless sudo "
            "(sudo -n true failed). docs/acceptance.md requires one of those "
            "for the acceptance block"
        )
    return os.geteuid(), os.getegid()


def _acl_blob(uid):
    undefined = 0xFFFFFFFF
    entries = (
        (0x01, 6, undefined),  # owner rw-
        (0x02, 5, uid),        # named user r-x
        (0x04, 4, undefined),  # owning group r--
        (0x10, 5, undefined),  # mask r-x
        (0x20, 0, undefined),  # other ---
    )
    blob = struct.pack("<I", 2)
    blob += b"".join(struct.pack("<HHI", tag, perm, ident) for tag, perm, ident in entries)
    return blob


def make_root_owned(path, mode, acl_uid=None):
    """Own path as root:root with mode. Optionally grant acl_uid r-x by ACL."""
    if os.geteuid() == 0:
        os.chown(path, 0, 0)
        os.chmod(path, mode)
    else:
        subprocess.run(["sudo", "-n", "chown", "root:root", str(path)], check=True)
        subprocess.run(["sudo", "-n", "chmod", f"{mode:04o}", str(path)], check=True)
    if acl_uid is None:
        return
    blob = _acl_blob(acl_uid)
    if os.geteuid() == 0:
        os.setxattr(path, "system.posix_acl_access", blob)
        return
    subprocess.run(
        [
            "sudo", "-n", "python3", "-c",
            "import os, sys; os.setxattr(sys.argv[1], 'system.posix_acl_access', sys.stdin.buffer.read())",
            str(path),
        ],
        input=blob,
        check=True,
    )


def run_as_foreign_caller(directory, work):
    """Run work(uid) as an unprivileged caller. Root drops; others stay put.

    directory is given to the dropped uid so that caller can create the staged
    copy. The fixture files inside it stay owned by root.
    """
    uid, gid = foreign_caller_ids()
    if os.geteuid() != 0:
        work(uid)
        return
    os.chown(directory, uid, gid)
    os.chmod(directory, 0o700)
    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(read_fd)
            os.setgroups([])
            os.setgid(gid)
            os.setuid(uid)
            if os.geteuid() != uid or os.geteuid() == 0:
                raise AssertionError(f"did not drop privileges, euid {os.geteuid()}")
            work(uid)
            os.write(write_fd, b"\0")
        except BaseException:
            import traceback
            os.write(write_fd, traceback.format_exc().encode("utf-8", "replace")[:1_000_000])
        finally:
            os._exit(0)
    os.close(write_fd)
    # Read until the child closes the pipe, then wait. Waiting first deadlocks
    # when the traceback is larger than the pipe buffer (64 KiB on Linux):
    # the child blocks in write and the parent blocks in waitpid.
    message, status = read_then_reap(read_fd, pid)
    if message == b"\0" and os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0:
        return
    detail = message.decode("utf-8", "replace").strip()
    if os.WIFSIGNALED(status):
        detail = f"killed by signal {os.WTERMSIG(status)}\n{detail}"
    raise AssertionError(detail or f"unprivileged caller exited with status {status}")


def read_then_reap(read_fd, pid):
    """Drain a child's pipe to EOF, then waitpid. Returns (bytes, status)."""
    chunks = []
    while True:
        piece = os.read(read_fd, 65536)
        if not piece:
            break
        chunks.append(piece)
    os.close(read_fd)
    _pid, status = os.waitpid(pid, 0)
    return b"".join(chunks), status


def can_traverse(info, uid, gid):
    """True when uid may search this directory.

    Linux applies only the matching class. Owner without execute is denied
    even when the other class has execute. The same is true for the group
    class when the caller is not the owner.
    """
    mode = stat.S_IMODE(info.st_mode)
    if info.st_uid == uid:
        return bool(mode & stat.S_IXUSR)
    if info.st_gid == gid:
        return bool(mode & stat.S_IXGRP)
    return bool(mode & stat.S_IXOTH)


def ancestors_allow_traverse(path, uid, gid):
    """True when uid can search path and every existing ancestor.

    The fixture directory itself is chowned for the dropped uid. The
    directory that will hold that fixture, and an ancestor such as /root
    with mode 0700, are not. The dropped uid never reaches the fixture.
    """
    current = Path(path).resolve()
    for ancestor in (current, *current.parents):
        try:
            info = ancestor.stat()
        except OSError:
            return False
        if not can_traverse(info, uid, gid):
            return False
    return True


def foreign_owner_directory(evidence):
    """Executable directory outside evidence that the dropped uid can reach.

    The observer's staging directory is the right mount, but with /tmp and
    /var/tmp noexec it can land on the checkout's target directory. When that
    checkout is under a root-only ancestor, every foreign-owner case fails
    before it stages a file.
    """
    uid, gid = foreign_caller_ids()
    evidence = Path(evidence).resolve()
    candidates = [Path("/var/tmp"), Path("/tmp"), Path("/dev/shm"), Path.cwd() / "target", Path.home()]
    errors = []
    seen = set()
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
        except OSError as error:
            errors.append(f"{candidate}: {error.strerror}")
            continue
        if resolved in seen:
            continue
        seen.add(resolved)
        if verify_offline.within(resolved, evidence):
            errors.append(f"{resolved}: inside the evidence directory")
            continue
        if not resolved.exists():
            try:
                resolved.mkdir(parents=True, exist_ok=True)
            except OSError as error:
                errors.append(f"{resolved}: {error.strerror}")
                continue
        probe = resolved
        try:
            options = verify_offline.mount_options(probe)
        except OSError as error:
            errors.append(f"{resolved}: {error}")
            continue
        if "noexec" in options:
            errors.append(f"{resolved}: noexec")
            continue
        if not ancestors_allow_traverse(resolved, uid, gid):
            errors.append(f"{resolved}: dropped uid {uid} cannot traverse an ancestor")
            continue
        try:
            resolved.mkdir(parents=True, exist_ok=True)
            return Path(tempfile.mkdtemp(prefix="openquick-foreign-", dir=resolved))
        except OSError as error:
            errors.append(f"{resolved}: {error.strerror}")
    raise AssertionError(
        "foreign-owner fixtures need an executable directory whose ancestors "
        "the unprivileged uid can traverse; " + "; ".join(errors)
    )


@contextlib.contextmanager
def foreign_executable_directory(evidence):
    path = foreign_owner_directory(evidence)
    try:
        yield path
    finally:
        shutil.rmtree(path)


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


def default_sigint_child(test_id):
    """Run one test in a fresh interpreter whose SIGINT starts at SIG_DFL.

    A parent that inherited SIG_IGN never installs KeyboardInterrupt, so these
    tests would hang instead of exercising the verifier. SIG_DFL must be set
    before the interpreter starts; setting it afterwards kills the process.
    """
    if os.environ.get("OPENQUICK_INTERRUPT_CHILD") == test_id:
        return False
    script = (
        "import os, signal, sys\n"
        "signal.signal(signal.SIGINT, signal.SIG_DFL)\n"
        "os.execv(sys.executable, [sys.executable, sys.argv[1], sys.argv[2]])\n"
    )
    completed = subprocess.run(
        [sys.executable, "-c", script, str(Path(__file__).resolve()), test_id],
        env={**os.environ, "OPENQUICK_INTERRUPT_CHILD": test_id},
        capture_output=True,
        text=True,
        timeout=40,
        check=False,
    )
    if completed.returncode != 0:
        raise AssertionError(
            f"{test_id} exited {completed.returncode}\n"
            f"stdout:\n{completed.stdout}\nstderr:\n{completed.stderr}"
        )
    return True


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

    def test_cleanup_signals_only_the_tracer_group(self):
        unrelated = subprocess.Popen(["/bin/sleep", "60"])
        observed = subprocess.Popen(
            ["/bin/sleep", "60"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        killed = []
        real_killpg = os.killpg
        try:
            self.assertTrue(alive(unrelated.pid))
            self.assertTrue(alive(observed.pid))

            def reject_kill(pid, sig, *_args):
                killed.append(("kill", pid, sig))
                raise AssertionError(f"os.kill {pid}")

            def track_killpg(pid, sig, *_args):
                killed.append(("killpg", pid, sig))
                if pid != observed.pid or sig != signal.SIGKILL:
                    raise AssertionError(f"os.killpg {pid} {sig}")
                return real_killpg(pid, sig)

            with mock.patch.object(os, "kill", reject_kill), \
                    mock.patch.object(os, "killpg", track_killpg):
                self.assertIsNone(verify_offline.stop_observation(observed, 2))
            self.assertFalse(alive(observed.pid))
            self.assertTrue(alive(unrelated.pid))
            self.assertEqual(killed, [("killpg", observed.pid, signal.SIGKILL)])
        finally:
            verify_offline.close_pipes(observed)
            for process in (observed, unrelated):
                if process.poll() is None:
                    os.kill(process.pid, signal.SIGKILL)
                process.wait(timeout=5)

    def test_cleanup_does_not_signal_a_reaped_tracer_group(self):
        with subprocess.Popen(["/bin/true"], start_new_session=True) as proc:
            self.assertEqual(proc.wait(timeout=2), 0)
            with mock.patch.object(os, "killpg") as killpg:
                self.assertIsNone(verify_offline.stop_observation(proc, 2))
            killpg.assert_not_called()

    def test_cleanup_does_not_signal_when_tracer_ownership_is_unverified(self):
        process = mock.Mock(pid=1234, returncode=None)
        with mock.patch.object(os, "waitid", side_effect=ChildProcessError(
            errno.ECHILD, "No child processes"
        )) as waitid, mock.patch.object(os, "killpg") as killpg:
            warning = verify_offline.stop_observation(process, 2)
        self.assertIn("did not signal its group", warning)
        waitid.assert_called_once_with(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        killpg.assert_not_called()
        process.wait.assert_not_called()

    def test_observer_rejects_nondefault_sigchld_before_launch(self):
        for handler in (signal.SIG_IGN, lambda *_: None):
            with self.subTest(handler=handler), \
                    mock.patch.object(signal, "getsignal", return_value=handler), \
                    mock.patch.object(subprocess, "Popen") as popen:
                with self.assertRaisesRegex(ValueError, "SIGCHLD"):
                    verify_offline.observe("strace", [], Path("unused"), Path("unused"), 1)
                popen.assert_not_called()

    def test_main_reinstalls_waitable_sigchld_before_spawning(self):
        def check_disposition(*args, **kwargs):
            install.assert_called_once_with(signal.SIGCHLD, signal.SIG_DFL)
            return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

        with mock.patch.object(sys, "argv", ["verify_offline.py"]), \
                mock.patch.object(verify_offline.shutil, "which", return_value="/bin/strace"), \
                mock.patch.object(signal, "signal") as install, \
                mock.patch.object(subprocess, "run", side_effect=check_disposition) as run:
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                verify_offline.main()
        run.assert_called_once()

    def test_second_interrupt_closes_the_pipes_after_reaping(self):
        with subprocess.Popen(
            ["/bin/sleep", "60"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True,
        ) as proc:
            with mock.patch.object(proc, "communicate", side_effect=[
                subprocess.TimeoutExpired(proc.args, 1), KeyboardInterrupt,
            ]):
                with self.assertRaises(KeyboardInterrupt):
                    verify_offline.collect_observation(proc, 1)
            self.assertIsNotNone(proc.returncode)
            self.assertTrue(proc.stdout.closed)
            self.assertTrue(proc.stderr.closed)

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
        real_stop = verify_offline.stop_observation
        real_inspect = verify_offline.inspect_trace

        def stop(process, timeout):
            events.append("stop")
            return real_stop(process, timeout)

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
                with mock.patch.object(verify_offline, "stop_observation", stop), \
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
        self.assertEqual(events[:2], ["stop", "inspect"])
        self.assertTrue(report["timeout"])
        self.assertIn("case.77: trace is not a regular file", report["violations"])
        self.assertLess(elapsed, 10)

    def test_keyboard_interrupt_reaps_the_tracer(self):
        if default_sigint_child("TerminationTests.test_keyboard_interrupt_reaps_the_tracer"):
            return
        strace = shutil.which("strace")
        self.assertIsNotNone(strace, "strace is required")
        marker = f"openquick-observer-interrupt-{os.getpid()}-{time.time_ns()}"
        procs = []
        real_popen = verify_offline.subprocess.Popen

        def popen(*args, **kwargs):
            proc = real_popen(*args, **kwargs)
            procs.append(proc)
            return proc

        def send_interrupt():
            needle = marker.encode()
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                for entry in os.listdir("/proc"):
                    if not entry.isdigit():
                        continue
                    try:
                        command = Path(f"/proc/{entry}/cmdline").read_bytes()
                    except OSError:
                        continue
                    if needle in command:
                        os.kill(os.getpid(), signal.SIGINT)
                        return
                select.select([], [], [], 0.02)
            os.kill(os.getpid(), signal.SIGINT)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            work = root / "work"
            work.mkdir()

            def interrupt(_signum, _frame):
                raise TimeoutError("interrupt cleanup hung")

            previous = signal.signal(signal.SIGALRM, interrupt)
            signal.alarm(15)
            sender = threading.Thread(target=send_interrupt)
            sender.start()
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
                sender.join(timeout=2)
                self.kill_marked(marker)

    def test_group_kill_reaches_a_child_of_an_exited_leader(self):
        proc = subprocess.Popen(
            [sys.executable, "-c", "import os, time\nif os.fork() == 0:\n time.sleep(60)\nos._exit(0)\n"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        child = None
        try:
            deadline = time.monotonic() + 5
            while verify_offline.task_state(proc.pid) not in {"Z", "X"}:
                self.assertLess(time.monotonic(), deadline)
                select.select([], [], [], 0.01)
            for entry in os.listdir("/proc"):
                if not entry.isdigit():
                    continue
                pid = int(entry)
                if pid == proc.pid or not alive(pid):
                    continue
                try:
                    stat_text = Path(f"/proc/{pid}/stat").read_bytes().decode("utf-8", "surrogateescape")
                except OSError:
                    continue
                if verify_offline.process_group(stat_text) == proc.pid:
                    child = pid
                    break
            self.assertIsNotNone(child)
            self.assertIsNone(verify_offline.stop_observation(proc, 2))
            self.assertFalse(alive(proc.pid))
            child_deadline = time.monotonic() + 2
            while alive(child):
                self.assertLess(time.monotonic(), child_deadline)
                select.select([], [], [], 0.01)
            self.assertIsNotNone(proc.returncode)
        finally:
            verify_offline.close_pipes(proc)
            if proc.poll() is None:
                os.kill(proc.pid, signal.SIGKILL)
                proc.wait(timeout=5)
            if child is not None and alive(child):
                os.kill(child, signal.SIGKILL)
            if child is not None:
                try:
                    os.waitpid(child, 0)
                except ChildProcessError:
                    pass

    def test_owner_without_execute_is_not_saved_by_the_other_bit(self):
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            os.chmod(path, 0o001)
            self.assertFalse(ancestors_allow_traverse(path, uid, os.getegid()))
            os.chmod(path, 0o111)
            self.assertTrue(ancestors_allow_traverse(path, uid, os.getegid()))

    def test_group_kill_reaps_a_child_in_the_same_group(self):
        marker = f"openquick-observer-group-{os.getpid()}-{time.time_ns()}"
        script = (
            "import os, sys, time\n"
            "write_fd = int(sys.argv[1])\n"
            "marker = sys.argv[2]\n"
            "child = os.fork()\n"
            "if child == 0:\n"
            "    os.close(write_fd)\n"
            "    os.execv(sys.executable, [sys.executable, '-c', "
            "'import time\\ntime.sleep(60)\\n# ' + marker])\n"
            "os.write(write_fd, str(child).encode() + b'\\n')\n"
            "os.close(write_fd)\n"
            "time.sleep(60)\n"
        )
        read_fd, write_fd = os.pipe()
        proc = None
        try:
            proc = subprocess.Popen(
                [sys.executable, "-c", script, str(write_fd), marker],
                pass_fds=(write_fd,),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            os.close(write_fd)
            write_fd = -1
            child_pid = int(os.read(read_fd, 64).split()[0])
            os.close(read_fd)
            read_fd = -1
            self.assertTrue(alive(child_pid))
            self.assertEqual(os.getpgid(child_pid), proc.pid)
            self.assertIsNone(verify_offline.stop_observation(proc, 5))
            self.assertFalse(alive(proc.pid))
            child_deadline = time.monotonic() + 2
            while alive(child_pid):
                self.assertLess(time.monotonic(), child_deadline)
                select.select([], [], [], 0.01)
            self.assertFalse(self.marked_alive(marker))
        finally:
            if proc is not None:
                verify_offline.close_pipes(proc)
            if write_fd >= 0:
                os.close(write_fd)
            if read_fd >= 0:
                os.close(read_fd)
            if proc is not None and proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    pass
                proc.wait(timeout=5)
            self.kill_marked(marker)

    def test_eof_then_wait_timeout_keeps_collected_output(self):
        script = (
            "import os, sys, time\n"
            "sys.stdout.write('kept-out')\n"
            "sys.stdout.flush()\n"
            "sys.stderr.write('kept-err')\n"
            "sys.stderr.flush()\n"
            "os.close(1)\n"
            "os.close(2)\n"
            "time.sleep(60)\n"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", script],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        real_wait = proc.wait
        saw_wait_timeout = False

        def wait(timeout=None):
            nonlocal saw_wait_timeout
            try:
                return real_wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                self.assertTrue(proc.stdout.closed)
                self.assertTrue(proc.stderr.closed)
                saw_wait_timeout = True
                raise

        try:
            with mock.patch.object(proc, "wait", side_effect=wait):
                timed_out, stdout, stderr = verify_offline.collect_observation(proc, 0.4)
            self.assertTrue(saw_wait_timeout)
            self.assertTrue(timed_out)
            self.assertIn(b"kept-out", stdout)
            self.assertIn(b"kept-err", stderr)
            self.assertIsNotNone(proc.returncode)
            self.assertFalse(alive(proc.pid))
        finally:
            verify_offline.close_pipes(proc)
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=5)

    def test_held_writer_returns_partial_output_on_timeout(self):
        script = (
            "import os, sys, time\n"
            "sys.stdout.write('kept-out')\n"
            "sys.stdout.flush()\n"
            "sys.stderr.write('kept-err')\n"
            "sys.stderr.flush()\n"
            "report = int(sys.argv[1])\n"
            "if os.fork() == 0:\n"
            "    os.setsid()\n"
            "    os.close(2)\n"
            "    os.write(report, str(os.getpid()).encode() + b'\\n')\n"
            "    os.close(report)\n"
            "    time.sleep(60)\n"
            "os.close(report)\n"
            "os._exit(0)\n"
        )
        read_fd, write_fd = os.pipe()
        proc = None
        child = None
        try:
            proc = subprocess.Popen(
                [sys.executable, "-c", script, str(write_fd)],
                pass_fds=(write_fd,),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            os.close(write_fd)
            write_fd = -1
            readable, _, _ = select.select([read_fd], [], [], 5)
            self.assertTrue(readable)
            child = int(os.read(read_fd, 64).split()[0])
            os.close(read_fd)
            read_fd = -1
            self.assertNotEqual(os.getpgid(child), proc.pid)
            self.assertTrue(alive(child))
            deadline = time.monotonic() + 5
            while verify_offline.task_state(proc.pid) not in {"Z", "X"}:
                self.assertLess(time.monotonic(), deadline)
                select.select([], [], [], 0.01)
            timed_out, stdout, stderr = verify_offline.collect_observation(proc, 0.4)
            self.assertTrue(timed_out)
            self.assertIn(b"kept-out", stdout)
            self.assertIn(b"kept-err", stderr)
            self.assertTrue(proc.stdout.closed)
            self.assertTrue(proc.stderr.closed)
            self.assertIsNotNone(proc.returncode)
            self.assertTrue(alive(child))
        finally:
            if write_fd >= 0:
                os.close(write_fd)
            if read_fd >= 0:
                os.close(read_fd)
            if proc is not None:
                verify_offline.close_pipes(proc)
                if proc.poll() is None:
                    try:
                        os.kill(proc.pid, signal.SIGKILL)
                    except OSError:
                        pass
                    proc.wait(timeout=5)
            if child is not None and alive(child):
                os.kill(child, signal.SIGKILL)

    def test_denied_group_signal_warns_before_the_interrupt(self):
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time\ntime.sleep(60)\n"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )

        def deny_killpg(_pid, _sig):
            raise PermissionError(errno.EPERM, "Operation not permitted")

        stderr = io.StringIO()
        try:
            with mock.patch.object(os, "killpg", deny_killpg), \
                    mock.patch.object(proc, "communicate", side_effect=KeyboardInterrupt), \
                    contextlib.redirect_stderr(stderr):
                with self.assertRaises(KeyboardInterrupt):
                    verify_offline.collect_observation(proc, 0.2)
            warning = stderr.getvalue()
            self.assertIn(
                "could not signal the tracer process group: Operation not permitted",
                warning,
            )
            self.assertIn("observation cleanup exceeded its deadline", warning)
            self.assertTrue(alive(proc.pid))
        finally:
            if proc.poll() is None:
                os.kill(proc.pid, signal.SIGKILL)
                proc.wait(timeout=5)

    def test_privilege_drop_drains_a_pipe_larger_than_the_buffer(self):
        read_fd, write_fd = os.pipe()
        capacity = fcntl.fcntl(write_fd, fcntl.F_GETPIPE_SZ)
        self.assertGreater(capacity, 0)
        payload = b"x" * (capacity + 1)
        pid = os.fork()
        if pid == 0:
            try:
                os.close(read_fd)
                view = payload
                while view:
                    written = os.write(write_fd, view)
                    if written <= 0:
                        os._exit(2)
                    view = view[written:]
                os.close(write_fd)
            except BaseException:
                os._exit(3)
            os._exit(0)
        os.close(write_fd)

        def interrupt(_signum, _frame):
            raise TimeoutError("pipe drain deadlocked with the writer")

        previous = signal.signal(signal.SIGALRM, interrupt)
        signal.alarm(10)
        try:
            message, status = read_then_reap(read_fd, pid)
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, previous)
        self.assertEqual(message, payload)
        self.assertTrue(os.WIFEXITED(status))
        self.assertEqual(os.WEXITSTATUS(status), 0)

    def test_timeout_kills_reparented_worker(self):
        strace = shutil.which("strace")
        self.assertIsNotNone(strace, "strace is required")
        marker = f"openquick-observer-reparent-{os.getpid()}-{time.time_ns()}"
        # The child inherits `parent` and a pidfd opened before fork, so it
        # does not read a PID file the parent might not have flushed and does
        # not pidfd_open a recycled PID. It calls setsid before writing the
        # proof, so it is no longer in the tracer's process group: group
        # cleanup cannot be what kills it. It then waits for the pipe byte
        # and for the parent to exit, and records the reaper and its own
        # session. The reaper is PID 1 only when no ancestor is a child
        # subreaper. A tracer that never attached leaves this worker alive.
        script = """
import os
import select
import sys
work = sys.argv[1]
read_fd, write_fd = os.pipe()
parent = os.getpid()
parent_sid = os.getsid(0)
parent_fd = os.pidfd_open(parent)
if os.fork() == 0:
    os.close(write_fd)
    try:
        os.setsid()
    except OSError:
        os._exit(2)
    token = os.read(read_fd, 1)
    os.close(read_fd)
    if token != b"x":
        os._exit(3)
    poller = select.poll()
    poller.register(parent_fd, select.POLLIN)
    poller.poll(5000)
    os.close(parent_fd)
    deadline = 0
    while os.getppid() == parent and deadline < 50:
        select.poll().poll(10)
        deadline += 1
    if os.getppid() == parent:
        os._exit(4)
    sid = os.getsid(0)
    pgrp = os.getpgrp()
    if sid == parent_sid or sid != os.getpid() or pgrp != os.getpid():
        os._exit(5)
    proof = os.open(
        os.path.join(work, "proof"),
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_CLOEXEC,
        0o644,
    )
    os.write(
        proof,
        ("%d %d %d %d %d\\n" % (os.getpid(), parent, os.getppid(), sid, pgrp)).encode("ascii"),
    )
    os.fsync(proof)
    os.close(proof)
    select.poll().poll(120000)
    os._exit(0)
os.close(parent_fd)
os.close(read_fd)
os.write(write_fd, b"x")
os.close(write_fd)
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
                worker, parent, ppid, sid, pgrp = (
                    int(part) for part in (work / "proof").read_text(encoding="ascii").split()
                )
                child_deadline = time.monotonic() + 2
                while alive(worker):
                    self.assertLess(time.monotonic(), child_deadline)
                    select.select([], [], [], 0.01)
                worker_alive = alive(worker)
            finally:
                signal.alarm(0)
                signal.signal(signal.SIGALRM, previous)
                self.kill_marked(marker)
        self.assertNotEqual(parent, ppid, "worker parent did not change")
        self.assertGreater(ppid, 0)
        self.assertEqual(sid, worker, "worker did not become its own session")
        self.assertNotEqual(sid, parent)
        self.assertEqual(pgrp, worker, "worker stayed in the tracer process group")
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
                child_deadline = time.monotonic() + 2
                while alive(pid):
                    self.assertLess(time.monotonic(), child_deadline)
                    select.select([], [], [], 0.01)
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
            output = root / "out"
            output.mkdir()
            # Evidence stays on the default temporary directory, which is the
            # noexec mount this staging exists for. The fixtures themselves
            # are placed by the same executable-mount choice as production.
            with executable_directory(output) as binaries:
                self._summary_hashes_staged_copies(output, binaries)

    def _summary_hashes_staged_copies(self, output, binaries):
        cli = binaries / "cli-src"
        e2e = binaries / "e2e-src"
        shutil.copy("/bin/true", cli)
        shutil.copy("/bin/false", e2e)
        cli.chmod(0o755)
        e2e.chmod(0o755)
        self.assertFalse(verify_offline.within(cli, output))
        self.assertFalse(verify_offline.within(e2e, output))
        self.assertNotIn("noexec", verify_offline.mount_options(cli))
        self.assertNotIn("noexec", verify_offline.mount_options(e2e))
        cli_hash = hashlib.sha256(cli.read_bytes()).hexdigest()
        e2e_hash = hashlib.sha256(e2e.read_bytes()).hexdigest()
        self.assertNotEqual(cli_hash, e2e_hash)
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
            evidence = Path(directory)
            with executable_directory(evidence) as root:
                self.assertFalse(verify_offline.within(root, evidence))
                self.assertNotIn("noexec", verify_offline.mount_options(root))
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
                self.assertFalse(verify_offline.within(destination, evidence))
                self.assertEqual(stat.S_IMODE(destination.stat().st_mode), 0o700)
                self.assertEqual(digest, hashlib.sha256(source.read_bytes()).hexdigest())
                self.assertTrue(os.access(destination, os.X_OK, effective_ids=True))
                self.assertEqual(subprocess.run([destination], check=False).returncode, 0)

    def test_traverse_check_rejects_a_locked_ancestor(self):
        uid, gid = 65534, 65534
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            locked = root / "locked"
            locked.mkdir()
            os.chmod(locked, 0o700)
            child = locked / "child"
            child.mkdir()
            owner = locked.stat().st_uid
            if owner != uid:
                self.assertFalse(ancestors_allow_traverse(child, uid, gid))
            self.assertTrue(ancestors_allow_traverse(child, owner, locked.stat().st_gid))

    def test_foreign_owner_cases_fail_without_root_or_sudo(self):
        with mock.patch.object(os, "geteuid", return_value=1000), mock.patch.object(
            sys.modules[__name__], "passwordless_sudo", return_value=False
        ):
            with self.assertRaises(AssertionError) as caught:
                foreign_caller_ids()
        message = str(caught.exception)
        self.assertIn("prerequisite", message)
        self.assertIn("passwordless sudo", message)

    def test_stage_grants_owner_execute_for_a_foreign_0655_source(self):
        caller_uid, _caller_gid = foreign_caller_ids()
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory)
            with foreign_executable_directory(evidence) as root:
                source = root / "foreign"
                shutil.copy("/bin/true", source)
                make_root_owned(source, 0o655)

                def check(uid):
                    self.assertEqual(uid, caller_uid)
                    self.assertNotEqual(os.geteuid(), 0)
                    self.assertEqual(os.geteuid(), uid)
                    info = source.stat()
                    self.assertNotEqual(info.st_uid, os.geteuid())
                    self.assertEqual(stat.S_IMODE(info.st_mode), 0o655)
                    self.assertTrue(mode_bits_allow_execute(info))
                    self.assertTrue(os.access(source, os.X_OK, effective_ids=True))
                    destination, digest = verify_offline.stage_executable(
                        source, root / "staged-foreign"
                    )
                    staged_mode = stat.S_IMODE(destination.stat().st_mode)
                    self.assertEqual(staged_mode, 0o755)
                    self.assertEqual(destination.stat().st_uid, os.geteuid())
                    self.assertEqual(digest, hashlib.sha256(source.read_bytes()).hexdigest())
                    self.assertEqual(subprocess.run([destination], check=False).returncode, 0)

                run_as_foreign_caller(root, check)

    def test_stage_grants_owner_read_for_a_foreign_0055_script(self):
        foreign_caller_ids()
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory)
            with foreign_executable_directory(evidence) as root:
                source = root / "script"
                source.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
                make_root_owned(source, 0o055)

                def check(_uid):
                    info = source.stat()
                    self.assertNotEqual(info.st_uid, os.geteuid())
                    self.assertEqual(stat.S_IMODE(info.st_mode), 0o055)
                    self.assertTrue(os.access(source, os.R_OK | os.X_OK, effective_ids=True))
                    destination, _digest = verify_offline.stage_executable(
                        source, root / "staged-script"
                    )
                    staged_mode = stat.S_IMODE(destination.stat().st_mode)
                    self.assertEqual(staged_mode, 0o555)
                    self.assertTrue(staged_mode & stat.S_IRUSR)
                    self.assertTrue(staged_mode & stat.S_IXUSR)
                    self.assertEqual(destination.stat().st_uid, os.geteuid())
                    completed = subprocess.run([destination], check=False, capture_output=True)
                    self.assertEqual(completed.returncode, 0, completed.stderr)

                run_as_foreign_caller(root, check)

    def test_stage_accepts_execute_granted_only_by_a_named_user_acl(self):
        caller_uid, _caller_gid = foreign_caller_ids()
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory)
            with foreign_executable_directory(evidence) as root:
                source = root / "acl-source"
                shutil.copy("/bin/true", source)
                make_root_owned(source, 0o640, acl_uid=caller_uid)

                def check(uid):
                    self.assertEqual(os.geteuid(), uid)
                    self.assertNotEqual(os.geteuid(), 0)
                    info = source.stat()
                    self.assertNotEqual(info.st_uid, os.geteuid())
                    self.assertNotIn(info.st_gid, set(os.getgroups()) | {os.getegid()})
                    self.assertFalse(mode_bits_allow_execute(info))
                    self.assertEqual(stat.S_IMODE(info.st_mode) & stat.S_IXOTH, 0)
                    destination, digest = verify_offline.stage_executable(
                        source, root / "staged-acl"
                    )
                    self.assertEqual(
                        stat.S_IMODE(destination.stat().st_mode) & 0o777,
                        (stat.S_IMODE(info.st_mode) & 0o777) | stat.S_IRUSR | stat.S_IXUSR,
                    )
                    self.assertTrue(stat.S_IMODE(destination.stat().st_mode) & stat.S_IXUSR)
                    self.assertEqual(digest, hashlib.sha256(source.read_bytes()).hexdigest())
                    self.assertEqual(subprocess.run([destination], check=False).returncode, 0)

                run_as_foreign_caller(root, check)

    def test_stage_checks_the_opened_inode_not_a_replaced_path(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory)
            with executable_directory(evidence) as root:
                source = root / "stable"
                shutil.copy("/bin/true", source)
                source.chmod(0o755)
                original = source.read_bytes()
                swapped = {"done": False}
                real_faccessat2 = verify_offline.kernel_faccessat2

                def faccessat2(path, mode, flags):
                    text = os.fsdecode(path)
                    if not text.startswith("/proc/self/fd/"):
                        raise AssertionError(f"execute check resolved a path: {text}")
                    if mode != os.X_OK or flags != verify_offline.AT_EACCESS:
                        raise AssertionError("execute check did not ask for effective execute")
                    if not swapped["done"]:
                        swapped["done"] = True
                        decoy = root / "decoy"
                        decoy.write_bytes(b"replaced-after-open")
                        decoy.chmod(0o644)
                        os.rename(decoy, source)
                    return real_faccessat2(path, mode, flags)

                with mock.patch.object(verify_offline, "kernel_faccessat2", faccessat2):
                    destination, digest = verify_offline.stage_executable(source, root / "staged-stable")
                self.assertTrue(swapped["done"])
                self.assertEqual(source.read_bytes(), b"replaced-after-open")
                self.assertNotEqual(original, source.read_bytes())
                self.assertEqual(digest, hashlib.sha256(original).hexdigest())
                self.assertEqual(destination.read_bytes(), original)
                self.assertEqual(subprocess.run([destination], check=False).returncode, 0)

    def test_execute_check_does_not_use_libc_access(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory)
            with executable_directory(evidence) as root:
                source = root / "direct"
                shutil.copy("/bin/true", source)
                source.chmod(0o755)

                def access(*_args, **_kwargs):
                    raise AssertionError("libc access used for the execute check")

                with mock.patch.object(verify_offline.os, "access", access):
                    destination, _digest = verify_offline.stage_executable(
                        source, root / "staged-direct"
                    )
                self.assertEqual(subprocess.run([destination], check=False).returncode, 0)

    def test_faccessat2_reports_an_unsupported_configuration(self):
        with self.assertRaises(OSError) as caught:
            verify_offline.interpret_faccessat2(-1, errno.ENOSYS)
        self.assertIn("unsupported configuration", str(caught.exception))
        self.assertFalse(verify_offline.interpret_faccessat2(-1, errno.EACCES))
        self.assertTrue(verify_offline.interpret_faccessat2(0, 0))
        uname = os.uname_result(("sys", "node", "release", "version", "not-a-machine"))
        with mock.patch.object(verify_offline.os, "uname", return_value=uname):
            with self.assertRaises(OSError) as caught:
                verify_offline.kernel_faccessat2("/bin/true", os.X_OK, verify_offline.AT_EACCESS)
        self.assertIn("unsupported configuration", str(caught.exception))
        self.assertIn("not-a-machine", str(caught.exception))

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
            root = Path(directory)
            evidence = root / "evidence"
            evidence.mkdir()
            first = root / "first"
            second = root / "second"
            first.mkdir()
            second.mkdir()

            def options(path):
                resolved = Path(path).resolve()
                if resolved == first.resolve():
                    return {"rw", "noexec"}
                if resolved == second.resolve():
                    return {"rw"}
                raise AssertionError(resolved)

            with mock.patch.object(verify_offline, "staging_candidates", return_value=[first, second]), \
                    mock.patch.object(verify_offline, "mount_options", options):
                staged = verify_offline.staging_directory(evidence)
            try:
                self.assertEqual(staged.parent, second.resolve())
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


    def test_timeout_must_fit_a_signed_millisecond_poll(self):
        for value in ("nan", "inf", "-inf", "0", "-1", "2147483.1", "2147484", "3000000"):
            stderr = io.StringIO()
            previous = sys.argv
            sys.argv = ["verify_offline.py", f"--timeout={value}"]
            try:
                with mock.patch.object(
                    verify_offline.subprocess, "run", side_effect=AssertionError("strace started")
                ), mock.patch.object(
                    verify_offline.subprocess, "Popen", side_effect=AssertionError("strace started")
                ), contextlib.redirect_stderr(stderr):
                    with self.assertRaises(SystemExit) as caught:
                        verify_offline.main()
            finally:
                sys.argv = previous
            self.assertEqual(caught.exception.code, 2, value)
            self.assertIn("at most 2147483 seconds", stderr.getvalue(), value)
        stderr = io.StringIO()
        previous = sys.argv
        sys.argv = ["verify_offline.py", "--timeout=2147483"]
        try:
            with mock.patch.object(verify_offline.shutil, "which", return_value=None), \
                    mock.patch.object(
                        verify_offline.subprocess, "run", side_effect=AssertionError("strace started")
                    ), contextlib.redirect_stderr(stderr):
                with self.assertRaises(SystemExit) as caught:
                    verify_offline.main()
        finally:
            sys.argv = previous
        self.assertEqual(caught.exception.code, 2)
        self.assertIn("Linux and strace are required", stderr.getvalue())


class AcceptanceCommandTests(unittest.TestCase):
    def test_acceptance_wrapper_keeps_exact_cargo_paths(self):
        wrapper = Path(__file__).resolve().with_name("verify_offline_acceptance.sh")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "scripts").mkdir()
            (root / "scripts/verify_offline.py").write_text(
                "import argparse, json\n"
                "parser = argparse.ArgumentParser()\n"
                "parser.add_argument('--binary')\n"
                "parser.add_argument('--e2e-binary')\n"
                "parser.add_argument('--timeout')\n"
                "print(json.dumps(vars(parser.parse_args())))\n"
            )
            cargo = root / "cargo"
            cargo.write_text(
                "#!/bin/sh\n"
                "if [ \"$1\" = build ]; then\n"
                "  name=openquick kind=bin exe='/built/release cli'\n"
                "else\n"
                "  name=offline_control_plane kind=test exe='/built/e2e test'\n"
                "fi\n"
                """printf '{"reason":"compiler-artifact","target":{"name":"%s","kind":["%s"]},"executable":"%s"}\\n' "$name" "$kind" "$exe"\n"""
            )
            cargo.chmod(0o700)
            result = subprocess.run(
                ["bash", wrapper, "--bin", "/other-cli", "--e2e-binary=/other-tests",
                 "--timeout", "5"], cwd=root, env={**os.environ, "PATH": f"{root}:{os.environ['PATH']}"},
                capture_output=True, text=True, check=True, timeout=5,
            )
        self.assertEqual(json.loads(result.stdout), {
            "binary": "/built/release cli", "e2e_binary": "/built/e2e test", "timeout": "5",
        })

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
        self.assertIn('--binary "$cli_binary"', block)
        self.assertIn('"$artifacts/openquick-build-artifacts.jsonl"', block)
        self.assertIn('"$artifacts/openquick-test-artifacts.jsonl"', block)
        self.assertNotIn("> /tmp/openquick-build-artifacts.jsonl", block)
        self.assertNotIn("> /tmp/openquick-test-artifacts.jsonl", block)
        self.assertLess(block.index("cli_binary=$"), block.index("verify_offline.py"))
        self.assertLess(block.index("set -e\n"), block.index("verify_offline.py"))
        self.assertLess(block.index("mktemp -d"), block.index("verify_offline.py"))
        self.assertLess(block.index("verify_offline.py"), block.index("test_verify_offline.py"))
        self.assertNotIn("/tmp/openquick-offline-evidence", block)


if __name__ == "__main__":
    unittest.main()
