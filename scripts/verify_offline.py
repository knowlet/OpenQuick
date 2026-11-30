#!/usr/bin/env python3
"""Observe local Linux executables with strace; this is not a sandbox.

Unknown syscalls fail closed. Only runtime reads, private memory, local thread
coordination and stdout/stderr writes are accepted. A clone is accepted only
when thread mode is on, the flags include CLONE_THREAD, CLONE_UNTRACED is
absent, the returned thread id has its own trace, and that trace ends with
strace's terminal record. prlimit64 is a read only when its new-limit pointer
is NULL. strace runs with --kill-on-exit, so a reparented tracee dies when the
tracer is killed. Timeout and interrupt kill the pinned tracer and wait on
its pidfd until it has exited, without reaping it, before scanning the
process group. A scan while strace is still runnable can miss the startup
child strace forks before it attaches, and --kill-on-exit does not cover
that child. Survivors still in the tracer's process group are signaled
through pidfds kept only after a second start-time read matches, and the
tracer is reaped only after that scan. PID numbers recovered from trace
files are not signaled. Cleanup has one monotonic deadline for the
stop confirmation and every later exit poll. A failed SIGSTOP does not
wait, and the deadline expiring is a cleanup failure. An interrupt during
pipe collection runs that cleanup before the tracer is reaped. Executables are
staged outside the evidence directory on a filesystem that allows execution.
Execute access is the kernel faccessat2 syscall on the opened inode. A libc
faccessat fallback is not used, and a kernel without faccessat2 is an
unsupported configuration. The private copy keeps the source permission bits
and grants its owner read and execute, because the caller owns the copy.
Artifacts are retained.
"""

import atexit
import argparse
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time


READ_ONLY = set("""
access faccessat faccessat2 stat lstat fstat newfstatat statx read pread64
readv preadv preadv2 readlink readlinkat getdents getdents64 lseek close
brk munmap mprotect mremap madvise arch_prctl set_tid_address set_robust_list
rseq getrlimit getrandom rt_sigaction rt_sigprocmask rt_sigreturn
sigaltstack poll ppoll select pselect6 sched_getaffinity sched_yield
getpid getppid gettid getuid geteuid getgid getegid getresuid getresgid
clock_gettime clock_getres gettimeofday time uname futex futex_waitv
nanosleep clock_nanosleep restart_syscall exit exit_group
""".split())

EXPECTED_E2E_TESTS = {
    "approval_binding_survives_public_api_to_gateway_composition",
    "unavailable_dispatch_is_a_confirmed_terminal_local_failure",
    "cancelled_and_revoked_requests_remain_terminal",
    "sixteen_contenders_consume_approval_and_finish_only_once",
    "cancellation_before_begin_never_produces_a_dispatch_permit",
    "dispatch_cancellation_windows_preserve_the_exact_recorded_outcome",
    "simultaneous_begin_and_cancellation_have_only_legal_results",
    "simultaneous_finish_and_cancellation_have_only_legal_results",
}

# strace -q prints one of these when a traced task actually exits.
TERMINAL_RECORD = re.compile(
    r"\+\+\+ exited with -?\d+ \+\+\+"
    r"|\+\+\+ killed by \S+(?: \(core dumped\))? \+\+\+"
)

# O_NONBLOCK returns instead of waiting for a FIFO writer. O_NOFOLLOW refuses
# a symlink planted in place of a trace file.
TRACE_OPEN_FLAGS = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC


class PinnedTask:
    """A pidfd for one task, checked against the starttime read before the open."""

    def __init__(self, fd, start):
        self.fd = fd
        self.start = start


def arguments(text):
    """Split strace arguments without treating quoted commas as separators."""
    result, start, depth, quoted, escaped = [], 0, 0, False, False
    for index, char in enumerate(text):
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "," and depth == 0:
            result.append(text[start:index].strip())
            start = index + 1
    if quoted or depth:
        raise ValueError("incomplete syscall arguments")
    return result + [text[start:].strip()]


def clone_flags(raw):
    """Return decoded clone flags, or None when any bit is unnamed."""
    match = re.search(r"\bflags=([^,)]*)", raw)
    if match is None:
        return None
    flags = [flag.strip() for flag in match.group(1).split("|")]
    if not flags or any(
        not flag or flag[0].isdigit() or flag.lower().startswith("0x") for flag in flags
    ):
        return None
    return set(flags)


def returned_thread_id(returned):
    """Positive id returned to the caller of a successful clone, else None."""
    token = returned.split(maxsplit=1)[0]
    if not token.isdigit():
        return None
    value = int(token)
    return value if value > 0 else None


def trace_paths(prefix):
    """Per-task strace files for this observation, named prefix.<pid>."""
    stem = prefix.name + "."
    paths = []
    for path in prefix.parent.glob(stem + "[0-9]*"):
        suffix = path.name.removeprefix(stem)
        if suffix.isdigit() and int(suffix) > 0:
            paths.append(path)
    return sorted(paths)


def trace_ids(paths):
    """Positive task ids encoded in trace filenames."""
    found = set()
    for path in paths:
        suffix = path.name.rpartition(".")[2]
        if suffix.isdigit():
            value = int(suffix)
            if value > 0:
                found.add(value)
    return found


def read_trace(path):
    """Read a trace if it is a regular file. Never block or follow a link."""
    try:
        fd = os.open(path, TRACE_OPEN_FLAGS)
    except OSError as error:
        return None, f"{path.name}: unreadable trace ({error.strerror})"
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None, f"{path.name}: trace is not a regular file"
        chunks = []
        while True:
            block = os.read(fd, 1024 * 1024)
            if not block:
                break
            chunks.append(block)
    finally:
        os.close(fd)
    return b"".join(chunks).decode("utf-8", "replace"), None


def parent_pid(stat_text):
    """ppid from a /proc/<pid>/stat line. comm may contain spaces and ')'."""
    end = stat_text.rfind(")")
    if end < 0:
        return None
    fields = stat_text[end + 2:].split()
    if len(fields) < 2 or not fields[1].isdigit():
        return None
    parent = int(fields[1])
    return parent if parent > 0 else None


def task_state(pid):
    """Single-character proc state, or None when the task is gone.

    This is the field after comm in /proc/<pid>/stat. Stopped is T or t.
    An unreaped exit is Z or X.
    """
    try:
        stat_text = Path(f"/proc/{pid}/stat").read_bytes().decode("utf-8", "surrogateescape")
    except OSError:
        return None
    end = stat_text.rfind(")")
    if end < 0:
        return None
    fields = stat_text[end + 2:].split()
    if not fields:
        return None
    state = fields[0]
    if len(state) != 1:
        return None
    return state


def task_identity(pid):
    """Return (starttime, ppid) for a /proc entry, else None.

    starttime is proc(5) field 22. It does not change for the life of a task,
    so a reused PID number fails the comparison.
    """
    try:
        stat_text = Path(f"/proc/{pid}/stat").read_bytes().decode("utf-8", "surrogateescape")
    except OSError:
        return None
    end = stat_text.rfind(")")
    if end < 0:
        return None
    fields = stat_text[end + 2:].split()
    if len(fields) < 20 or not fields[1].isdigit() or not fields[19].isdigit():
        return None
    ppid = int(fields[1])
    if ppid <= 0:
        return None
    return int(fields[19]), ppid


def open_verified_pidfd(pid, expected_start):
    """Open pid and keep it only when a second read still shows expected_start.

    The check is after pidfd_open. A PID reused before the open has a different
    starttime and the new task is not signaled. A failed re-read, including
    EMFILE, does not prove which task the descriptor names, so the descriptor
    is closed and nothing is signaled.
    """
    if not isinstance(pid, int) or pid <= 1:
        return None
    try:
        fd = os.pidfd_open(pid)
    except OSError:
        return None
    try:
        again = task_identity(pid)
        if again is None or again[0] != expected_start:
            os.close(fd)
            return None
        return fd
    except BaseException:
        os.close(fd)
        raise


def pin_task(pid):
    """Pin pid as it exists now. None when the task cannot be verified."""
    identity = task_identity(pid)
    if identity is None:
        return None
    fd = open_verified_pidfd(pid, identity[0])
    if fd is None:
        return None
    try:
        return PinnedTask(fd, identity[0])
    except BaseException:
        os.close(fd)
        raise


def descendant_pidfds(root_pid, root_start):
    """Pidfds for live descendants of the pinned tracer. Never includes init.

    The walk is abandoned when root_pid no longer has root_start, so a reused
    tracer PID cannot contribute another process's children.
    """
    children = {}
    starts = {}
    try:
        entries = os.listdir("/proc")
    except OSError:
        return []
    for entry in entries:
        if not entry.isdigit():
            continue
        pid = int(entry)
        if pid <= 1:
            continue
        identity = task_identity(pid)
        if identity is None:
            continue
        start, ppid = identity
        starts[pid] = start
        children.setdefault(ppid, []).append(pid)
    if starts.get(root_pid) != root_start:
        return []
    found = []
    seen = {root_pid}
    stack = [root_pid]
    while stack:
        current = stack.pop()
        for child in children.get(current, ()):
            if child in seen or child <= 1:
                continue
            seen.add(child)
            stack.append(child)
            fd = open_verified_pidfd(child, starts[child])
            if fd is not None:
                found.append(fd)
    return found


def signal_pidfd(fd):
    try:
        signal.pidfd_send_signal(fd, signal.SIGKILL)
    except OSError:
        pass


def process_group(stat_text):
    """pgrp from a /proc/<pid>/stat line. comm may contain spaces and ')'."""
    end = stat_text.rfind(")")
    if end < 0:
        return None
    fields = stat_text[end + 2:].split()
    if len(fields) < 3 or not fields[2].isdigit():
        return None
    group = int(fields[2])
    return group if group > 1 else None


def group_member_pidfds(leader_pid):
    """Pin tasks whose process group is leader_pid, excluding the leader.

    A child that strace has forked, but not yet attached, is still in the
    tracer's group. Signaling that verified pidfd reaps it when a parent-PID
    walk does not see it. The leader itself is signaled through the pidfd
    already held.
    """
    try:
        entries = os.listdir("/proc")
    except OSError:
        return []
    found = []
    for entry in entries:
        if not entry.isdigit():
            continue
        pid = int(entry)
        if pid <= 1 or pid == leader_pid:
            continue
        identity = task_identity(pid)
        if identity is None:
            continue
        try:
            stat_text = Path(f"/proc/{pid}/stat").read_bytes().decode("utf-8", "surrogateescape")
        except OSError:
            continue
        if process_group(stat_text) != leader_pid:
            continue
        fd = open_verified_pidfd(pid, identity[0])
        if fd is not None:
            found.append(fd)
    return found


class CleanupDeadline:
    """One monotonic budget for every wait in one cleanup.

    A keyboard interrupt records itself and does not abandon a wait. Leaving
    this function early is how a second Ctrl-C used to keep the tracer stopped.
    """

    def __init__(self, deadline):
        self.deadline = deadline
        self.interrupted = False

    def left(self):
        return self.deadline - time.monotonic()

    def expired(self):
        return self.left() <= 0

    def note_interrupt(self):
        self.interrupted = True

    def wait_pidfd(self, fd):
        """Wait until fd's task has exited. Do not reap it."""
        poller = select.poll()
        poller.register(fd, select.POLLIN)
        while True:
            if self.expired():
                raise TimeoutError("observation cleanup exceeded its deadline")
            try:
                if poller.poll(self.left() * 1000):
                    return
            except InterruptedError:
                continue
            except KeyboardInterrupt:
                self.note_interrupt()

    def wait_stop_or_exit(self, pid):
        """Return ready, gone, expired, or interrupt. Do not reap the pid.

        waitid has no timeout. WNOHANG plus a short poll is the deadline.
        A denied SIGSTOP must not call this: the task would never stop.
        """
        flags = os.WEXITED | os.WSTOPPED | os.WNOHANG | os.WNOWAIT
        while True:
            if self.expired():
                return "expired"
            try:
                info = os.waitid(os.P_PID, pid, flags)
            except InterruptedError:
                continue
            except KeyboardInterrupt:
                self.note_interrupt()
                return "interrupt"
            except ChildProcessError:
                return "gone"
            if info is not None:
                return "ready"
            try:
                select.poll().poll(min(self.left() * 1000, 50))
            except InterruptedError:
                continue
            except KeyboardInterrupt:
                self.note_interrupt()
                return "interrupt"


def signal_pinned(fds, cleanup):
    """SIGKILL each pinned task and wait until it has exited, then close.

    Only wait here once the tracer is already dead. A tracee can stay in
    ptrace-stop until its tracer exits, so waiting while the tracer is
    merely stopped does not return.
    """
    try:
        for fd in fds:
            signal_pidfd(fd)
            cleanup.wait_pidfd(fd)
    finally:
        for fd in fds:
            os.close(fd)


def terminate_observation(process, tracer, deadline):
    """Kill the live observation through pidfds, not historical PID numbers.

    The pinned tracer is stopped or killed first and is not reaped here, so
    it cannot fork during the scan and its process group id cannot be reused.
    Descendants are pinned while a stopped tracer is still their ancestor, so
    a child that has called setsid is still visible. Tasks still in the
    tracer's process group are pinned after that, including a startup child
    that was never attached. Two passes catch a child forked while its parent
    is being signaled. The caller reaps the tracer only after this returns.
    Trace files are not read here; a FIFO planted under the artifact prefix
    must not be able to block cleanup, and an exited worker's PID must not be
    killed after reuse.

    ``deadline`` is monotonic and covers the stop confirmation and every
    exit poll. A failed SIGSTOP skips the stop wait and SIGKILLs. A keyboard
    interrupt continues to that kill instead of leaving the tracer stopped.
    When the deadline passes with the tracer still live, this raises
    TimeoutError.
    """
    cleanup = CleanupDeadline(deadline)
    phase = "kill"
    try:
        try:
            signal.pidfd_send_signal(tracer.fd, signal.SIGSTOP)
        except OSError:
            phase = "kill"
        except KeyboardInterrupt:
            cleanup.note_interrupt()
            phase = "kill"
        else:
            outcome = cleanup.wait_stop_or_exit(process.pid)
            if outcome == "gone":
                phase = "gone"
            elif outcome == "ready":
                identity = task_identity(process.pid)
                if identity is not None and identity[0] == tracer.start and task_state(process.pid) in {"T", "t"}:
                    phase = "stopped"
                elif identity is None or identity[0] != tracer.start:
                    phase = "gone"
                else:
                    phase = "kill"
            else:
                phase = "kill"
        if phase == "gone":
            if cleanup.interrupted:
                raise KeyboardInterrupt
            return
        pinned = []
        tracer_exited = phase != "stopped"
        try:
            if phase == "stopped":
                identity = task_identity(process.pid)
                if identity is not None and identity[0] == tracer.start:
                    pinned.extend(descendant_pidfds(process.pid, tracer.start))
                    pinned.extend(group_member_pidfds(process.pid))
                    for fd in pinned:
                        signal_pidfd(fd)
            signal_pidfd(tracer.fd)
            cleanup.wait_pidfd(tracer.fd)
            tracer_exited = True
            for fd in pinned:
                cleanup.wait_pidfd(fd)
        finally:
            if not tracer_exited:
                signal_pidfd(tracer.fd)
            for fd in pinned:
                os.close(fd)
        identity = task_identity(process.pid)
        if identity is not None and identity[0] == tracer.start:
            state = task_state(process.pid)
            if state not in {"Z", "X"}:
                raise OSError(f"tracer pid {process.pid} is {state} after its pidfd reported exit")
            for _ in range(2):
                identity = task_identity(process.pid)
                if identity is None or identity[0] != tracer.start:
                    break
                signal_pinned(group_member_pidfds(process.pid), cleanup)
    except KeyboardInterrupt:
        cleanup.note_interrupt()
        signal_pidfd(tracer.fd)
        try:
            cleanup.wait_pidfd(tracer.fd)
        except TimeoutError:
            raise
        except KeyboardInterrupt:
            cleanup.note_interrupt()
    if task_state(process.pid) not in {"Z", "X", None} and cleanup.expired():
        raise TimeoutError("observation cleanup exceeded its deadline")
    if cleanup.interrupted:
        raise KeyboardInterrupt


def close_pipes(process):
    for stream in (process.stdout, process.stderr, process.stdin):
        if stream is not None and not stream.closed:
            try:
                stream.close()
            except OSError:
                pass


def drain_output(process, deadline):
    """Read remaining stdout and stderr until the cleanup deadline."""
    left = deadline - time.monotonic()
    if process.stdout is None or process.stdout.closed:
        if left > 0:
            try:
                process.wait(timeout=left)
            except subprocess.TimeoutExpired:
                pass
        return b"", b""
    if left <= 0:
        close_pipes(process)
        return b"", b""
    try:
        stdout, stderr = process.communicate(timeout=left)
    except subprocess.TimeoutExpired as expired:
        stdout = expired.stdout or b""
        stderr = expired.stderr or b""
        close_pipes(process)
        left = deadline - time.monotonic()
        try:
            process.wait(timeout=0 if left <= 0 else left)
        except subprocess.TimeoutExpired:
            pass
    except KeyboardInterrupt:
        close_pipes(process)
        left = deadline - time.monotonic()
        try:
            process.wait(timeout=0 if left <= 0 else left)
        except (subprocess.TimeoutExpired, OSError, KeyboardInterrupt):
            pass
        raise
    return stdout or b"", stderr or b""


def collect_output(process, deadline, timeout):
    """Read stdout and stderr until EOF or the deadline. Do not reap.

    Popen.communicate reaps an exited child from inside its KeyboardInterrupt
    handler, before the caller can scan the process group. A holder of the
    output pipe then survives. This read leaves the child unreaped.
    """
    streams = [stream for stream in (process.stdout, process.stderr) if stream is not None]
    chunks = {stream: [] for stream in streams}
    poller = select.poll()
    index = {}
    for stream in streams:
        fd = stream.fileno()
        os.set_blocking(fd, False)
        poller.register(fd, select.POLLIN)
        index[fd] = stream
    def captured():
        stdout = b"".join(chunks.get(process.stdout, []))
        stderr = b"".join(chunks.get(process.stderr, []))
        for stream in streams:
            try:
                stream.close()
            except OSError:
                pass
        return stdout, stderr

    pending = set(index)
    while pending:
        left = deadline - time.monotonic()
        if left <= 0:
            stdout, stderr = captured()
            raise subprocess.TimeoutExpired(process.args, timeout, output=stdout, stderr=stderr)
        try:
            events = poller.poll(left * 1000)
        except InterruptedError:
            continue
        if not events:
            stdout, stderr = captured()
            raise subprocess.TimeoutExpired(process.args, timeout, output=stdout, stderr=stderr)
        for fd, _mask in events:
            stream = index.get(fd)
            if stream is None:
                continue
            try:
                data = os.read(fd, 65536)
            except BlockingIOError:
                continue
            except InterruptedError:
                continue
            if not data:
                poller.unregister(fd)
                pending.discard(fd)
                continue
            chunks[stream].append(data)
    return captured()


def finish_interrupted(process, tracer, timeout):
    """Run cleanup, then reap. The scan happens before wait."""
    cleanup_deadline = time.monotonic() + timeout
    try:
        terminate_observation(process, tracer, cleanup_deadline)
    finally:
        close_pipes(process)
        left = cleanup_deadline - time.monotonic()
        try:
            process.wait(timeout=0 if left <= 0 else left)
        except (subprocess.TimeoutExpired, OSError, KeyboardInterrupt):
            pass


def collect_observation(process, tracer, timeout):
    """Read the tracer's pipes. On SIGINT, scan its group before reaping it.

    Returns ``(timed_out, cleanup_failure, stdout, stderr)``. A keyboard
    interrupt is raised again after cleanup. ``Popen.communicate`` is not
    used for this wait: its handler reaps an exited tracer before the
    caller can see the interrupt.
    """
    deadline = time.monotonic() + timeout
    try:
        stdout, stderr = collect_output(process, deadline, timeout)
        left = deadline - time.monotonic()
        process.wait(timeout=0 if left <= 0 else left)
        return False, None, stdout, stderr
    except subprocess.TimeoutExpired as expired:
        stdout = expired.stdout or b""
        stderr = expired.stderr or b""
        cleanup_deadline = time.monotonic() + timeout
        failure = None
        try:
            terminate_observation(process, tracer, cleanup_deadline)
        except TimeoutError as error:
            failure = str(error)
        extra_out, extra_err = drain_output(process, cleanup_deadline)
        return True, failure, stdout + extra_out, stderr + extra_err
    except KeyboardInterrupt:
        finish_interrupted(process, tracer, timeout)
        raise


def inspect_trace(paths, threads=False):
    violations, calls, executions = [], {}, 0
    created = []
    for path in paths:
        text, error = read_trace(path)
        if error:
            violations.append(error)
            continue
        pending = None
        saw_terminal = False
        for number, line in enumerate(text.splitlines(), 1):
            location = f"{path.name}:{number}"
            if TERMINAL_RECORD.fullmatch(line):
                if saw_terminal:
                    violations.append(f"{location}: extra terminal record")
                saw_terminal = True
                continue
            if saw_terminal:
                violations.append(f"{location}: trace continues after terminal record")
            if line.startswith("--- "):
                continue
            if line.startswith("+++ "):
                violations.append(f"{location}: unrecognized trace event")
                continue
            if line.endswith(" <unfinished ...>"):
                if pending is not None:
                    violations.append(f"{location}: nested unfinished syscall")
                pending = line.removesuffix(" <unfinished ...>")
                continue
            if line.startswith("<... "):
                resumed = re.fullmatch(r"<\.\.\. (\w+) resumed>(.*)", line)
                if pending is None or resumed is None or not pending.startswith(resumed[1] + "("):
                    violations.append(f"{location}: unmatched resumed syscall")
                    continue
                line, pending = pending + resumed[2], None
            match = re.fullmatch(r"(\w+)\((.*)\)\s+=\s+(.+)", line)
            if match is None:
                violations.append(f"{location}: unparsed trace line")
                continue
            name, raw, returned = match.groups()
            calls[name] = calls.get(name, 0) + 1
            try:
                args = arguments(raw)
            except ValueError as error:
                violations.append(f"{location}: {error}")
                continue
            reason = None
            if name == "execve":
                executions += 1
                if executions != 1:
                    reason = "additional process execution"
                elif returned != "0":
                    reason = "initial execve did not succeed"
            elif name in {"clone", "clone3"}:
                flags = clone_flags(raw)
                thread_id = returned_thread_id(returned)
                if thread_id is not None:
                    created.append((location, name, thread_id))
                if flags is None:
                    reason = "undecoded clone flags"
                elif "CLONE_UNTRACED" in flags:
                    reason = "untraced clone"
                elif not threads or "CLONE_THREAD" not in flags:
                    reason = "process creation or unexpected thread"
            elif name in {"open", "openat"}:
                flags = args[1 if name == "open" else 2]
                allowed = {"O_RDONLY", "O_CLOEXEC", "O_LARGEFILE", "O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK"}
                if "O_RDONLY" not in flags.split("|") or not set(flags.split("|")) <= allowed:
                    reason = "writable or unsupported open"
            elif name in {"write", "writev"}:
                if args[0] not in {"1", "2"}:
                    reason = "write outside stdout/stderr"
            elif name in {"mmap", "mmap2"}:
                # Reject even read-only shared mappings to rule out later mprotect.
                flags = args[3].split("|")
                if "MAP_PRIVATE" not in flags or any(flag.startswith("MAP_SHARED") for flag in flags):
                    reason = "shared or unsupported mmap"
            elif name == "fcntl":
                if args[1] not in {"F_GETFD", "F_GETFL"}:
                    reason = "mutating or unsupported fcntl"
            elif name == "ioctl":
                if args[1] not in {"TCGETS", "TIOCGWINSZ", "FIONREAD"}:
                    reason = "mutating or unsupported ioctl"
            elif name == "prctl":
                if args[0] not in {"PR_SET_NAME", "PR_GET_NAME"}:
                    reason = "unsupported prctl"
            elif name == "prlimit64":
                # A non-NULL new limit changes the process. NULL only queries it.
                if len(args) < 3 or args[2] != "NULL":
                    reason = "resource limit change"
            elif name not in READ_ONLY:
                # Includes network, filesystem mutation, descriptor duplication,
                # pwrite/sendfile/splice/io_uring, process creation and unknown calls.
                reason = "forbidden or unknown syscall"
            if reason:
                violations.append(f"{location}: {name}: {reason}")
        if pending is not None:
            violations.append(f"{path.name}: incomplete syscall at end of trace")
        if not saw_terminal:
            violations.append(f"{path.name}: missing terminal record")
    traced = trace_ids(paths)
    for location, name, thread_id in created:
        if thread_id not in traced:
            violations.append(f"{location}: {name}: missing trace for thread {thread_id}")
    if executions != 1:
        violations.append(f"expected one initial execve, observed {executions}")
    return {"syscalls": calls, "violations": violations}


def snapshot(root):
    result = {}
    for path in root.rglob("*"):
        if path.is_symlink():
            value = ("symlink", os.readlink(path))
        elif path.is_file():
            value = ("file", hashlib.sha256(path.read_bytes()).hexdigest(), path.stat().st_mode)
        else:
            value = ("directory", path.stat().st_mode)
        result[str(path.relative_to(root))] = value
    return result


# Linux faccessat2(2). AT_EACCESS asks for the effective credentials. The
# syscall follows symlinks, which is required for the /proc/self/fd magic link.
AT_FDCWD = -100
AT_EACCESS = 0x200
_FACCESSAT2 = {
    "x86_64": 439,
    "i386": 439,
    "i686": 439,
    "aarch64": 439,
    "armv7l": 439,
    "armv6l": 439,
    "riscv64": 439,
    "ppc64le": 439,
    "ppc64": 439,
    "ppcle": 439,
    "ppc": 439,
    "s390x": 439,
    "loongarch64": 439,
}


def interpret_faccessat2(rc, err):
    """Map a faccessat2 result. ENOSYS is an unsupported configuration."""
    if rc == 0:
        return True
    if err == errno.ENOSYS:
        raise OSError(
            "unsupported configuration: the kernel has no faccessat2 for effective credentials"
        )
    if err == errno.EACCES:
        return False
    raise OSError(err, os.strerror(err) if err else "faccessat2 failed")


def kernel_faccessat2(path, mode, flags):
    """Call the faccessat2 syscall. Do not use libc's faccessat fallback.

    Under secure-execution mode, glibc (for example 2.32) implements
    AT_EACCESS from stat mode bits, so a named POSIX ACL is ignored. A machine
    whose syscall number is not known here is an unsupported configuration.
    """
    machine = os.uname().machine
    number = _FACCESSAT2.get(machine)
    if number is None:
        raise OSError(
            f"unsupported configuration: no faccessat2 syscall number for {machine}"
        )
    libc = ctypes.CDLL(None, use_errno=True)
    syscall = libc.syscall
    syscall.restype = ctypes.c_long
    ctypes.set_errno(0)
    rc = syscall(
        ctypes.c_long(number),
        ctypes.c_int(AT_FDCWD),
        ctypes.c_char_p(os.fsencode(path)),
        ctypes.c_int(mode),
        ctypes.c_int(flags),
    )
    return interpret_faccessat2(rc, ctypes.get_errno())


def opened_inode_executable(fd):
    """Whether this process may execute the inode already open on fd.

    faccessat2(AT_EACCESS) on /proc/self/fd/<fd> follows the kernel's magic
    link to that inode. A directory entry replaced after open() is not the
    file that is checked or copied. The kernel applies mode bits, POSIX ACLs
    and a noexec mount.
    """
    try:
        return kernel_faccessat2(f"/proc/self/fd/{fd}", os.X_OK, AT_EACCESS)
    except OSError as error:
        if str(error).startswith("unsupported configuration:"):
            raise
        detail = error.strerror or str(error)
        raise OSError(f"cannot check execute access for an opened file: {detail}") from error


def unescape_mount(text):
    """Decode the octal escapes mountinfo uses for spaces and backslashes."""
    result = []
    index = 0
    while index < len(text):
        piece = text[index:index + 4]
        if len(piece) == 4 and piece[0] == "\\" and all(char in "01234567" for char in piece[1:]):
            result.append(chr(int(piece[1:], 8)))
            index += 4
        else:
            result.append(text[index])
            index += 1
    return "".join(result)


def mount_options(path):
    """Mount options for the filesystem that contains path.

    The longest matching mount point wins. Equal lengths keep the later line,
    which is the mount currently covering that path.
    """
    location = Path(path)
    if not location.exists():
        location = location.parent
    location = location.resolve()
    try:
        lines = Path("/proc/self/mountinfo").read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as error:
        raise OSError(f"cannot read mount information: {error.strerror}") from error
    best = None
    best_len = -1
    for index, line in enumerate(lines):
        if " - " not in line:
            continue
        fields = line.split(" - ", 1)[0].split()
        if len(fields) < 6:
            continue
        mountpoint = Path(unescape_mount(fields[4]))
        try:
            mountpoint = mountpoint.resolve()
        except OSError:
            continue
        if mountpoint != location and mountpoint not in location.parents:
            continue
        length = len(mountpoint.parts)
        if length >= best_len:
            best_len = length
            best = set(fields[5].split(","))
    if best is None:
        raise OSError(f"no mount found for {location}")
    return best


def within(path, parent):
    """True when path is parent or a descendant of parent."""
    path = Path(path).resolve()
    parent = Path(parent).resolve()
    return path == parent or parent in path.parents


def staging_directory(evidence):
    """A private directory outside evidence whose mount allows execution.

    The evidence directory is often created with mktemp on /tmp. A noexec
    mount there must not be the place from which the observed binaries run.
    """
    evidence = Path(evidence).resolve()
    candidates = [Path("/var/tmp"), Path("/tmp"), Path.cwd() / "target", Path.home()]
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
        if within(resolved, evidence):
            errors.append(f"{resolved}: inside the evidence directory")
            continue
        probe = resolved if resolved.exists() else resolved.parent
        try:
            options = mount_options(probe)
        except OSError as error:
            errors.append(f"{resolved}: {error}")
            continue
        if "noexec" in options:
            errors.append(f"{resolved}: noexec")
            continue
        try:
            resolved.mkdir(parents=True, exist_ok=True)
            return Path(tempfile.mkdtemp(prefix="openquick-staged-", dir=resolved))
        except OSError as error:
            errors.append(f"{resolved}: {error.strerror}")
    raise OSError(
        "staged binaries need an executable filesystem outside the evidence directory; "
        + "; ".join(errors)
    )


def stage_executable(source, destination):
    """Copy source once. Return the copy and the SHA-256 of the bytes copied.

    The source must be a regular file this process can execute. That decision
    is the kernel faccessat2 syscall for the opened inode, so a named POSIX
    ACL counts and a path replaced after open() does not. The caller owns the
    private copy, so the owner bits apply to later execve and to an
    interpreter reading a script. The source was opened read-only, which
    proves the caller can read it, and owner read and execute are set even
    when the source granted those only through group, other, or an ACL. The
    other permission bits are kept. A mode such as 0644 is rejected before a
    copy is created. Observations execute and report this copy. A later
    replacement of source, such as a Cargo rebuild, does not change either
    value.
    """
    source = Path(source).resolve(strict=True)
    destination = Path(destination)
    src = os.open(source, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(src)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(f"{source} is not a regular file")
        if not opened_inode_executable(src):
            raise OSError(f"{source} is not executable")
        destination.parent.mkdir(parents=True, exist_ok=True)
        if "noexec" in mount_options(destination.parent):
            raise OSError(f"{destination.parent} is on a noexec filesystem")
        # The copy is owned by the caller. Group or other permission on the
        # source does not let the owner read or execute the copy. A 0055
        # script the caller can read through "other" would otherwise be
        # staged as 0155, and the interpreter would fail with EACCES.
        mode = (stat.S_IMODE(info.st_mode) & 0o777) | stat.S_IRUSR | stat.S_IXUSR
        dst = os.open(
            destination,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            mode,
        )
        try:
            os.fchmod(dst, mode)
            digest = hashlib.sha256()
            while True:
                chunk = os.read(src, 1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
                offset = 0
                while offset < len(chunk):
                    written = os.write(dst, chunk[offset:])
                    if written <= 0:
                        raise OSError(f"could not stage {destination}")
                    offset += written
            os.fsync(dst)
        finally:
            os.close(dst)
    finally:
        os.close(src)
    return destination, digest.hexdigest()


def reap_unpinned(process, timeout):
    """Kill and reap a tracer that was just spawned and has no pidfd yet.

    The PID came from this Popen and has not been waited on, so it still names
    that tracer. start_new_session made that PID the process-group leader.
    """
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except OSError:
        try:
            os.kill(process.pid, signal.SIGKILL)
        except OSError:
            pass
    close_pipes(process)
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        pass


def observe(strace, command, prefix, work, timeout, threads=False):
    before = snapshot(work)
    env = {"PATH": os.defpath, "LC_ALL": "C", "TZ": "UTC", "TMPDIR": str(work)}
    # One -q suppresses attach noise and keeps the per-task exit record. -qq
    # would drop that record and make a truncated trace look complete.
    # --kill-on-exit asks the kernel to kill every tracee if strace is killed.
    # A worker whose parent already exited is reparented and is no longer found
    # by a parent-PID walk, but it is still a tracee.
    process = subprocess.Popen(
        [strace, "-ff", "-q", "--kill-on-exit", "-s", "2048", "-o", str(prefix), "--", *command],
        cwd=work, env=env, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
    )
    tracer = None
    try:
        try:
            tracer = pin_task(process.pid)
        except BaseException:
            reap_unpinned(process, timeout)
            raise
        if tracer is None:
            reap_unpinned(process, timeout)
            raise OSError("could not pin the tracer task")
        # Stop the tasks before any artifact open. The tracee can create a
        # FIFO whose name matches a trace, and a blocking open would never
        # reach the timeout report. The tracer is killed before the
        # process-group scan and reaped only after it. --kill-on-exit
        # then also kills a reparented tracee strace had attached. strace is
        # in its own session, so the terminal's SIGINT does not reach it.
        timed_out, cleanup_failure, stdout, stderr = collect_observation(process, tracer, timeout)
        prefix.with_suffix(".stdout").write_bytes(stdout)
        prefix.with_suffix(".stderr").write_bytes(stderr)
        traces = trace_paths(prefix)
        report = inspect_trace(traces, threads)
        report.update(command=command, exit_code=process.returncode, timeout=timed_out,
                      traces=[str(path) for path in traces], work_changed=before != snapshot(work))
        if timed_out:
            report["violations"].append("execution timed out")
        if cleanup_failure:
            report["violations"].append(cleanup_failure)
        return report, stdout.decode(errors="replace"), stderr.decode(errors="replace")
    finally:
        if tracer is not None:
            os.close(tracer.fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/release/openquick"))
    parser.add_argument("--e2e-binary", type=Path)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--timeout", type=float, default=60)
    options = parser.parse_args()
    strace = shutil.which("strace")
    if sys.platform != "linux" or not strace:
        parser.error("Linux and strace are required; observation cannot be skipped")
    help_text = subprocess.run([strace, "--help"], capture_output=True, text=True, check=False)
    if "--kill-on-exit" not in help_text.stdout + help_text.stderr:
        parser.error("strace --kill-on-exit is required so a reparented tracee dies with the tracer")
    if options.timeout <= 0:
        parser.error("--timeout must be positive")
    output = options.output_dir.resolve() if options.output_dir else Path(tempfile.mkdtemp(prefix="openquick-offline-"))
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        parser.error("--output-dir must be empty to preserve existing artifacts")
    work = output / "work"
    work.mkdir()
    staged = staging_directory(output)
    atexit.register(shutil.rmtree, staged, True)
    binary, binary_sha256 = stage_executable(options.binary, staged / "cli")
    e2e_binary = None
    e2e_sha256 = None
    if options.e2e_binary is not None:
        e2e_binary, e2e_sha256 = stage_executable(options.e2e_binary, staged / "e2e")
    results = {}
    # A real, local-only negative control proves writable opens are detected.
    control, _, _ = observe(strace, ["/bin/sh", "-c", "printf observer-control > sentinel"], output / "negative-control", work, options.timeout)
    control_ok = (control["exit_code"] == 0 and not control["timeout"] and
                  (work / "sentinel").is_file() and
                  (work / "sentinel").read_text() == "observer-control" and
                  any("writable or unsupported open" in item for item in control["violations"]))
    results["negative-control"] = dict(control, expected_rejection=control_ok, passed=control_ok)
    (work / "sentinel").unlink(missing_ok=True)
    child, _, _ = observe(strace, ["/bin/sh", "-c", "/bin/true; :"], output / "process-control", work, options.timeout)
    child_ok = (child["exit_code"] == 0 and not child["timeout"] and
                any("additional process execution" in item or
                    re.search(r": (clone|clone3|fork|vfork):", item)
                    for item in child["violations"]))
    results["process-control"] = dict(child, expected_rejection=child_ok, passed=child_ok)
    cases = [
        ("status", ["status"], 0, ["core: local in-memory", "AgentGateway: unavailable", "durable recovery: unavailable"], []),
        ("demo", ["demo"], 0, ["Synthetic local demo", "missing approval: denied", "no tool was dispatched", "simulated unknown outcome: retry denied", "cancelled / revoked requests: admission denied"], []),
        ("gateway", ["gateway"], 1, [], ["AgentGateway integration unavailable; no tool was dispatched"]),
        ("unknown", ["unknown"], 2, [], ["unsupported arguments"]),
        ("extra-argument", ["status", "ignored"], 2, [], ["unsupported arguments"]),
    ]
    for name, args, expected, out_parts, err_parts in cases:
        report, stdout, stderr = observe(strace, [str(binary), *args], output / name, work, options.timeout)
        report["passed"] = (not report["violations"] and not report["work_changed"] and
                            report["exit_code"] == expected and
                            all(part in stdout for part in out_parts) and
                            all(part in stderr for part in err_parts) and
                            (bool(stdout) if out_parts else not stdout) and
                            (bool(stderr) if err_parts else not stderr))
        results[name] = report
    if e2e_binary is not None:
        report, stdout, stderr = observe(strace, [str(e2e_binary), "--test-threads=1"], output / "e2e", work, options.timeout, threads=True)
        completed = set(re.findall(r"^test (\w+) \.\.\. ok$", stdout, re.MULTILINE))
        summary = f"test result: ok. {len(EXPECTED_E2E_TESTS)} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;"
        if completed != EXPECTED_E2E_TESTS or summary not in stdout:
            report["violations"].append("expected all eight named E2E tests, with none ignored or filtered")
        report["passed"] = (not report["violations"] and not report["work_changed"] and
                            report["exit_code"] == 0 and not stderr and
                            completed == EXPECTED_E2E_TESTS and summary in stdout)
        report["completed_tests"] = sorted(completed)
        results["e2e"] = report
    passed = all(value["passed"] for value in results.values())
    metadata = {
        "passed": passed,
        "observer": "strace, not a sandbox",
        "binary_sha256": binary_sha256,
    }
    if e2e_sha256 is not None:
        metadata["e2e_binary_sha256"] = e2e_sha256
    metadata["results"] = results
    (output / "summary.json").write_text(json.dumps(metadata, indent=2) + "\n")
    print(f"{'PASS' if passed else 'FAIL'}: artifacts at {output}")
    for name, report in results.items():
        print(f"{name}: exit {report['exit_code']}, {sum(report['syscalls'].values())} syscalls, {len(report['violations'])} violations")
        if not name.endswith("-control"):
            for violation in report["violations"][:10]:
                print(f"  {violation}")
    return 0 if passed else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, IndexError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        sys.exit(1)
