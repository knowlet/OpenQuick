#!/usr/bin/env python3
"""Observe local Linux executables with strace; this is not a sandbox.

Unknown syscalls fail closed. Only runtime reads, private memory, local thread
coordination and stdout/stderr writes are accepted. A clone is accepted only
when thread mode is on, the flags include CLONE_THREAD, CLONE_UNTRACED is
absent, the returned thread id has its own trace, and that trace ends with
strace's terminal record. prlimit64 is a read only when its new-limit pointer
is NULL. Timeout and interrupt signal the tracer and its live descendants
through pidfds; PID numbers recovered from trace files are not signaled.
Artifacts are retained.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile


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
    """Open pid and keep it only when it still has expected_start.

    The check is after pidfd_open. A PID reused before the open has a different
    starttime and the new task is not signaled. A PID that disappeared still
    refers to the original task through the pidfd.
    """
    if not isinstance(pid, int) or pid <= 1:
        return None
    try:
        fd = os.pidfd_open(pid)
    except OSError:
        return None
    again = task_identity(pid)
    if again is not None and again[0] != expected_start:
        os.close(fd)
        return None
    return fd


def pin_task(pid):
    """Pin pid as it exists now. None when the task cannot be verified."""
    identity = task_identity(pid)
    if identity is None:
        return None
    fd = open_verified_pidfd(pid, identity[0])
    if fd is None:
        return None
    return PinnedTask(fd, identity[0])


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


def terminate_observation(process, tracer):
    """Kill the live observation through pidfds, not historical PID numbers.

    Descendants are pinned before the tracer is signaled, so a child that has
    called setsid is still visible in the process tree. Two passes catch a
    child forked while its parent is being signaled. Trace files are not read
    here; a FIFO planted under the artifact prefix must not be able to block
    cleanup, and an exited worker's PID must not be killed after reuse.
    """
    for _ in range(2):
        identity = task_identity(process.pid)
        if identity is None or identity[0] != tracer.start:
            break
        fds = descendant_pidfds(process.pid, tracer.start)
        try:
            for fd in fds:
                signal_pidfd(fd)
        finally:
            for fd in fds:
                os.close(fd)
    signal_pidfd(tracer.fd)


def close_pipes(process):
    for stream in (process.stdout, process.stderr, process.stdin):
        if stream is not None and not stream.closed:
            try:
                stream.close()
            except OSError:
                pass


def drain_output(process, timeout):
    """Read remaining stdout and stderr, then stop even if a pipe stays open."""
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired as expired:
        stdout = expired.stdout or b""
        stderr = expired.stderr or b""
        close_pipes(process)
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            pass
    return stdout or b"", stderr or b""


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


def stage_executable(source, destination):
    """Copy source once. Return the copy and the SHA-256 of the bytes copied.

    Observations execute and report this copy. A later replacement of source,
    such as a Cargo rebuild, does not change either value.
    """
    source = Path(source).resolve(strict=True)
    src = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(src)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(f"{source} is not a regular file")
        destination.parent.mkdir(parents=True, exist_ok=True)
        dst = os.open(
            destination,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o755,
        )
        try:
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


def observe(strace, command, prefix, work, timeout, threads=False):
    before = snapshot(work)
    env = {"PATH": os.defpath, "LC_ALL": "C", "TZ": "UTC", "TMPDIR": str(work)}
    # One -q suppresses attach noise and keeps the per-task exit record. -qq
    # would drop that record and make a truncated trace look complete.
    process = subprocess.Popen(
        [strace, "-ff", "-q", "-s", "2048", "-o", str(prefix), "--", *command],
        cwd=work, env=env, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
    )
    tracer = pin_task(process.pid)
    if tracer is None:
        try:
            os.kill(process.pid, signal.SIGKILL)
        except OSError:
            pass
        close_pipes(process)
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            pass
        raise OSError("could not pin the tracer task")
    timed_out = False
    try:
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            # Stop the tasks before any artifact open. The tracee can create a
            # FIFO whose name matches a trace, and a blocking open would never
            # reach the timeout report.
            terminate_observation(process, tracer)
            stdout, stderr = drain_output(process, timeout)
        prefix.with_suffix(".stdout").write_bytes(stdout)
        prefix.with_suffix(".stderr").write_bytes(stderr)
        traces = trace_paths(prefix)
        report = inspect_trace(traces, threads)
        report.update(command=command, exit_code=process.returncode, timeout=timed_out,
                      traces=[str(path) for path in traces], work_changed=before != snapshot(work))
        if timed_out:
            report["violations"].append("execution timed out")
        return report, stdout.decode(errors="replace"), stderr.decode(errors="replace")
    except KeyboardInterrupt:
        # strace is in its own session, so the terminal's SIGINT does not reach
        # it. Kill and reap it before the interrupt propagates.
        terminate_observation(process, tracer)
        close_pipes(process)
        try:
            process.wait(timeout=timeout)
        except (subprocess.TimeoutExpired, OSError):
            pass
        raise
    finally:
        os.close(tracer.fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/release/openquick"))
    parser.add_argument("--e2e-binary", type=Path)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--timeout", type=float, default=60)
    options = parser.parse_args()
    if sys.platform != "linux" or not shutil.which("strace"):
        parser.error("Linux and strace are required; observation cannot be skipped")
    if options.timeout <= 0:
        parser.error("--timeout must be positive")
    output = options.output_dir.resolve() if options.output_dir else Path(tempfile.mkdtemp(prefix="openquick-offline-"))
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        parser.error("--output-dir must be empty to preserve existing artifacts")
    work = output / "work"
    work.mkdir()
    staged = output / "staged"
    binary, binary_sha256 = stage_executable(options.binary, staged / "cli")
    e2e_binary = None
    e2e_sha256 = None
    if options.e2e_binary is not None:
        e2e_binary, e2e_sha256 = stage_executable(options.e2e_binary, staged / "e2e")
    results = {}
    strace = shutil.which("strace")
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
