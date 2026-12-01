# Acceptance and verification

This document separates local control-plane acceptance from unavailable product and infrastructure integrations. It records the first in-memory slice; it does not claim production security, durable execution or Amazon API compatibility.

## Local acceptance matrix

The following cases define the executable acceptance surface. Initial local results are recorded below; the 2026-10-25 offline public-API/gateway composition and concurrency checks are recorded in the [verification evidence](verification.md#offline-composition-and-concurrency-2026-10-25).

| Case | Required observable behavior |
| --- | --- |
| Identifiers and session ownership | Invalid identifiers fail; sessions are keyed by tenant/session scope; request identity remains part of approval binding |
| Approval required | A pending tool request cannot begin before explicit approval |
| Full approval binding | A changed tenant, session, identity, request ID, tool, target, argument bytes or effect kind cannot reuse approval |
| Single execution | Beginning consumes approval; a repeated begin cannot produce another execution |
| Request cancellation | Cancelled work cannot begin |
| Approval revocation | Revoked work cannot begin |
| Session cancellation | Cancelled sessions reject new work and prevent eligible existing work from beginning |
| In-flight cancellation/revocation | State preserves an unknown result instead of asserting a remote action was undone |
| Unknown external write result | Unknown remains terminal and cannot automatically retry the same request |
| Permit origin | A permit issued by another control-plane instance is rejected |
| Terminal result | A completed request cannot be executed again using its previous approval |
| Unavailable gateway | Availability and dispatch return an explicit integration-unavailable error |
| CLI smoke | `status` and `demo` complete locally; `gateway` returns nonzero with an unavailable message; invalid commands fail |
| Concurrent trusted callers | With caller-owned serialization, 16 contenders obtain exactly one permit and record exactly one terminal result |
| Cancellation/dispatch windows | Request cancellation, approval revocation and session cancellation have deterministic before-begin, before-dispatch, before-finish and after-finish cases; simultaneous begin/cancel and finish/cancel produce only legal results |
| Observed offline effects | The actual release CLI and public-API/gateway test executable make no observed network calls, file mutations or child-process launches under Linux syscall tracing |

Tests must cover both allowed and rejected transitions, including cross-tenant/session substitutions. The core is a trusted library; these cases do not authenticate an attacker or validate a network authorization boundary.

## Reproduce checks

The toolchain is pinned to Rust 1.90.0, including `rustfmt` and `clippy`.

```sh
cargo fmt --all -- --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --workspace --release --locked
cargo test -p openquick --test cli --locked
cargo test -p openquick-core --test journal_recovery --locked
```

CLI manual smoke:

```sh
cargo run -p openquick --locked -- status
cargo run -p openquick --locked -- demo
cargo run -p openquick --locked -- gateway
```

The last command must return nonzero. No command should contact a model, an IdP, AgentGateway or a real tool.

Offline composition and effect observation on Linux, after installing the pinned toolchain plus Python 3 and `strace`:

```sh
set -e
artifacts=$(mktemp -d)
cargo test -p openquick --test offline_control_plane --locked --offline
cargo build --workspace --release --locked --offline --message-format=json > "$artifacts/openquick-build-artifacts.jsonl"
cli_binary=$(python3 - "$artifacts/openquick-build-artifacts.jsonl" <<'PY'
import json
import sys
from pathlib import Path
rows = [json.loads(line) for line in Path(sys.argv[1]).read_text().splitlines() if line.strip()]
matches = [row['executable'] for row in rows
           if row.get('reason') == 'compiler-artifact'
           and row.get('target', {}).get('name') == 'openquick'
           and row.get('executable')]
if not matches:
    raise SystemExit('cargo did not report an openquick executable')
print(matches[-1])
PY
)
cargo test -p openquick --test offline_control_plane --no-run --locked --offline --message-format=json > "$artifacts/openquick-test-artifacts.jsonl"
e2e_binary=$(python3 - "$artifacts/openquick-test-artifacts.jsonl" <<'PY'
import json
import sys
from pathlib import Path
rows = map(json.loads, Path(sys.argv[1]).read_text().splitlines())
print(next(row['executable'] for row in rows
           if row.get('reason') == 'compiler-artifact'
           and row['target']['name'] == 'offline_control_plane'
           and row.get('executable')))
PY
)
evidence=$(mktemp -d)
python3 scripts/verify_offline.py --binary "$cli_binary" --e2e-binary "$e2e_binary" --output-dir "$evidence"
python3 scripts/test_verify_offline.py
```

The block stops at the first failing command. Each observer run gets a new empty directory from `mktemp`, so a previous evidence directory cannot make the observer exit before tracing and let the verifier unit tests decide the block's status. The first `cargo test` runs the suite without strace. `cargo build --message-format=json` reports the release executable it just built, and the observer receives that path as `--binary`. Both Cargo manifests are written in a private temporary directory, so concurrent runs cannot share a manifest. A `CARGO_TARGET_DIR` other than `target/` therefore cannot make the trace and hash describe a different file from the one this block built. `--no-run` only discovers the current integration-test executable. The observer copies that binary and the release CLI onto an executable filesystem outside the evidence directory, records the SHA-256 of each copy, and executes the copies, so a `noexec` evidence directory does not make the target `execve` fail. The source must be a regular file the caller can execute. The kernel's faccessat2 syscall decides that from the opened inode; a libc faccessat fallback is not used, and a kernel without faccessat2 is an unsupported configuration. The private copy keeps the source permission bits and adds owner read and execute. The acceptance block needs root or passwordless sudo (`sudo -n`). The foreign-owner staging tests always run: root drops to an unprivileged uid, and any other user uses `sudo -n` to build a root-owned fixture. If neither is available those tests fail with a prerequisite error. They are not skipped. The eight tests are traced with the CLI. A `clone` or `clone3` is accepted only for `CLONE_THREAD` without `CLONE_UNTRACED`, and only when the returned thread id has its own trace file ending in strace's terminal exit record. strace is started in its own session with `--kill-on-exit`, so a worker reparented after its parent exits dies when the tracer is killed, including one that has called `setsid` and left the tracer's process group. `Popen.communicate` reads both pipes and checks the deadline on every pass. On timeout or interrupt the observer signals that group only while its tracer is still an unreaped child, then does one bounded wait. If the signal fails or the wait times out, it prints one warning and raises the original exception again. Output already collected is kept when a timeout's cleanup finishes. If the following drain times out, the pipes are closed and the partial stdout and stderr carried by that exception are kept. A child that has left the process group is not signaled. PID numbers read from trace files are not signaled. Trace files and source binaries are opened with `O_NONBLOCK` and `O_NOFOLLOW` and must be regular files. `prlimit64` is accepted only when its new-limit pointer is `NULL`. See the [verification record](verification.md#offline-composition-and-concurrency-2026-10-25) for mutation controls and stress counts. The observer is a test, not a sandbox: it rejects unexpected effects after observing an execution. Its artifacts are outside the repository. No trace result authorizes connecting a real tool.

### Limits

A child that has left the process group, is not a ptrace tracee, and is not killed by strace `--kill-on-exit` is not signaled. A child strace has forked but not yet attached is killed only by the process-group signal. If the deadline expires while the tracer is in uninterruptible sleep, the wait fails, the observer prints a warning and raises the original exception, and that task can still be alive. Cleanup first verifies that the tracer is still its unreaped child, without reaping it. If `Popen.communicate` already reaped the tracer while handling KeyboardInterrupt, or ownership cannot be verified, cleanup does not signal the potentially reused process-group ID. If group signaling is denied but direct signaling is allowed, cleanup warns and waits, and the tracer can keep running. An OSError from the cleanup wait replaces the original timeout or interrupt diagnostic.

The core requires `&mut self`; concurrency tests serialize trusted callers with a mutex and use barriers/channels, not timing sleeps. The current gateway always returns `IntegrationUnavailable`, including for a retained permit after cancellation. These tests validate that closed boundary and recorded local outcomes; they do not establish live cancellation revalidation, actual remote dispatch safety, or distributed exclusion.

## Verification record

Local execution environment: Debian 13.6, Linux 6.18.55, `x86_64-unknown-linux-gnu`, Rust/Cargo 1.90.0. The existing checkout began on unborn `work`, with no user files, `AGENTS.md` or repository skills. The initial `develop` README commit is `e464a6ef01ca171a31265f0a26da5ea1918f249f`; implementation work uses `feat/control-plane-foundation`.

| Check | Observed result |
| --- | --- |
| `cargo fmt --all -- --check` | Exit 0 |
| `cargo test --workspace --locked` | Exit 0; 12 core integration tests, 5 CLI smoke tests, 1 gateway unit test; no failures |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | Exit 0 |
| `cargo build --workspace --release --locked` | Exit 0 |
| `cargo test -p openquick --test cli --locked` | Exit 0; all 5 passed |
| Release CLI `status` / `demo` | Exit 0; unavailable integrations disclosed / synthetic checks passed |
| Release CLI `gateway` | Expected exit 1; `no tool was dispatched` |
| `cargo tree --locked` | Only three local workspace packages; no external Cargo packages |
| `git diff --check` | Exit 0 |

The approval-substitution regression was demonstrated in a disposable copy of the final 12-test core: baseline exit 0; removal of the full-request comparison guard made the exact regression fail with exit 101 (`Ok(())` instead of `Err(RequestMismatch)`); restoring the guard made it pass with exit 0. No working-tree guard or test was weakened. See [commands and source SHA256 fingerprints](verification.md).

These local results describe the implementation files bundled with this record, checked before publication. The resulting Git SHA, remote-head verification and exact-head CI run links are recorded in the Draft PR and delivery report. A workflow file alone is not CI evidence. Pull-request merge-ref runs must be distinguished from branch-head runs; a different commit's green run is not evidence for the current head.

## Unavailable and unverified acceptance

| Area | Current limitation / future evidence required |
| --- | --- |
| Durable execution | Append-only journal can replay in-process state after restart; no multi-writer exclusion, crash mid-record certification, or power-loss test |
| Authenticated identity | OBO and Machine are data variants only. No IdP/token/consent/authentication integration |
| Approver authorization | Trusted library callers provide approvals. No verified human identity, approval UI or role policy |
| AgentGateway | No process launch, network connection, proxy routing, credential brokerage or retry-policy integration |
| External actions | No real read/write tool is dispatched. No remote exactly-once or reconciliation guarantee |
| Cancellation after dispatch | A local cancellation cannot undo a remote effect. Future dispatch must revalidate current state and coordinate races |
| Semantic duplicates | Different request IDs may describe the same action; this slice does not detect or prevent those resubmissions |
| Worker isolation | No MicroVM runtime, guest image, per-session lifecycle, egress policy or hardware isolation test |
| Credentials | No credential API or store. No live secret-handling or model-boundary integration has been tested |
| BI and product parity | No data source, dataset engine, dashboard, research system or Quick/QuickSight compatible API |
| Platform coverage | CI targets Ubuntu 24.04. Other hosts, production infrastructure and physical hardware remain unverified |

## Next integration gate

Before enabling external writes, add durable intent/outcome storage and restart tests; authenticated user/service context and approver authorization; a real AgentGateway adapter with explicit write retry policy; and cancellation/revocation checks at the actual dispatch boundary. Test credential handling and isolation independently. These are remaining work, not security properties supplied by the current unavailable gateway.

### Journal scope isolation

Outstanding permits use `(SessionScope, RequestId)` keys, matching the core request namespace. Cancelling a session or cancelling/revoking a request removes only permits in the target scope. Regression tests cover identical IDs across tenants and sessions, restart recovery, terminal replay, and scoped cancellation/revocation. Scope isolation does not change how events are encoded; callers of the new draft API pass a `(SessionScope, RequestId)` permit map into `replay_events()` and use the same key in `outstanding_permits()`. These tests do not certify power-loss recovery or external gateway execution.

### Journal truncation detection

A journal file starts with the 4-byte `OQJ1` header, written together with its first record; a zero-byte file (opened, never written) is an empty history, recovery reports a file shorter than the header as `UnexpectedEof`, and any other header returns `InvalidFormat`. Files written by earlier drafts of this PR had no header and are rejected. Recovery accepts EOF only at a record boundary. A partial four-byte record length or an incomplete payload returns an I/O `UnexpectedEof` error without changing the journal; callers must not treat that error as successful recovery. A length prefix above `MAX_RECORD_LEN` (128 KiB) returns `InvalidFormat` before the payload is allocated. Tests cover all one-to-three-byte header tails both with and without a valid prefix, truncated payloads, oversized lengths, and missing/empty/complete journals. This is malformed-file detection, not automatic repair, atomic writes, multi-writer exclusion or power-loss certification. The Rust workflow also checks stacked PRs targeting `feat/**`.

### Journal publication

`open` accepts only an empty journal. A non-empty file returns `JournalError::NotEmpty` unchanged; `recover` replays it before further appends. Mutations are applied to a staged copy and published only after the record is appended and synced. A failed write or sync discards that copy and attempts to restore the previous record boundary. A retry observes the pre-failure state only after a successful rollback. If truncating or syncing the rollback fails, the affected call returns `JournalError::IndeterminateAppend`. Recovery can replay a complete record from that call; drop the poisoned instance and reconcile the recovered state before retrying. Later mutations on the old instance return `JournalError::Poisoned` without attempting an append. Already published state remains readable. Replayed `Finish` records must repeat the full request on the in-flight permit; a scope and request ID match with any other field different is `InvalidFormat`, leaves the request executing, and leaves that permit in the caller-owned map. Recovery opens one handle and replays it. An already-private journal appends to that handle; a migrated journal appends to the new inode's descriptor. A metadata or read error is returned rather than an empty history. On Unix that handle is opened with `O_APPEND`, so an append-only (`chattr +a`) inode can be opened and recovered. On an ordinary file, `set_len` restores a failed append to the previous record boundary. On a `+a` inode, Linux rejects `set_len` with `EPERM`; rollback returns `JournalError::IndeterminateAppend` and poisons the writer. Windows uses a read/write handle and seeks to EOF before each record, because an append handle there cannot truncate. A file is validated before its permissions change: `open` on a nonempty file returns `NotEmpty` and leaves the mode untouched, and a history that does not replay leaves the mode untouched. On Unix the path is resolved once at open. A relative path is joined to the working directory before any lookup. Other platforms pass a relative path through unchanged. Missing parents are created, the parent directory is canonicalized, and an existing file is canonicalized. A symlink is read once and resolved against the directory that contains it. A link whose target ends in `/` or `/.` is rejected, and the rejected link's target is never created. Rejecting a link can leave a created intermediate directory (`scratch/` when `outer` points at `scratch/../inner` and the next link is rejected). A chain of 40 links is followed, and the 41st is an error. That limit counts only final-component links. A directory symlink plus 40 final links opens, where Linux returns ELOOP. A missing file is created through that same path, and the link stays a link. That absolute path is used to open, migrate, rename, and fsync the directory. A parent component that is a symlink to a directory is a directory. Replay reads the opened file. A group- or other-accessible journal is not chmod'd. Its validated bytes are copied to a new inode created with `O_EXCL`, `fchmod`'d to mode `0600` so the process umask cannot clear owner write, fsynced, and renamed over the resolved basename. A symlink used to open the journal stays a symlink. An existing owner-only journal that already grants owner read and write, including mode `0700`, keeps its mode, so an append-only inode can be recovered. Exactly `0600` is enforced on a newly created file and on a migrated replacement. An already-private journal keeps the opened descriptor. A migrated journal appends to the new inode's descriptor. The original inode receives no new records. Before any append is acknowledged, `open` and `recover` fsync the parent of each directory this call created and then the journal directory. If that parent sync fails, the directory this call just created is removed so a later open creates it and syncs its parent again. The journal directory is trusted and owned by the process; concurrent modification of its entries is not supported. The trusted directory must not be replaced or retargeted while the journal is open. A concurrent replacement of a directory entry is not detected, and a migration rename overwrites that name. A crash after `mkdir` and before the parent fsync is not repaired by a later open when the directory is left behind. If removing a directory after a failed parent sync fails, a later open sees the directory and does not sync that parent again. `open` and `recover` create a missing file. These paths do not certify crash-mid-write repair, multi-writer exclusion, or power loss.
