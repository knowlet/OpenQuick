//! Append-only journal for control-plane events.
//!
//! A mutation is published only after its record has been appended and synced.
//! The live control plane is left unchanged when that write fails, and the file
//! is truncated back to the previous record boundary. If that boundary cannot be
//! made durable, the in-process journal is poisoned and later mutations fail.
//! Replay re-invokes the public API where possible; in-flight permits are
//! re-issued on reload. This is not a crash-safe or multi-writer store; callers
//! must serialize access. A crash can still leave a torn tail, which recovery
//! rejects instead of repairing. The journal directory is trusted and owned by
//! the process. On Unix, a relative path is joined once to the working
//! directory, and that absolute path is used for every later read, rename, and
//! directory sync. A dangling journal symlink is followed once and a missing
//! file is created. A journal path or final symlink target ending in `/` or
//! `/.` is rejected before that path's missing parents are created.
//! Concurrent modification of journal directory entries is not supported.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

#[cfg(test)]
use std::cell::{Cell, RefCell};

use crate::{
    Approver, ControlPlane, EffectKind, Error, ExecutionPermit, Identity, Outcome, PrincipalId,
    RequestId, RequestState, SessionId, SessionScope, TenantId, ToolRequest,
};

const MAGIC: &[u8; 4] = b"OQJ1";

/// Largest record payload recovery will allocate.
///
/// A valid event is much smaller: argument bytes are capped at 64 KiB and the
/// other request fields are short identifiers or 1 KiB tool and target strings.
/// Length prefixes above this limit are rejected before the payload is allocated.
pub const MAX_RECORD_LEN: usize = 128 * 1024;

type PermitMap = BTreeMap<(SessionScope, RequestId), ExecutionPermit>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JournalEvent {
    CreateSession(SessionScope),
    Submit(ToolRequest),
    Approve {
        request: ToolRequest,
        approver: Approver,
    },
    Begin(ToolRequest),
    Finish {
        request: ToolRequest,
        outcome: Outcome,
    },
    CancelRequest {
        scope: SessionScope,
        id: RequestId,
    },
    RevokeApproval {
        scope: SessionScope,
        id: RequestId,
    },
    CancelSession(SessionScope),
}

#[derive(Debug)]
pub enum JournalError {
    Io(io::Error),
    InvalidFormat,
    Replay(Error),
    /// `open` was called on a journal that already contains bytes.
    /// Load it with [`JournaledControlPlane::recover`].
    NotEmpty,
    /// The attempted append and its rollback both failed. Recovery may
    /// replay the attempted event if its complete frame reached the file.
    /// Drop this instance and reconcile recovered state before retrying.
    IndeterminateAppend,
    /// This instance was already poisoned. This call did not append anything.
    Poisoned,
}

impl fmt::Display for JournalError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(formatter, "journal I/O error: {err}"),
            Self::InvalidFormat => formatter.write_str("journal record format is invalid"),
            Self::Replay(err) => write!(formatter, "journal replay failed: {err}"),
            Self::NotEmpty => {
                formatter.write_str("journal is not empty; recover it before appending")
            }
            Self::IndeterminateAppend => formatter.write_str(
                "journal append outcome is indeterminate; reconcile recovered state before retrying",
            ),
            Self::Poisoned => formatter.write_str("journal was already poisoned; no append attempted"),
        }
    }
}

impl std::error::Error for JournalError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Replay(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for JournalError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// Trusted in-process control plane that journals each published mutation.
#[derive(Debug)]
pub struct JournaledControlPlane {
    core: ControlPlane,
    journal: JournalWriter,
    outstanding: PermitMap,
    poisoned: bool,
}

impl JournaledControlPlane {
    /// Opens a new empty journal.
    ///
    /// On Unix, a path ending in `/` or `/.` does not name a journal file.
    ///
    /// A file that already contains bytes must be loaded with [`Self::recover`].
    /// Opening it here would apply later mutations to a blank in-memory plane
    /// and append them after history that this instance did not replay.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, JournalError> {
        let path = path.as_ref();
        let mut journal = JournalWriter::open(path)?;
        // Reject anything that is not an empty journal before changing it.
        // A nonempty file keeps its mode and bytes.
        journal.ensure_regular()?;
        if journal.len()? != 0 {
            return Err(JournalError::NotEmpty);
        }
        journal.seal_private()?;
        Ok(Self {
            core: ControlPlane::new(),
            journal,
            outstanding: BTreeMap::new(),
            poisoned: false,
        })
    }

    /// Replays complete records from the journal. A torn frame remains an
    /// error. After an indeterminate append, do not infer the operation's
    /// result from the previous instance's in-memory state.
    ///
    /// The journal path is resolved once, before the file is opened. On Unix, a
    /// relative path is joined to the working directory before any lookup.
    /// Other platforms pass the path through unchanged. Missing parents are
    /// created and the parent directory is canonicalized. An existing file is
    /// canonicalized. A symlink is read once and resolved against the directory
    /// that contains it. On Unix, a path or symlink target ending in `/` or
    /// `/.` is rejected before that path's missing parents are created.
    /// A missing file is created with the link left in place. Following a 41st
    /// link is an error.
    /// A parent that is a symlink to a directory is a directory.
    /// Replay then reads that opened file. A metadata or read error is returned; it
    /// is not treated as an empty history. Permissions are changed only after
    /// the history replays, and only by replacing a group- or other-accessible
    /// file. An existing owner-only journal that already grants owner read and
    /// write keeps its mode. This open is not usable until the journal
    /// directory, and the parent of every directory this open created, have
    /// been synced.
    pub fn recover(path: impl AsRef<Path>) -> Result<(Self, Vec<JournalEvent>), JournalError> {
        let path = path.as_ref();
        let mut journal = JournalWriter::open(path)?;
        journal.ensure_regular()?;
        let events = journal.read_replay()?;
        let mut core = ControlPlane::new();
        let mut outstanding = BTreeMap::new();
        replay_events(&mut core, &mut outstanding, &events)?;
        journal.seal_private()?;
        Ok((
            Self {
                core,
                journal,
                outstanding,
                poisoned: false,
            },
            events,
        ))
    }

    /// In-flight permits keyed by full tenant/session scope and request ID.
    pub fn outstanding_permits(&self) -> &BTreeMap<(SessionScope, RequestId), ExecutionPermit> {
        &self.outstanding
    }

    pub fn inner(&self) -> &ControlPlane {
        &self.core
    }

    /// Applies `mutate` to a staged copy and publishes that copy only after
    /// `event` has been appended and synced.
    fn publish<T>(
        &mut self,
        event: &JournalEvent,
        mutate: impl FnOnce(&mut ControlPlane, &mut PermitMap) -> Result<T, Error>,
    ) -> Result<T, JournalError> {
        if self.poisoned {
            return Err(JournalError::Poisoned);
        }
        let mut staged_core = self.core.snapshot();
        let mut staged_permits = self.outstanding.clone();
        let value = mutate(&mut staged_core, &mut staged_permits).map_err(JournalError::Replay)?;
        if let Err(err) = self.journal.append(event) {
            self.poisoned = self.journal.poisoned;
            return Err(err);
        }
        self.core = staged_core;
        self.outstanding = staged_permits;
        Ok(value)
    }

    pub fn create_session(&mut self, scope: SessionScope) -> Result<(), JournalError> {
        self.publish(&JournalEvent::CreateSession(scope.clone()), |core, _| {
            core.create_session(scope)
        })
    }

    pub fn submit(&mut self, request: ToolRequest) -> Result<(), JournalError> {
        self.publish(&JournalEvent::Submit(request.clone()), |core, _| {
            core.submit(request)
        })
    }

    pub fn approve(
        &mut self,
        request: &ToolRequest,
        approver: Approver,
    ) -> Result<(), JournalError> {
        self.publish(
            &JournalEvent::Approve {
                request: request.clone(),
                approver: approver.clone(),
            },
            |core, _| core.approve(request, approver),
        )
    }

    pub fn begin(&mut self, request: &ToolRequest) -> Result<ExecutionPermit, JournalError> {
        self.publish(
            &JournalEvent::Begin(request.clone()),
            |core, outstanding| {
                let permit = core.begin(request)?;
                outstanding.insert(
                    (request.scope().clone(), request.id().clone()),
                    permit.clone(),
                );
                Ok(permit)
            },
        )
    }

    pub fn finish(
        &mut self,
        permit: &ExecutionPermit,
        outcome: Outcome,
    ) -> Result<(), JournalError> {
        let request = permit.request().clone();
        self.publish(
            &JournalEvent::Finish {
                request: request.clone(),
                outcome,
            },
            |core, outstanding| {
                core.finish(permit, outcome)?;
                outstanding.remove(&(request.scope().clone(), request.id().clone()));
                Ok(())
            },
        )
    }

    pub fn cancel_request(
        &mut self,
        scope: &SessionScope,
        id: &RequestId,
    ) -> Result<(), JournalError> {
        self.publish(
            &JournalEvent::CancelRequest {
                scope: scope.clone(),
                id: id.clone(),
            },
            |core, outstanding| {
                core.cancel_request(scope, id)?;
                outstanding.remove(&(scope.clone(), id.clone()));
                Ok(())
            },
        )
    }

    pub fn revoke_approval(
        &mut self,
        scope: &SessionScope,
        id: &RequestId,
    ) -> Result<(), JournalError> {
        self.publish(
            &JournalEvent::RevokeApproval {
                scope: scope.clone(),
                id: id.clone(),
            },
            |core, outstanding| {
                core.revoke_approval(scope, id)?;
                outstanding.remove(&(scope.clone(), id.clone()));
                Ok(())
            },
        )
    }

    pub fn cancel_session(&mut self, scope: &SessionScope) -> Result<(), JournalError> {
        self.publish(
            &JournalEvent::CancelSession(scope.clone()),
            |core, outstanding| {
                core.cancel_session(scope)?;
                outstanding.retain(|(permit_scope, _), _| permit_scope != scope);
                Ok(())
            },
        )
    }

    pub fn state(&self, scope: &SessionScope, id: &RequestId) -> Result<RequestState, Error> {
        self.core.state(scope, id)
    }

    pub fn session_cancelled(&self, scope: &SessionScope) -> Result<bool, Error> {
        self.core.session_cancelled(scope)
    }
}

#[derive(Debug)]
struct JournalWriter {
    file: File,
    poisoned: bool,
    /// Opened journal directory and the resolved entry's parent and basename.
    /// The directory is synced through this descriptor. The entry is named by
    /// joining the basename to that parent path.
    #[cfg(unix)]
    location: JournalLocation,
    #[cfg(test)]
    faults: AppendFaults,
    /// Successful and injected sync attempts: `[append, rollback]`.
    #[cfg(test)]
    sync_counts: [u32; 2],
}

#[cfg(test)]
#[derive(Debug, Default)]
struct AppendFaults {
    /// Write only this many bytes of the next record, then fail with `StorageFull`.
    partial_write: Option<usize>,
    /// Write the full next record, then fail before its `sync_all`.
    fail_sync: bool,
    /// Restoring the pre-append length fails before `set_len`.
    fail_restore_truncate: bool,
    /// `set_len` succeeds and the following boundary sync fails.
    fail_restore_sync: bool,
}

#[cfg(test)]
thread_local! {
    static INJECT_METADATA_FAILURE: Cell<bool> = const { Cell::new(false) };
}

#[cfg(all(test, unix))]
thread_local! {
    /// Remaining parent-directory syncs to fail. Each attempt of the
    /// production sync path consumes one.
    static DIRECTORY_SYNC_FAILURES: Cell<u32> = const { Cell::new(0) };
    /// Entries into the production parent-directory sync, including a retry
    /// after an injected failure and a sync of a newly created ancestor.
    static DIRECTORY_SYNC_ATTEMPTS: Cell<u32> = const { Cell::new(0) };
    /// Paths passed to the production directory sync, in order.
    static SYNCED_DIRECTORIES: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
    /// When set, `fchmod` to 0600 fails with EPERM. Existing owner-only
    /// journals must not call it.
    static FAIL_FCHMOD: Cell<bool> = const { Cell::new(false) };
    /// Runs once replay has the opened file and before migration. Used to
    /// retarget the caller's symlink mid-recovery.
    static DURING_REPLAY: RefCell<Option<Box<dyn FnMut()>>> = RefCell::new(None);
}

/// Directory descriptor and the absolute path resolved once at open.
#[cfg(unix)]
#[derive(Debug)]
struct JournalLocation {
    directory: File,
    parent: PathBuf,
    name: std::ffi::OsString,
}

impl JournalWriter {
    fn open(path: impl AsRef<Path>) -> Result<Self, JournalError> {
        #[cfg(unix)]
        {
            let location = prepare_journal_location(path.as_ref())?;
            let mut file = open_journal_entry(&location)?;
            file.seek(SeekFrom::End(0))?;
            Ok(Self {
                file,
                location,
                poisoned: false,
                #[cfg(test)]
                faults: AppendFaults::default(),
                #[cfg(test)]
                sync_counts: [0, 0],
            })
        }
        #[cfg(not(unix))]
        {
            if let Some(parent) = path.as_ref().parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            let mut options = OpenOptions::new();
            // Windows append mode does not grant FILE_WRITE_DATA, so that
            // build uses a read/write handle and seeks to EOF before each record.
            options.read(true).write(true).create(true);
            let mut file = options.open(path)?;
            file.seek(SeekFrom::End(0))?;
            Ok(Self {
                file,
                poisoned: false,
                #[cfg(test)]
                faults: AppendFaults::default(),
                #[cfg(test)]
                sync_counts: [0, 0],
            })
        }
    }

    fn len(&self) -> Result<u64, JournalError> {
        Ok(self.file.metadata()?.len())
    }

    fn ensure_regular(&self) -> Result<(), JournalError> {
        if !self.file.metadata()?.is_file() {
            return Err(io::Error::other("journal is not a regular file").into());
        }
        Ok(())
    }

    /// Length used to decide whether recovery has a history.
    ///
    /// The metadata lookup runs first. A test may replace that result with an
    /// injected error, and the caller propagates it with `?` in the same
    /// decision that treats a length of zero as an empty history.
    fn recovery_len(&self) -> Result<u64, JournalError> {
        let looked_up = self.file.metadata().map(|metadata| metadata.len());
        #[cfg(test)]
        if INJECT_METADATA_FAILURE.with(|flag| flag.replace(false)) {
            return Err(io::Error::other("injected metadata failure").into());
        }
        Ok(looked_up?)
    }

    fn append(&mut self, event: &JournalEvent) -> Result<(), JournalError> {
        if self.poisoned {
            return Err(JournalError::Poisoned);
        }
        let encoded = encode_event(event)?;
        let len = checked_record_len(encoded.len())?;
        let boundary = self.len()?;
        let mut record = Vec::with_capacity(MAGIC.len() + 4 + encoded.len());
        // The file uses the same framing as `encode_events`: the version
        // header goes in front of the first record, in the same durable write,
        // so an empty journal stays empty and a failed first append restores 0.
        if boundary == 0 {
            record.extend_from_slice(MAGIC);
        }
        record.extend_from_slice(&len.to_be_bytes());
        record.extend_from_slice(&encoded);
        if let Err(err) = self.write_record(&record) {
            return self.fail_append(boundary, err);
        }
        Ok(())
    }

    fn write_record(&mut self, record: &[u8]) -> Result<(), JournalError> {
        // O_APPEND supplies the offset on Unix. Windows seeks.
        #[cfg(not(unix))]
        self.file.seek(SeekFrom::End(0))?;
        #[cfg(test)]
        if let Some(partial) = self.faults.partial_write.take() {
            let written = partial.min(record.len());
            if written > 0 {
                self.file.write_all(&record[..written])?;
            }
            return Err(io::Error::new(io::ErrorKind::StorageFull, "disk full").into());
        }
        self.file.write_all(record)?;
        self.sync_file(false)
    }

    /// Append sync (`restore == false`) and rollback sync share this path.
    /// Test faults replace the `sync_all` result and count the attempt, so
    /// dropping either call is visible to the tests.
    fn sync_file(&mut self, restore: bool) -> Result<(), JournalError> {
        #[cfg(test)]
        {
            let index = usize::from(restore);
            self.sync_counts[index] += 1;
            let fail = if restore {
                let fail = self.faults.fail_restore_sync;
                if fail {
                    self.faults.fail_restore_sync = false;
                }
                fail
            } else {
                let fail = self.faults.fail_sync;
                if fail {
                    self.faults.fail_sync = false;
                }
                fail
            };
            if fail {
                let message = if restore {
                    "truncate sync failed"
                } else {
                    "sync failed"
                };
                return Err(io::Error::new(io::ErrorKind::StorageFull, message).into());
            }
        }
        #[cfg(not(test))]
        let _ = restore;
        self.file.sync_all()?;
        Ok(())
    }

    /// Drops a failed record. Poisons this writer when the previous boundary
    /// cannot be truncated and synced, so later appends cannot extend a torn tail.
    fn fail_append(&mut self, boundary: u64, err: JournalError) -> Result<(), JournalError> {
        match self.restore_boundary(boundary) {
            Ok(()) => Err(err),
            Err(_) => {
                self.poisoned = true;
                Err(JournalError::IndeterminateAppend)
            }
        }
    }

    fn restore_boundary(&mut self, boundary: u64) -> Result<(), JournalError> {
        #[cfg(test)]
        if self.faults.fail_restore_truncate {
            self.faults.fail_restore_truncate = false;
            return Err(io::Error::other("journal truncate failed").into());
        }
        self.file.set_len(boundary)?;
        self.file.seek(SeekFrom::Start(boundary))?;
        self.sync_file(true)
    }

    fn read_replay(&mut self) -> Result<Vec<JournalEvent>, JournalError> {
        #[cfg(all(test, unix))]
        DURING_REPLAY.with(|hook| {
            if let Some(callback) = hook.borrow_mut().as_mut() {
                callback();
            }
        });
        self.file.seek(SeekFrom::Start(0))?;
        let len = self.recovery_len()?;
        let events = if len == 0 {
            Vec::new()
        } else {
            read_events(&mut self.file)?
        };
        self.file.seek(SeekFrom::End(0))?;
        Ok(events)
    }

    /// Accept this descriptor for later appends.
    ///
    /// On Unix, a group- or other-accessible file is not chmod'd: callers who
    /// opened it earlier would keep reading new records. The path was resolved
    /// once before this file was opened, so a symlink the caller opened stays a
    /// symlink and the replacement is renamed onto the target. The validated
    /// bytes are copied to a new file created with `O_EXCL`, `fchmod`'d to
    /// mode `0600`, fsynced, and renamed over that absolute path. An
    /// already-private journal, including one that grants owner read and write
    /// but is not exactly `0600`, keeps this
    /// opened descriptor and is not `fchmod`'d. A migrated journal appends to
    /// the new file's descriptor. The original file receives nothing further.
    ///
    /// Appends are not accepted until the parent of every directory this call
    /// created, and then the journal directory, have been synced. If the
    /// parent sync of a directory this call just created fails, that directory
    /// is removed so the next open creates it and syncs its parent again.
    fn seal_private(&mut self) -> Result<(), JournalError> {
        #[cfg(unix)]
        {
            self.migrate_if_shared()?;
            sync_directory_fd(&self.location.directory, &self.location.parent)?;
        }
        Ok(())
    }

    #[cfg(unix)]
    fn migrate_if_shared(&mut self) -> Result<(), JournalError> {
        use std::os::unix::fs::PermissionsExt;
        if self.file.metadata()?.permissions().mode() & 0o077 == 0 {
            return Ok(());
        }
        let tmp_name = migration_name(&self.location.name);
        let tmp_path = self.location.parent.join(&tmp_name);
        let final_path = self.location.parent.join(&self.location.name);
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true).append(true);
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut fresh = match options.open(&tmp_path) {
            Ok(file) => file,
            Err(err) => return Err(err.into()),
        };
        // `OpenOptions` mode is filtered by umask. `fchmod` is not, so the
        // replacement is 0600 even when umask would leave it unwritable.
        if let Err(err) = set_mode_0600(&fresh) {
            drop(fresh);
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        if let Err(err) = copy_validated_journal(&mut self.file, &mut fresh) {
            drop(fresh);
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        fresh.seek(SeekFrom::End(0))?;
        if fresh.metadata()?.permissions().mode() & 0o777 != 0o600 {
            drop(fresh);
            let _ = fs::remove_file(&tmp_path);
            return Err(io::Error::other("replacement journal is not mode 0600").into());
        }
        if let Err(err) = fs::rename(&tmp_path, &final_path) {
            drop(fresh);
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }
        self.file = fresh;
        Ok(())
    }

    #[cfg(test)]
    fn read_all(path: &Path) -> Result<Vec<JournalEvent>, JournalError> {
        let mut file = File::open(path)?;
        if file.metadata()?.len() == 0 {
            return Ok(Vec::new());
        }
        read_events(&mut file)
    }
}

#[cfg(unix)]
fn parent_directory(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Resolve `path` once, after creating any missing parent.
///
/// This is Unix only. A relative path is joined to the working directory
/// before any lookup. An existing file is canonicalized. A symlink is read
/// once and resolved against the directory that contains it. A path or symlink
/// target ending in `/` or `/.` is rejected before that path's missing parents
/// are created. A missing file is then created, and the link stays a link.
/// The 41st link is an error.
/// The result is absolute. Opening, migration, rename, and the journal
/// directory sync all use it.
#[cfg(unix)]
fn resolve_journal_path(path: &Path) -> Result<PathBuf, JournalError> {
    let anchored = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    resolve_anchored(anchored, 0)
}

#[cfg(unix)]
fn has_directory_suffix(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    bytes.ends_with(b"/") || bytes.ends_with(b"/.")
}

#[cfg(unix)]
fn resolve_anchored(path: PathBuf, depth: u32) -> Result<PathBuf, JournalError> {
    let name = path
        .file_name()
        .filter(|name| *name != "." && *name != "..")
        .ok_or_else(|| JournalError::Io(io::Error::other("journal path has no file name")))?;
    // Path components elide these suffixes, but they require a directory.
    if has_directory_suffix(&path) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "journal path names a directory",
        )
        .into());
    }
    let parent = parent_directory(&path);
    ensure_directory_chain(parent)?;
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            if depth >= 40 {
                return Err(
                    io::Error::other("journal symlink cycle or chain exceeds 40 links").into(),
                );
            }
            let linked = fs::read_link(&path)?;
            if has_directory_suffix(&linked) {
                return Err(io::Error::other("journal symlink names a directory").into());
            }
            let next = if linked.is_absolute() {
                linked
            } else {
                parent.join(linked)
            };
            if next == path {
                return Err(
                    io::Error::other("journal symlink cycle or chain exceeds 40 links").into(),
                );
            }
            resolve_anchored(next, depth + 1)
        }
        Ok(_) => fs::canonicalize(&path).map_err(JournalError::from),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            Ok(fs::canonicalize(parent)?.join(name))
        }
        Err(err) => Err(err.into()),
    }
}

#[cfg(unix)]
fn prepare_journal_location(path: &Path) -> Result<JournalLocation, JournalError> {
    let entry = resolve_journal_path(path)?;
    let name = entry
        .file_name()
        .ok_or_else(|| JournalError::Io(io::Error::other("journal path has no file name")))?;
    let parent = entry
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| JournalError::Io(io::Error::other("journal path has no file name")))?;
    let directory = File::open(parent)?;
    Ok(JournalLocation {
        directory,
        parent: parent.to_path_buf(),
        name: name.to_os_string(),
    })
}

/// Create missing parents of `directory`. `metadata` follows symlinks, so a
/// parent that is a symlink to a directory is a directory. After each
/// directory this call creates, its parent is synced. If that sync fails, the
/// new directory is removed and the error is returned.
#[cfg(unix)]
fn ensure_directory_chain(directory: &Path) -> Result<(), JournalError> {
    let mut missing = Vec::new();
    let mut cursor = directory.to_path_buf();
    loop {
        match fs::metadata(&cursor) {
            Ok(meta) if meta.is_dir() => break,
            Ok(_) => {
                return Err(io::Error::other("journal parent is not a directory").into());
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let parent = parent_directory(&cursor).to_path_buf();
                if parent == cursor {
                    return Err(err.into());
                }
                missing.push(cursor);
                cursor = parent;
            }
            Err(err) => return Err(err.into()),
        }
    }
    missing.reverse();
    for dir in &missing {
        let created = match fs::create_dir(dir) {
            Ok(()) => true,
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => false,
            Err(err) => return Err(err.into()),
        };
        if let Err(err) = sync_directory(parent_directory(dir)) {
            if created {
                let _ = fs::remove_dir(dir);
            }
            return Err(err);
        }
    }
    Ok(())
}

#[cfg(unix)]
fn open_journal_entry(location: &JournalLocation) -> Result<File, JournalError> {
    let path = location.parent.join(&location.name);
    let mut creating = OpenOptions::new();
    creating
        .read(true)
        .write(true)
        .create_new(true)
        .append(true);
    std::os::unix::fs::OpenOptionsExt::mode(&mut creating, 0o600);
    match creating.open(&path) {
        Ok(file) => {
            // `OpenOptions` mode is filtered by umask. A newly created journal
            // is exactly 0600. An existing owner-only file is not changed.
            if let Err(err) = set_mode_0600(&file) {
                drop(file);
                let _ = fs::remove_file(&path);
                return Err(err);
            }
            if let Err(err) = file.sync_all() {
                drop(file);
                let _ = fs::remove_file(&path);
                return Err(err.into());
            }
            Ok(file)
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            let mut existing = OpenOptions::new();
            existing.read(true).write(true).append(true);
            existing.open(&path).map_err(JournalError::from)
        }
        Err(err) => Err(err.into()),
    }
}

#[cfg(unix)]
fn set_mode_0600(file: &File) -> Result<(), JournalError> {
    use std::os::unix::fs::PermissionsExt;
    #[cfg(test)]
    if FAIL_FCHMOD.with(Cell::get) {
        return Err(io::Error::from_raw_os_error(1).into());
    }
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    let mode = file.metadata()?.permissions().mode();
    if mode & 0o777 != 0o600 {
        return Err(io::Error::other("journal mode is not 0600").into());
    }
    Ok(())
}

/// Sync a directory the open created. The attempt is counted before `fsync`,
/// so a failed sync is visible to the retry.
#[cfg(unix)]
fn sync_directory(path: &Path) -> Result<(), JournalError> {
    let directory = File::open(path)?;
    sync_directory_fd(&directory, path)
}

#[cfg(unix)]
fn sync_directory_fd(directory: &File, label: &Path) -> Result<(), JournalError> {
    #[cfg(test)]
    {
        DIRECTORY_SYNC_ATTEMPTS.with(|count| count.set(count.get() + 1));
        SYNCED_DIRECTORIES.with(|paths| paths.borrow_mut().push(label.to_path_buf()));
        if DIRECTORY_SYNC_FAILURES.with(|count| {
            let left = count.get();
            if left == 0 {
                false
            } else {
                count.set(left - 1);
                true
            }
        }) {
            return Err(io::Error::other("injected directory sync failure").into());
        }
    }
    #[cfg(not(test))]
    let _ = label;
    directory.sync_all()?;
    Ok(())
}

#[cfg(unix)]
fn migration_name(file_name: &std::ffi::OsStr) -> std::ffi::OsString {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let mut name = std::ffi::OsString::from(".");
    name.push(file_name);
    name.push(format!(".{}.{n}", std::process::id()));
    name
}

#[cfg(unix)]
fn copy_validated_journal(source: &mut File, destination: &mut File) -> Result<(), JournalError> {
    source.seek(SeekFrom::Start(0))?;
    let mut original = Vec::new();
    source.read_to_end(&mut original)?;
    if !original.is_empty() {
        destination.write_all(&original)?;
    }
    destination.sync_all()?;
    destination.seek(SeekFrom::Start(0))?;
    let mut copied = Vec::new();
    destination.read_to_end(&mut copied)?;
    if copied != original {
        return Err(io::Error::other("migrated journal bytes did not match").into());
    }
    if !original.is_empty() {
        let mut cursor = io::Cursor::new(copied);
        let _ = read_events(&mut cursor)?;
    }
    Ok(())
}

fn read_events(file: &mut impl Read) -> Result<Vec<JournalEvent>, JournalError> {
    // A torn header is a torn first append (UnexpectedEof, like a torn
    // record); any other header is not this format.
    let mut header = [0_u8; 4];
    file.read_exact(&mut header)?;
    if &header != MAGIC {
        return Err(JournalError::InvalidFormat);
    }
    let mut events = Vec::new();
    loop {
        let mut len_buf = [0_u8; 4];
        // EOF is valid only before a new record starts. A partial length
        // prefix must not be accepted and later appended to as a clean journal.
        match file.read_exact(&mut len_buf[..1]) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(err) => return Err(err.into()),
        }
        file.read_exact(&mut len_buf[1..])?;
        let len = checked_record_len(u32::from_be_bytes(len_buf) as usize)? as usize;
        let mut payload = vec![0_u8; len];
        file.read_exact(&mut payload)?;
        events.push(decode_event(&payload)?);
    }
    Ok(events)
}

fn checked_record_len(len: usize) -> Result<u32, JournalError> {
    let len = u32::try_from(len).map_err(|_| JournalError::InvalidFormat)?;
    if len as usize > MAX_RECORD_LEN {
        return Err(JournalError::InvalidFormat);
    }
    Ok(len)
}

pub fn encode_events(events: &[JournalEvent]) -> Result<Vec<u8>, JournalError> {
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    for event in events {
        let encoded = encode_event(event)?;
        let len = checked_record_len(encoded.len())?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&encoded);
    }
    Ok(out)
}

pub fn decode_events(bytes: &[u8]) -> Result<Vec<JournalEvent>, JournalError> {
    // A journal file gets its header with its first record, so a freshly
    // opened journal is zero bytes. Recovery treats that as empty history;
    // the codec must agree.
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.len() < MAGIC.len() || &bytes[..MAGIC.len()] != MAGIC {
        return Err(JournalError::InvalidFormat);
    }
    let mut cursor = &bytes[MAGIC.len()..];
    let mut events = Vec::new();
    while !cursor.is_empty() {
        if cursor.len() < 4 {
            return Err(JournalError::InvalidFormat);
        }
        let (len_bytes, rest) = cursor.split_at(4);
        let len = checked_record_len(u32::from_be_bytes(len_bytes.try_into().unwrap()) as usize)?
            as usize;
        cursor = rest;
        if cursor.len() < len {
            return Err(JournalError::InvalidFormat);
        }
        let (payload, rest) = cursor.split_at(len);
        events.push(decode_event(payload)?);
        cursor = rest;
    }
    Ok(events)
}

/// Applies events in order to the supplied control plane and permit map.
///
/// If replay fails, successfully applied earlier events are not rolled back.
pub fn replay_events(
    core: &mut ControlPlane,
    permits: &mut PermitMap,
    events: &[JournalEvent],
) -> Result<(), JournalError> {
    for event in events {
        match event {
            JournalEvent::CreateSession(scope) => {
                core.create_session(scope.clone())
                    .map_err(JournalError::Replay)?;
            }
            JournalEvent::Submit(request) => {
                core.submit(request.clone()).map_err(JournalError::Replay)?;
            }
            JournalEvent::Approve { request, approver } => {
                core.approve(request, approver.clone())
                    .map_err(JournalError::Replay)?;
            }
            JournalEvent::Begin(request) => {
                let permit = core.begin(request).map_err(JournalError::Replay)?;
                permits.insert((request.scope().clone(), request.id().clone()), permit);
            }
            JournalEvent::Finish { request, outcome } => {
                let key = (request.scope().clone(), request.id().clone());
                let permit = match permits.get(&key) {
                    Some(permit) if permit.request() == request => permit.clone(),
                    _ => return Err(JournalError::InvalidFormat),
                };
                permits.remove(&key);
                if let Err(err) = core.finish(&permit, *outcome) {
                    permits.insert(key, permit);
                    return Err(JournalError::Replay(err));
                }
            }
            JournalEvent::CancelRequest { scope, id } => {
                core.cancel_request(scope, id)
                    .map_err(JournalError::Replay)?;
                permits.remove(&(scope.clone(), id.clone()));
            }
            JournalEvent::RevokeApproval { scope, id } => {
                core.revoke_approval(scope, id)
                    .map_err(JournalError::Replay)?;
                permits.remove(&(scope.clone(), id.clone()));
            }
            JournalEvent::CancelSession(scope) => {
                core.cancel_session(scope).map_err(JournalError::Replay)?;
                permits.retain(|(permit_scope, _), _| permit_scope != scope);
            }
        }
    }
    Ok(())
}

fn encode_event(event: &JournalEvent) -> Result<Vec<u8>, JournalError> {
    let mut out = Vec::new();
    match event {
        JournalEvent::CreateSession(scope) => {
            out.push(1);
            write_scope(&mut out, scope)?;
        }
        JournalEvent::Submit(request) => {
            out.push(2);
            write_request(&mut out, request)?;
        }
        JournalEvent::Approve { request, approver } => {
            out.push(3);
            write_request(&mut out, request)?;
            write_approver(&mut out, approver)?;
        }
        JournalEvent::Begin(request) => {
            out.push(4);
            write_request(&mut out, request)?;
        }
        JournalEvent::Finish { request, outcome } => {
            out.push(5);
            write_request(&mut out, request)?;
            out.push(match outcome {
                Outcome::Succeeded => 0,
                Outcome::Failed => 1,
                Outcome::Unknown => 2,
            });
        }
        JournalEvent::CancelRequest { scope, id } => {
            out.push(6);
            write_scope(&mut out, scope)?;
            write_identifier(&mut out, id.as_str())?;
        }
        JournalEvent::RevokeApproval { scope, id } => {
            out.push(7);
            write_scope(&mut out, scope)?;
            write_identifier(&mut out, id.as_str())?;
        }
        JournalEvent::CancelSession(scope) => {
            out.push(8);
            write_scope(&mut out, scope)?;
        }
    }
    Ok(out)
}

fn decode_event(bytes: &[u8]) -> Result<JournalEvent, JournalError> {
    let Some((tag, rest)) = bytes.split_first() else {
        return Err(JournalError::InvalidFormat);
    };
    let cursor = rest;
    match *tag {
        1 => {
            let (scope, remaining) = read_scope(cursor)?;
            if !remaining.is_empty() {
                return Err(JournalError::InvalidFormat);
            }
            Ok(JournalEvent::CreateSession(scope))
        }
        2 => {
            let (request, remaining) = read_request(cursor)?;
            if !remaining.is_empty() {
                return Err(JournalError::InvalidFormat);
            }
            Ok(JournalEvent::Submit(request))
        }
        3 => {
            let (request, rest) = read_request(cursor)?;
            let (approver, remaining) = read_approver(rest)?;
            if !remaining.is_empty() {
                return Err(JournalError::InvalidFormat);
            }
            Ok(JournalEvent::Approve { request, approver })
        }
        4 => {
            let (request, remaining) = read_request(cursor)?;
            if !remaining.is_empty() {
                return Err(JournalError::InvalidFormat);
            }
            Ok(JournalEvent::Begin(request))
        }
        5 => {
            let (request, rest) = read_request(cursor)?;
            let Some((outcome_tag, remaining)) = rest.split_first() else {
                return Err(JournalError::InvalidFormat);
            };
            if !remaining.is_empty() {
                return Err(JournalError::InvalidFormat);
            }
            let outcome = match *outcome_tag {
                0 => Outcome::Succeeded,
                1 => Outcome::Failed,
                2 => Outcome::Unknown,
                _ => return Err(JournalError::InvalidFormat),
            };
            Ok(JournalEvent::Finish { request, outcome })
        }
        6 => {
            let (scope, rest) = read_scope(cursor)?;
            let (id, remaining) = read_string(rest)?;
            if !remaining.is_empty() {
                return Err(JournalError::InvalidFormat);
            }
            Ok(JournalEvent::CancelRequest {
                scope,
                id: RequestId::new(id).map_err(|_| JournalError::InvalidFormat)?,
            })
        }
        7 => {
            let (scope, rest) = read_scope(cursor)?;
            let (id, remaining) = read_string(rest)?;
            if !remaining.is_empty() {
                return Err(JournalError::InvalidFormat);
            }
            Ok(JournalEvent::RevokeApproval {
                scope,
                id: RequestId::new(id).map_err(|_| JournalError::InvalidFormat)?,
            })
        }
        8 => {
            let (scope, remaining) = read_scope(cursor)?;
            if !remaining.is_empty() {
                return Err(JournalError::InvalidFormat);
            }
            Ok(JournalEvent::CancelSession(scope))
        }
        _ => Err(JournalError::InvalidFormat),
    }
}

fn write_scope(out: &mut Vec<u8>, scope: &SessionScope) -> Result<(), JournalError> {
    write_identifier(out, scope.tenant().as_str())?;
    write_identifier(out, scope.session().as_str())?;
    Ok(())
}

fn read_scope(bytes: &[u8]) -> Result<(SessionScope, &[u8]), JournalError> {
    let (tenant, rest) = read_string(bytes)?;
    let (session, remaining) = read_string(rest)?;
    let scope = SessionScope::new(
        TenantId::new(tenant).map_err(|_| JournalError::InvalidFormat)?,
        SessionId::new(session).map_err(|_| JournalError::InvalidFormat)?,
    );
    Ok((scope, remaining))
}

fn write_request(out: &mut Vec<u8>, request: &ToolRequest) -> Result<(), JournalError> {
    write_scope(out, request.scope())?;
    write_identifier(out, request.id().as_str())?;
    write_identity(out, request.identity())?;
    write_identifier(out, request.tool())?;
    write_identifier(out, request.target())?;
    write_bytes(out, request.arguments())?;
    out.push(match request.effect() {
        EffectKind::ReadOnly => 0,
        EffectKind::ExternalWrite => 1,
    });
    Ok(())
}

fn read_request(bytes: &[u8]) -> Result<(ToolRequest, &[u8]), JournalError> {
    let (scope, rest) = read_scope(bytes)?;
    let (id, rest) = read_string(rest)?;
    let (identity, rest) = read_identity(rest)?;
    let (tool, rest) = read_string(rest)?;
    let (target, rest) = read_string(rest)?;
    let (arguments, rest) = read_bytes(rest)?;
    let Some((effect_tag, remaining)) = rest.split_first() else {
        return Err(JournalError::InvalidFormat);
    };
    let effect = match *effect_tag {
        0 => EffectKind::ReadOnly,
        1 => EffectKind::ExternalWrite,
        _ => return Err(JournalError::InvalidFormat),
    };
    let request = ToolRequest::new(
        scope,
        RequestId::new(id).map_err(|_| JournalError::InvalidFormat)?,
        identity,
        tool,
        target,
        arguments,
        effect,
    )
    .map_err(|_| JournalError::InvalidFormat)?;
    Ok((request, remaining))
}

fn write_approver(out: &mut Vec<u8>, approver: &Approver) -> Result<(), JournalError> {
    write_scope(out, approver.scope())?;
    write_identifier(out, approver.principal().as_str())?;
    Ok(())
}

fn read_approver(bytes: &[u8]) -> Result<(Approver, &[u8]), JournalError> {
    let (scope, rest) = read_scope(bytes)?;
    let (principal, remaining) = read_string(rest)?;
    Ok((
        Approver::new(
            scope,
            PrincipalId::new(principal).map_err(|_| JournalError::InvalidFormat)?,
        ),
        remaining,
    ))
}

fn write_identity(out: &mut Vec<u8>, identity: &Identity) -> Result<(), JournalError> {
    match identity {
        Identity::OnBehalfOf { subject } => {
            out.push(0);
            write_identifier(out, subject.as_str())?;
        }
        Identity::Machine { service } => {
            out.push(1);
            write_identifier(out, service.as_str())?;
        }
    }
    Ok(())
}

fn read_identity(bytes: &[u8]) -> Result<(Identity, &[u8]), JournalError> {
    let Some((tag, rest)) = bytes.split_first() else {
        return Err(JournalError::InvalidFormat);
    };
    let (principal, remaining) = read_string(rest)?;
    let principal = PrincipalId::new(principal).map_err(|_| JournalError::InvalidFormat)?;
    let identity = match *tag {
        0 => Identity::OnBehalfOf { subject: principal },
        1 => Identity::Machine { service: principal },
        _ => return Err(JournalError::InvalidFormat),
    };
    Ok((identity, remaining))
}

fn write_identifier(out: &mut Vec<u8>, value: &str) -> Result<(), JournalError> {
    let bytes = value.as_bytes();
    let len = u16::try_from(bytes.len()).map_err(|_| JournalError::InvalidFormat)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn write_bytes(out: &mut Vec<u8>, value: &[u8]) -> Result<(), JournalError> {
    let len = u32::try_from(value.len()).map_err(|_| JournalError::InvalidFormat)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value);
    Ok(())
}

fn read_string(bytes: &[u8]) -> Result<(String, &[u8]), JournalError> {
    if bytes.len() < 2 {
        return Err(JournalError::InvalidFormat);
    }
    let len = u16::from_be_bytes(bytes[..2].try_into().unwrap()) as usize;
    if len > bytes.len() - 2 {
        return Err(JournalError::InvalidFormat);
    }
    let (value, rest) = bytes[2..].split_at(len);
    let value = std::str::from_utf8(value)
        .map_err(|_| JournalError::InvalidFormat)?
        .to_string();
    Ok((value, rest))
}

fn read_bytes(bytes: &[u8]) -> Result<(Vec<u8>, &[u8]), JournalError> {
    if bytes.len() < 4 {
        return Err(JournalError::InvalidFormat);
    }
    let len = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
    // Compare against what remains rather than `4 + len`, which overflows
    // for a u32::MAX length on 32-bit targets.
    if len > bytes.len() - 4 {
        return Err(JournalError::InvalidFormat);
    }
    let (value, rest) = bytes[4..].split_at(len);
    Ok((value.to_vec(), rest))
}

#[cfg(test)]
mod tests {
    #[test]
    fn inner_lengths_beyond_the_record_are_rejected_without_arithmetic_overflow() {
        use super::{JournalError, read_bytes, read_string};
        let mut record = u32::MAX.to_be_bytes().to_vec();
        record.extend_from_slice(b"short");
        assert!(matches!(
            read_bytes(&record),
            Err(JournalError::InvalidFormat)
        ));
        assert!(matches!(
            read_string(&[0xff, 0xff, b'x']),
            Err(JournalError::InvalidFormat)
        ));
        let (value, rest) = read_bytes(&[0, 0, 0, 2, b'o', b'k', b'!']).unwrap();
        assert_eq!(
            (value.as_slice(), rest),
            (b"ok".as_slice(), b"!".as_slice())
        );
    }
    use super::{JournalError, JournalEvent, JournalWriter, JournaledControlPlane};
    use crate::{
        Approver, EffectKind, Error, Identity, Outcome, PrincipalId, RequestId, RequestState,
        SessionId, SessionScope, TenantId, ToolRequest,
    };

    fn temp_path(name: &str) -> std::path::PathBuf {
        let path =
            std::env::temp_dir().join(format!("openquick-journal-{name}-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        path
    }

    #[cfg(unix)]
    fn unique_dir(name: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "openquick-journal-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&path).unwrap();
        path
    }

    fn scope(tenant: &str, session: &str) -> SessionScope {
        SessionScope::new(
            TenantId::new(tenant).unwrap(),
            SessionId::new(session).unwrap(),
        )
    }

    fn request(scope: SessionScope, id: &str) -> ToolRequest {
        ToolRequest::new(
            scope,
            RequestId::new(id).unwrap(),
            Identity::OnBehalfOf {
                subject: PrincipalId::new("user-1").unwrap(),
            },
            "send_message",
            "channel-1",
            br#"{"message":"hello"}"#.to_vec(),
            EffectKind::ExternalWrite,
        )
        .unwrap()
    }

    fn storage_full(err: &JournalError) -> bool {
        matches!(err, JournalError::Io(io) if io.kind() == std::io::ErrorKind::StorageFull)
    }

    fn file_len(path: &std::path::Path) -> u64 {
        std::fs::metadata(path)
            .map(|metadata| metadata.len())
            .unwrap_or(0)
    }

    #[test]
    fn failed_append_keeps_memory_and_journal_on_the_previous_boundary() {
        let path = temp_path("append-rollback");
        let mut plane = JournaledControlPlane::open(&path).unwrap();
        let kept = scope("tenant-1", "session-kept");
        let failed = scope("tenant-1", "session-failed");
        plane.create_session(kept.clone()).unwrap();
        let boundary = file_len(&path);
        assert!(boundary > 0);

        plane.journal.faults.partial_write = Some(1);
        let err = plane.create_session(failed.clone()).unwrap_err();
        assert!(storage_full(&err), "{err}");
        assert!(matches!(
            plane.session_cancelled(&failed),
            Err(Error::UnknownSession)
        ));
        assert!(!plane.session_cancelled(&kept).unwrap());
        assert_eq!(file_len(&path), boundary, "partial append left a torn tail");
        assert!(!plane.poisoned);

        plane.create_session(failed.clone()).unwrap();
        let events = JournalWriter::read_all(&path).unwrap();
        assert_eq!(
            events,
            vec![
                JournalEvent::CreateSession(kept.clone()),
                JournalEvent::CreateSession(failed.clone()),
            ]
        );
        drop(plane);
        let (recovered, events) = JournaledControlPlane::recover(&path).unwrap();
        assert_eq!(events.len(), 2);
        assert!(!recovered.session_cancelled(&kept).unwrap());
        assert!(!recovered.session_cancelled(&failed).unwrap());
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn unsynced_append_is_not_published() {
        let path = temp_path("sync-rollback");
        let mut plane = JournaledControlPlane::open(&path).unwrap();
        let kept = scope("tenant-1", "session-kept");
        let failed = scope("tenant-1", "session-unsynced");
        plane.create_session(kept.clone()).unwrap();
        let boundary = file_len(&path);
        assert_eq!(
            plane.journal.sync_counts[0], 1,
            "append sync was not invoked"
        );

        let append_syncs = plane.journal.sync_counts[0];
        plane.journal.faults.fail_sync = true;
        let err = plane.create_session(failed.clone()).unwrap_err();
        assert!(
            plane.journal.sync_counts[0] > append_syncs,
            "failed append did not invoke sync"
        );
        assert!(storage_full(&err), "{err}");
        assert!(matches!(
            plane.session_cancelled(&failed),
            Err(Error::UnknownSession)
        ));
        assert_eq!(file_len(&path), boundary);
        assert!(!plane.poisoned);

        plane.create_session(failed.clone()).unwrap();
        assert!(!plane.session_cancelled(&failed).unwrap());
        assert_eq!(JournalWriter::read_all(&path).unwrap().len(), 2);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn unrestorable_boundary_poisons_later_mutations() {
        let path = temp_path("poison-truncate");
        let mut plane = JournaledControlPlane::open(&path).unwrap();
        let kept = scope("tenant-1", "session-kept");
        let failed = scope("tenant-1", "session-poison");
        plane.create_session(kept.clone()).unwrap();
        let boundary = file_len(&path);

        plane.journal.faults.partial_write = Some(1);
        plane.journal.faults.fail_restore_truncate = true;
        assert!(matches!(
            plane.create_session(failed.clone()),
            Err(JournalError::IndeterminateAppend)
        ));
        assert!(plane.poisoned);
        assert!(matches!(
            plane.session_cancelled(&failed),
            Err(Error::UnknownSession)
        ));
        assert!(!plane.session_cancelled(&kept).unwrap());
        let torn = file_len(&path);
        assert!(
            torn > boundary,
            "torn tail should remain when truncate fails"
        );

        assert!(matches!(
            plane.create_session(scope("tenant-1", "session-later")),
            Err(JournalError::Poisoned)
        ));
        assert_eq!(file_len(&path), torn, "poisoned journal must not append");
        drop(plane);
        assert!(matches!(
            JournaledControlPlane::recover(&path),
            Err(JournalError::Io(ref err)) if err.kind() == std::io::ErrorKind::UnexpectedEof
        ));
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn unsynced_truncate_poisons_even_if_the_length_was_restored() {
        let path = temp_path("poison-sync");
        let mut plane = JournaledControlPlane::open(&path).unwrap();
        let failed = scope("tenant-1", "session-poison-sync");
        let rollback_syncs = plane.journal.sync_counts[1];
        plane.journal.faults.fail_sync = true;
        plane.journal.faults.fail_restore_sync = true;
        assert!(matches!(
            plane.create_session(failed.clone()),
            Err(JournalError::IndeterminateAppend)
        ));
        assert!(
            plane.journal.sync_counts[1] > rollback_syncs,
            "rollback sync was not invoked"
        );
        assert!(matches!(
            plane.session_cancelled(&failed),
            Err(Error::UnknownSession)
        ));
        assert_eq!(file_len(&path), 0);
        assert!(matches!(
            plane.create_session(failed),
            Err(JournalError::Poisoned)
        ));
        assert_eq!(file_len(&path), 0);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn indeterminate_finish_may_replay_but_later_poisoned_calls_never_append() {
        let path = temp_path("indeterminate-finish");
        let mut plane = JournaledControlPlane::open(&path).unwrap();
        let request = request(scope("tenant-1", "session-1"), "request-1");
        plane.create_session(request.scope().clone()).unwrap();
        plane.submit(request.clone()).unwrap();
        plane
            .approve(
                &request,
                Approver::new(
                    request.scope().clone(),
                    PrincipalId::new("reviewer-1").unwrap(),
                ),
            )
            .unwrap();
        let permit = plane.begin(&request).unwrap();
        let executing_length = file_len(&path);

        plane.journal.faults.fail_sync = true;
        plane.journal.faults.fail_restore_truncate = true;
        assert!(matches!(
            plane.finish(&permit, Outcome::Succeeded),
            Err(JournalError::IndeterminateAppend)
        ));
        assert_eq!(
            plane.state(request.scope(), request.id()).unwrap(),
            RequestState::Executing
        );
        assert_eq!(plane.outstanding_permits().len(), 1);
        let unclear_length = file_len(&path);
        assert!(unclear_length > executing_length);
        assert!(matches!(
            plane.finish(&permit, Outcome::Succeeded),
            Err(JournalError::Poisoned)
        ));
        assert_eq!(file_len(&path), unclear_length);

        drop(plane);
        let (recovered, _) = JournaledControlPlane::recover(&path).unwrap();
        assert_eq!(
            recovered.state(request.scope(), request.id()).unwrap(),
            RequestState::Succeeded
        );
        assert!(recovered.outstanding_permits().is_empty());
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn rejected_mutation_does_not_append() {
        let path = temp_path("reject-no-append");
        let mut plane = JournaledControlPlane::open(&path).unwrap();
        let session = scope("tenant-1", "session-1");
        plane.create_session(session.clone()).unwrap();
        let boundary = file_len(&path);
        assert!(matches!(
            plane.create_session(session),
            Err(JournalError::Replay(Error::SessionExists))
        ));
        assert_eq!(file_len(&path), boundary);
        plane
            .create_session(scope("tenant-1", "session-2"))
            .unwrap();
        assert_eq!(JournalWriter::read_all(&path).unwrap().len(), 2);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn failed_begin_and_finish_do_not_change_permits_or_the_journal() {
        let path = temp_path("permit-rollback");
        let mut plane = JournaledControlPlane::open(&path).unwrap();
        let request = request(scope("tenant-1", "session-1"), "request-1");
        plane.create_session(request.scope().clone()).unwrap();
        plane.submit(request.clone()).unwrap();
        plane
            .approve(
                &request,
                Approver::new(
                    request.scope().clone(),
                    PrincipalId::new("reviewer-1").unwrap(),
                ),
            )
            .unwrap();
        let boundary = file_len(&path);

        plane.journal.faults.partial_write = Some(1);
        assert!(storage_full(&plane.begin(&request).unwrap_err()));
        assert!(plane.outstanding_permits().is_empty());
        assert_eq!(
            plane.state(request.scope(), request.id()).unwrap(),
            RequestState::Approved
        );
        assert_eq!(file_len(&path), boundary);

        let permit = plane.begin(&request).unwrap();
        assert_eq!(plane.outstanding_permits().len(), 1);
        let executing = file_len(&path);
        plane.journal.faults.partial_write = Some(1);
        assert!(storage_full(
            &plane.finish(&permit, Outcome::Succeeded).unwrap_err()
        ));
        assert_eq!(plane.outstanding_permits().len(), 1);
        assert_eq!(
            plane.state(request.scope(), request.id()).unwrap(),
            RequestState::Executing
        );
        assert_eq!(file_len(&path), executing);

        plane.finish(&permit, Outcome::Succeeded).unwrap();
        assert!(plane.outstanding_permits().is_empty());
        drop(plane);
        let (recovered, _) = JournaledControlPlane::recover(&path).unwrap();
        assert_eq!(
            recovered.state(request.scope(), request.id()).unwrap(),
            RequestState::Succeeded
        );
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn metadata_failure_during_recovery_keeps_history() {
        let path = temp_path("metadata-failure");
        let session = scope("tenant-1", "session-1");
        {
            let mut plane = JournaledControlPlane::open(&path).unwrap();
            plane.create_session(session.clone()).unwrap();
        }
        let before = std::fs::read(&path).unwrap();
        super::INJECT_METADATA_FAILURE.with(|flag| flag.set(true));
        let err = JournaledControlPlane::recover(&path).unwrap_err();
        assert!(matches!(err, JournalError::Io(_)), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let (mut plane, events) = JournaledControlPlane::recover(&path).unwrap();
        assert_eq!(events, vec![JournalEvent::CreateSession(session.clone())]);
        assert!(matches!(
            plane.create_session(session),
            Err(JournalError::Replay(Error::SessionExists))
        ));
        std::fs::remove_file(&path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn directory_sync_failure_is_retried_before_append() {
        use std::os::unix::fs::PermissionsExt;
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                super::DIRECTORY_SYNC_FAILURES.with(|count| count.set(0));
                super::DIRECTORY_SYNC_ATTEMPTS.with(|count| count.set(0));
            }
        }
        let _reset = Reset;
        super::DIRECTORY_SYNC_FAILURES.with(|count| count.set(0));
        super::DIRECTORY_SYNC_ATTEMPTS.with(|count| count.set(0));

        let path = temp_path("dir-sync");
        let first = scope("tenant-1", "session-1");
        {
            let mut plane = JournaledControlPlane::open(&path).unwrap();
            plane.create_session(first.clone()).unwrap();
        }
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o644);
        std::fs::set_permissions(&path, perms).unwrap();
        let before = std::fs::read(&path).unwrap();

        super::DIRECTORY_SYNC_FAILURES.with(|count| count.set(1));
        super::DIRECTORY_SYNC_ATTEMPTS.with(|count| count.set(0));
        let err = JournaledControlPlane::recover(&path).unwrap_err();
        match err {
            JournalError::Io(err) => {
                assert_eq!(err.to_string(), "injected directory sync failure", "{err}");
            }
            other => panic!("expected injected directory sync failure, got {other}"),
        }
        assert_eq!(
            super::DIRECTORY_SYNC_ATTEMPTS.with(|count| count.get()),
            1,
            "the failed recovery did not reach the directory sync"
        );
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);

        let (mut plane, events) = JournaledControlPlane::recover(&path).unwrap();
        assert_eq!(
            super::DIRECTORY_SYNC_ATTEMPTS.with(|count| count.get()),
            2,
            "retry acknowledged recovery without syncing the directory again"
        );
        assert_eq!(events, vec![JournalEvent::CreateSession(first.clone())]);
        let second = scope("tenant-1", "session-2");
        plane.create_session(second.clone()).unwrap();
        drop(plane);
        let (_, events) = JournaledControlPlane::recover(&path).unwrap();
        assert_eq!(
            events,
            vec![
                JournalEvent::CreateSession(first),
                JournalEvent::CreateSession(second),
            ]
        );
        std::fs::remove_file(&path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn owner_only_journal_is_recovered_when_fchmod_is_denied() {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                super::FAIL_FCHMOD.with(|flag| flag.set(false));
            }
        }
        let _reset = Reset;
        super::FAIL_FCHMOD.with(|flag| flag.set(false));
        let path = temp_path("owner-only-fchmod");
        let first = scope("tenant-a", "session-fchmod");
        {
            let mut plane = JournaledControlPlane::open(&path).unwrap();
            plane.create_session(first.clone()).unwrap();
        }
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(0o700);
        std::fs::set_permissions(&path, perms).unwrap();
        super::FAIL_FCHMOD.with(|flag| flag.set(true));
        let (mut plane, events) = JournaledControlPlane::recover(&path).unwrap();
        assert_eq!(events, vec![JournalEvent::CreateSession(first.clone())]);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let second = scope("tenant-a", "session-fchmod-2");
        plane.create_session(second.clone()).unwrap();
        drop(plane);
        let (_, events) = JournaledControlPlane::recover(&path).unwrap();
        assert_eq!(
            events,
            vec![
                JournalEvent::CreateSession(first),
                JournalEvent::CreateSession(second),
            ]
        );
        std::fs::remove_file(&path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn symlink_retargeted_during_replay_does_not_replace_the_new_target() {
        struct Clear;
        impl Drop for Clear {
            fn drop(&mut self) {
                super::DURING_REPLAY.with(|hook| *hook.borrow_mut() = None);
            }
        }
        let _clear = Clear;
        let dir = unique_dir("retarget");
        let history = dir.join("history");
        let other = dir.join("other");
        let current = dir.join("current");
        let first = scope("tenant-1", "session-retarget");
        {
            let mut plane = JournaledControlPlane::open(&history).unwrap();
            plane.create_session(first.clone()).unwrap();
        }
        let mut perms = std::fs::metadata(&history).unwrap().permissions();
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        perms.set_mode(0o644);
        std::fs::set_permissions(&history, perms).unwrap();
        let original_ino = std::fs::metadata(&history).unwrap().ino();
        std::fs::write(&other, b"not-the-journal").unwrap();
        std::os::unix::fs::symlink(&history, &current).unwrap();
        let retarget_current = current.clone();
        let retarget_other = other.clone();
        super::DURING_REPLAY.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                std::fs::remove_file(&retarget_current).unwrap();
                std::os::unix::fs::symlink(&retarget_other, &retarget_current).unwrap();
            }));
        });
        let (mut plane, events) = JournaledControlPlane::recover(&current).unwrap();
        super::DURING_REPLAY.with(|hook| *hook.borrow_mut() = None);
        assert_eq!(events, vec![JournalEvent::CreateSession(first.clone())]);
        assert_eq!(std::fs::read(&other).unwrap(), b"not-the-journal");
        assert_eq!(std::fs::read_link(&current).unwrap(), other);
        assert!(
            std::fs::symlink_metadata(&current)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            std::fs::metadata(&history).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_ne!(std::fs::metadata(&history).unwrap().ino(), original_ino);
        let second = scope("tenant-1", "session-retarget-2");
        plane.create_session(second.clone()).unwrap();
        drop(plane);
        let (_, events) = JournaledControlPlane::recover(&history).unwrap();
        assert_eq!(
            events,
            vec![
                JournalEvent::CreateSession(first),
                JournalEvent::CreateSession(second),
            ]
        );
        assert_eq!(std::fs::read(&other).unwrap(), b"not-the-journal");
        let err = JournaledControlPlane::recover(&current).unwrap_err();
        assert!(
            matches!(err, JournalError::InvalidFormat),
            "the retargeted name was recovered as a journal: {err}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn created_directory_parents_are_synced_before_append_and_on_retry() {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                super::DIRECTORY_SYNC_FAILURES.with(|count| count.set(0));
                super::DIRECTORY_SYNC_ATTEMPTS.with(|count| count.set(0));
                super::SYNCED_DIRECTORIES.with(|paths| paths.borrow_mut().clear());
            }
        }
        let _reset = Reset;
        let root = unique_dir("nested");
        let journal = root.join("a").join("b").join("journal");
        super::DIRECTORY_SYNC_FAILURES.with(|count| count.set(0));
        super::DIRECTORY_SYNC_ATTEMPTS.with(|count| count.set(0));
        super::SYNCED_DIRECTORIES.with(|paths| paths.borrow_mut().clear());
        let mut plane = JournaledControlPlane::open(&journal).unwrap();
        let synced = super::SYNCED_DIRECTORIES.with(|paths| paths.borrow().clone());
        let root_real = std::fs::canonicalize(&root).unwrap();
        let created_a = root_real.join("a");
        let created_b = created_a.join("b");
        let canonical: Vec<_> = synced
            .iter()
            .map(|path| std::fs::canonicalize(path).unwrap())
            .collect();
        assert_eq!(
            canonical,
            vec![root_real.clone(), created_a.clone(), created_b.clone()],
            "synced {synced:?}"
        );
        let first = scope("tenant-1", "session-nested");
        plane.create_session(first.clone()).unwrap();
        drop(plane);
        std::fs::remove_dir_all(&root).unwrap();

        let root = unique_dir("nested-retry");
        let journal = root.join("a").join("b").join("journal");
        super::DIRECTORY_SYNC_FAILURES.with(|count| count.set(1));
        super::DIRECTORY_SYNC_ATTEMPTS.with(|count| count.set(0));
        super::SYNCED_DIRECTORIES.with(|paths| paths.borrow_mut().clear());
        let err = JournaledControlPlane::open(&journal).unwrap_err();
        match err {
            JournalError::Io(err) => {
                assert_eq!(err.to_string(), "injected directory sync failure", "{err}");
            }
            other => panic!("expected injected directory sync failure, got {other}"),
        }
        assert_eq!(super::DIRECTORY_SYNC_ATTEMPTS.with(|count| count.get()), 1);
        assert!(
            !root.join("a").exists(),
            "a directory created by the failed open was left behind"
        );
        super::DIRECTORY_SYNC_FAILURES.with(|count| count.set(0));
        super::DIRECTORY_SYNC_ATTEMPTS.with(|count| count.set(0));
        super::SYNCED_DIRECTORIES.with(|paths| paths.borrow_mut().clear());
        let plane = JournaledControlPlane::open(&journal).unwrap();
        let synced = super::SYNCED_DIRECTORIES.with(|paths| paths.borrow().clone());
        let root_real = std::fs::canonicalize(&root).unwrap();
        let canonical: Vec<_> = synced
            .iter()
            .map(|path| std::fs::canonicalize(path).unwrap())
            .collect();
        assert_eq!(
            canonical,
            vec![
                root_real.clone(),
                root_real.join("a"),
                root_real.join("a").join("b"),
            ],
            "retry synced {synced:?}"
        );
        assert_eq!(super::DIRECTORY_SYNC_ATTEMPTS.with(|count| count.get()), 3);
        drop(plane);
        let (_, events) = JournaledControlPlane::recover(&journal).unwrap();
        assert!(events.is_empty());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn relative_path_stays_in_the_directory_where_it_was_opened() {
        let root = unique_dir("relative-cwd");
        let dir_a = root.join("a");
        let dir_b = root.join("b");
        std::fs::create_dir(&dir_a).unwrap();
        std::fs::create_dir(&dir_b).unwrap();
        let journal_a = dir_a.join("journal");
        let journal_b = dir_b.join("journal");
        let first = scope("tenant-1", "session-relative");
        {
            let mut plane = JournaledControlPlane::open(&journal_a).unwrap();
            plane.create_session(first.clone()).unwrap();
        }
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&journal_a).unwrap().permissions();
        perms.set_mode(0o644);
        std::fs::set_permissions(&journal_a, perms).unwrap();
        std::fs::write(&journal_b, b"unrelated-journal").unwrap();
        let mut perms = std::fs::metadata(&journal_b).unwrap().permissions();
        perms.set_mode(0o644);
        std::fs::set_permissions(&journal_b, perms).unwrap();

        struct RestoreCwd(std::path::PathBuf);
        impl Drop for RestoreCwd {
            fn drop(&mut self) {
                let _ = std::env::set_current_dir(&self.0);
                super::DURING_REPLAY.with(|hook| *hook.borrow_mut() = None);
            }
        }
        let restore = RestoreCwd(std::env::current_dir().unwrap());
        std::env::set_current_dir(&dir_a).unwrap();
        let next = dir_b.clone();
        super::DURING_REPLAY.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                std::env::set_current_dir(&next).unwrap();
            }));
        });
        let (mut plane, events) =
            JournaledControlPlane::recover(std::path::Path::new("journal")).unwrap();
        assert_eq!(events, vec![JournalEvent::CreateSession(first.clone())]);
        let second = scope("tenant-1", "session-relative-2");
        plane.create_session(second.clone()).unwrap();
        drop(plane);
        drop(restore);

        assert_eq!(std::fs::read(&journal_b).unwrap(), b"unrelated-journal");
        assert_eq!(
            std::fs::metadata(&journal_a).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let (_, events) = JournaledControlPlane::recover(&journal_a).unwrap();
        assert_eq!(
            events,
            vec![
                JournalEvent::CreateSession(first),
                JournalEvent::CreateSession(second),
            ]
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn dotdot_through_a_missing_directory_keeps_the_symlink() {
        let root = unique_dir("dotdot-link");
        let shared = root.join("shared");
        std::fs::create_dir(&shared).unwrap();
        let target = shared.join("journal");
        let first = scope("tenant-1", "session-dotdot");
        {
            let mut plane = JournaledControlPlane::open(&target).unwrap();
            plane.create_session(first.clone()).unwrap();
        }
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&target).unwrap().permissions();
        perms.set_mode(0o644);
        std::fs::set_permissions(&target, perms).unwrap();
        let current = root.join("current");
        std::os::unix::fs::symlink(&target, &current).unwrap();
        let path = root.join("new").join("..").join("current");
        assert!(!root.join("new").exists());
        let (mut plane, events) = JournaledControlPlane::recover(&path).unwrap();
        assert_eq!(events, vec![JournalEvent::CreateSession(first.clone())]);
        assert!(
            std::fs::symlink_metadata(&current)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(std::fs::read_link(&current).unwrap(), target);
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let second = scope("tenant-1", "session-dotdot-2");
        plane.create_session(second.clone()).unwrap();
        drop(plane);
        let (_, events) = JournaledControlPlane::recover(&target).unwrap();
        assert_eq!(
            events,
            vec![
                JournalEvent::CreateSession(first),
                JournalEvent::CreateSession(second),
            ]
        );
        assert!(
            std::fs::symlink_metadata(&current)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn dangling_final_symlink_creates_the_target_and_keeps_the_link() {
        let root = unique_dir("dangling-link");
        let current = root.join("current");
        std::os::unix::fs::symlink("history", &current).unwrap();
        let history = root.join("history");
        assert!(!history.exists());
        let first = scope("tenant-1", "session-dangling");
        {
            let mut plane = JournaledControlPlane::open(&current).unwrap();
            plane.create_session(first.clone()).unwrap();
        }
        assert!(history.is_file());
        assert_eq!(
            std::fs::read_link(&current).unwrap(),
            std::path::Path::new("history")
        );
        assert!(
            std::fs::symlink_metadata(&current)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let (_, events) = JournaledControlPlane::recover(&current).unwrap();
        assert_eq!(events, vec![JournalEvent::CreateSession(first)]);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn dangling_directory_symlink_is_rejected_and_creates_nothing() {
        for target in ["history/", "history/."] {
            let root = unique_dir("dangling-dir-link");
            let current = root.join("current");
            std::os::unix::fs::symlink(target, &current).unwrap();
            let err = JournaledControlPlane::open(&current).unwrap_err();
            assert!(matches!(err, JournalError::Io(_)), "{target}: {err}");
            assert!(!root.join("history").exists(), "{target}");
            std::fs::remove_dir_all(&root).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn forty_symlinks_create_the_missing_target() {
        let root = unique_dir("forty-links");
        std::os::unix::fs::symlink("final", root.join("link39")).unwrap();
        for index in (0..39).rev() {
            std::os::unix::fs::symlink(
                format!("link{}", index + 1),
                root.join(format!("link{index}")),
            )
            .unwrap();
        }
        JournaledControlPlane::open(root.join("link0")).unwrap();
        assert!(root.join("final").is_file());
        assert!(
            std::fs::symlink_metadata(root.join("link0"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn forty_first_symlink_creates_nothing() {
        let root = unique_dir("forty-one-links");
        std::os::unix::fs::symlink("final", root.join("link40")).unwrap();
        for index in (0..40).rev() {
            std::os::unix::fs::symlink(
                format!("link{}", index + 1),
                root.join(format!("link{index}")),
            )
            .unwrap();
        }
        let err = JournaledControlPlane::open(root.join("link0")).unwrap_err();
        assert!(matches!(err, JournalError::Io(_)), "{err}");
        assert!(!root.join("final").exists());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn symlink_cycle_is_rejected() {
        let root = unique_dir("symlink-cycle");
        let current = root.join("current");
        std::os::unix::fs::symlink("current", &current).unwrap();
        let err = JournaledControlPlane::open(&current).unwrap_err();
        let JournalError::Io(err) = err else {
            panic!("expected a symlink cycle, got {err}");
        };
        assert!(err.to_string().contains("symlink cycle"), "{err}");
        assert!(
            std::fs::symlink_metadata(&current)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn parent_symlink_to_a_directory_is_a_directory() {
        let root = unique_dir("parent-link");
        let real = root.join("real");
        std::fs::create_dir(&real).unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let journal = link.join("journal");
        let first = scope("tenant-1", "session-parent-link");
        {
            let mut plane = JournaledControlPlane::open(&journal).unwrap();
            plane.create_session(first.clone()).unwrap();
        }
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(real.join("journal").is_file());
        let (plane, events) = JournaledControlPlane::recover(&journal).unwrap();
        assert_eq!(events, vec![JournalEvent::CreateSession(first)]);
        drop(plane);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn recovery_and_open_descriptors_have_o_append() {
        use std::os::unix::io::AsRawFd;
        let path = temp_path("append-flag");
        let (recovered, _) = JournaledControlPlane::recover(&path).unwrap();
        assert!(
            descriptor_has_o_append(recovered.journal.file.as_raw_fd()),
            "recover descriptor is not O_APPEND"
        );
        drop(recovered);
        let opened = JournaledControlPlane::open(&path).unwrap();
        assert!(
            descriptor_has_o_append(opened.journal.file.as_raw_fd()),
            "open descriptor is not O_APPEND"
        );
        drop(opened);
        std::fs::remove_file(&path).unwrap();
    }

    #[cfg(target_os = "linux")]
    fn descriptor_has_o_append(fd: std::os::unix::io::RawFd) -> bool {
        // proc(5): fdinfo `flags` is the octal file status flags from F_GETFL.
        const O_APPEND: u32 = 0o2000;
        let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).unwrap();
        let flags = info.lines().find_map(|line| {
            let rest = line.strip_prefix("flags:")?;
            u32::from_str_radix(rest.trim(), 8).ok()
        });
        flags.is_some_and(|flags| flags & O_APPEND != 0)
    }
}
