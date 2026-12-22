//! Opening a share's files by another process than the one that serves them.

use std::os::windows::io::{BorrowedHandle, OwnedHandle};
use std::path::{Path, PathBuf};

/// How a file is opened: what `NtCreateFile` takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FsOpen {
    /// The access asked for, with generic rights as such: `DesiredAccess`.
    pub access: u32,
    /// `CreateDisposition`: `FILE_OPEN`, `FILE_CREATE`, `FILE_OPEN_IF` and the like.
    pub disposition: u32,
    /// `CreateOptions`, without `FILE_OPEN_BY_FILE_ID`.
    pub options: u32,
}

/// A file that was opened.
#[derive(Debug)]
pub struct FsOpened {
    /// The handle, this process's own and with the access that was asked for.
    pub handle: OwnedHandle,
    /// Whether the call created the file: `FILE_CREATED` in the `IO_STATUS_BLOCK`.
    pub created: bool,
}

/// Makes the calls on a share's files that Windows checks this process's rights for, for a server
/// in a process that has none: it asks this instead of opening, naming or querying a file by its
/// path or ID itself, and everything else it does by the handles it gets. The embedder implements
/// it, usually by asking a process that has the rights, with one object per share.
///
/// A path is relative to the share's root, with `\` between its components, and empty for the root
/// itself. None starts with a `\` or has an empty, `.` or `..` component or a `:`. An
/// implementation that doesn't trust this process checks that itself, and that no component on
/// the way is a link out of the share: only the last is opened as a link, with
/// `FILE_OPEN_REPARSE_POINT`, and followed without. Names are matched as `NtCreateFile` does
/// without `OBJ_CASE_INSENSITIVE`.
///
/// A handle with any right to write is enough to replace a file beside it. Windows takes a new
/// name in the same directory for one, as a link or with `DELETE` as a rename, from a process that
/// has no right to that directory. So a process that was let write one file may put it in place of
/// any other there, whatever [`name`](Self::name) refuses.
///
/// Every failure is an `NTSTATUS`, as the call would return it, and the guest is given the errno
/// for it. The methods are called from any thread and at the same time, and may block: only the
/// request they are for waits.
pub trait FsOpener: Send + Sync {
    /// `NtCreateFile` of `path`, with `FILE_ATTRIBUTE_NORMAL` and sharing the file for reading,
    /// writing and deleting.
    fn open(&self, path: &Path, how: &FsOpen) -> Result<FsOpened, i32>;

    /// The same for the existing file, or directory, whose file ID on the volume of the root is
    /// `id`: the root's own too. `how.disposition` is `FILE_OPEN`.
    fn open_id(&self, id: u64, how: &FsOpen) -> Result<FsOpened, i32>;

    /// `NtQueryInformationByName` of `path`, which describes a link itself: `class` is
    /// `FileStatInformation` or `FileStatLxInformation`, and `out` as long as its structure.
    fn query(&self, path: &Path, class: i32, out: &mut [u8]) -> Result<(), i32>;

    /// `NtSetInformationFile` of `file`, which names it `path`: `class` is
    /// `FileRenameInformation`, `FileRenameInformationEx` or `FileLinkInformation`, whose
    /// structures are the same, and `flags` are its `Flags`, for a class without them
    /// `FILE_RENAME_REPLACE_IF_EXISTS` or 0. `file` came from [`open`](Self::open), with `DELETE`
    /// for a rename and `FILE_WRITE_ATTRIBUTES` for a link.
    fn name(
        &self,
        file: BorrowedHandle<'_>,
        path: &Path,
        class: i32,
        flags: u32,
    ) -> Result<(), i32>;

    /// Exchanges the names of two files or directories, both open with `DELETE`: `a` is at
    /// `a_path` and gets `b_path`, and the other way round. Any name in between is the
    /// implementation's to choose, and to undo if it fails.
    fn exchange(
        &self,
        a: BorrowedHandle<'_>,
        a_path: &Path,
        b: BorrowedHandle<'_>,
        b_path: &Path,
    ) -> Result<(), i32>;

    /// The path the file with the ID `id` has now, in the case the file system keeps and with no
    /// 8.3 name in it: any one of a file with several. `None` if it has none in the share, as it
    /// was removed or moved out. Asked only for a policy.
    fn path(&self, id: u64) -> Result<Option<PathBuf>, i32>;
}
