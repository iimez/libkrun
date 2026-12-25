// Windows passthrough filesystem — inspired by the macOS implementation.
// Uses NTFS file index + volume serial for inode identity, and NTFS extended
// attributes for Linux metadata and xattr emulation.

use super::super::inode_alloc::InodeAllocator;
pub use super::super::{CachePolicy, PermissionSemantics};
use core::ffi::c_void;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::ffi::{CStr, OsString};
use std::fmt;
use std::fs::File;
use std::io;
use std::mem::{self, ManuallyDrop};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::FileExt;
use std::os::windows::io::{BorrowedHandle, FromRawHandle, IntoRawHandle, OwnedHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::ptr;
use std::slice;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use libc::S_IFREG;
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_ACCESS_INFORMATION, FILE_BASIC_INFORMATION, FILE_CREATE, FILE_DIRECTORY_FILE,
    FILE_DISPOSITION_DELETE, FILE_DISPOSITION_INFORMATION, FILE_DISPOSITION_INFORMATION_EX,
    FILE_DISPOSITION_POSIX_SEMANTICS, FILE_FULL_EA_INFORMATION, FILE_ID_BOTH_DIR_INFORMATION,
    FILE_INTERNAL_INFORMATION, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_BY_FILE_ID,
    FILE_OPEN_IF, FILE_OPEN_REPARSE_POINT, FILE_RENAME_INFORMATION, FILE_RENAME_POSIX_SEMANTICS,
    FILE_RENAME_REPLACE_IF_EXISTS, FILE_STANDARD_INFORMATION, FILE_STAT_INFORMATION,
    FILE_STAT_LX_INFORMATION, FILE_SYNCHRONOUS_IO_NONALERT, FileAccessInformation,
    FileAttributeTagInformation, FileBasicInformation, FileDispositionInformation,
    FileDispositionInformationEx, FileFsFullSizeInformation, FileIdBothDirectoryInformation,
    FileInternalInformation, FileLinkInformation, FileRenameInformation, FileRenameInformationEx,
    FileStandardInformation, FileStatInformation, FileStatLxInformation, IO_REPARSE_TAG_LX_SYMLINK,
    LX_FILE_METADATA_HAS_GID, LX_FILE_METADATA_HAS_MODE, LX_FILE_METADATA_HAS_UID, NtCreateFile,
    NtQueryDirectoryFile, NtQueryEaFile, NtQueryInformationByName, NtQueryInformationFile,
    NtQueryVolumeInformationFile, NtSetEaFile, NtSetInformationFile, RtlNtStatusToDosErrorNoTeb,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_DIR_NOT_EMPTY, ERROR_EAS_NOT_SUPPORTED,
    ERROR_FILE_NOT_FOUND, ERROR_FILENAME_EXCED_RANGE, ERROR_INVALID_NAME, ERROR_PATH_NOT_FOUND,
    ERROR_PRIVILEGE_NOT_HELD, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, NTSTATUS,
    STATUS_ACCESS_DENIED, STATUS_BUFFER_OVERFLOW, STATUS_DELETE_PENDING,
    STATUS_INVALID_DEVICE_REQUEST, STATUS_INVALID_INFO_CLASS, STATUS_INVALID_PARAMETER,
    STATUS_NO_EAS_ON_FILE, STATUS_NO_MORE_FILES, STATUS_NO_SUCH_FILE, STATUS_NONEXISTENT_EA_ENTRY,
    STATUS_NOT_IMPLEMENTED, STATUS_NOT_SUPPORTED, STATUS_UNSUCCESSFUL, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_APPEND_DATA, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_BASIC_INFO, FILE_END_OF_FILE_INFO,
    FILE_LIST_DIRECTORY, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_READ_EA,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
    FILE_WRITE_EA, FileBasicInfo, FileEndOfFileInfo, GetFinalPathNameByHandleW,
    GetVolumeInformationByHandleW, SetFileInformationByHandle, VOLUME_NAME_NT,
};
use windows_sys::Win32::System::IO::{DeviceIoControl, IO_STATUS_BLOCK};
use windows_sys::Win32::System::Ioctl::{FSCTL_GET_REPARSE_POINT, FSCTL_SET_REPARSE_POINT};
use windows_sys::Win32::System::Memory::MEMORY_MAPPED_VIEW_ADDRESS;
use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};

use super::super::bindings::stat64;

use super::super::super::bindings::{
    self, LINUX_O_APPEND, LINUX_O_CREAT, LINUX_O_DIRECTORY, LINUX_O_EXCL, LINUX_O_NOFOLLOW,
    LINUX_O_TRUNC, LINUX_RENAME_EXCHANGE, LINUX_RENAME_NOREPLACE,
};
use super::super::super::linux_errno::{linux_errno_raw, linux_error};
use super::super::filesystem::*;
use super::super::fuse;
use super::super::multikey::MultikeyBTreeMap;
use super::super::policy::{HostNode, HostNodes, HostPlace};
use super::fs_utils::{ebadf, einval, enosys, win_err_to_linux};
use super::opener::{FsOpen, FsOpener};

// Every Linux xattr except `security.capability`, packed as `[name_len: u8]
// [value_len: u16 LE][name][value]` entries. One EA holds them all because NTFS
// compares EA names without regard to case.
const KRUN_XATTR_EA: &[u8] = b"$KRUNXATTR";
// The raw `vfs_cap_data` of `security.capability`, kept apart so dropping it
// needs no read.
const KRUN_CAP_EA: &[u8] = b"$KRUNCAP";
const SECURITY_CAPABILITY: &[u8] = b"security.capability";

// A FILE_FULL_EA_INFORMATION header, then the NUL-terminated name and the value.
const EA_HEADER_LEN: usize = mem::offset_of!(FILE_FULL_EA_INFORMATION, EaName);
const EA_NAME_LENGTH_OFFSET: usize = mem::offset_of!(FILE_FULL_EA_INFORMATION, EaNameLength);
const EA_VALUE_LENGTH_OFFSET: usize = mem::offset_of!(FILE_FULL_EA_INFORMATION, EaValueLength);
const MAX_EA_VALUE_LEN: usize = u16::MAX as usize;
// One FILE_FULL_EA_INFORMATION entry with the longest name and value it can hold.
const MAX_EA_LEN: usize = EA_HEADER_LEN + u8::MAX as usize + 1 + MAX_EA_VALUE_LEN;
// The bytes `pack_xattrs` puts before each name and value.
const PACKED_XATTR_HEADER_LEN: usize = 3;

const UID_MAX: u32 = u32::MAX - 1;

const SYNCHRONIZE: u32 = 0x0010_0000;
const DELETE: u32 = 0x0001_0000;
const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
/// The version of an LX symlink that holds its target itself.
const LX_SYMLINK_VERSION: u32 = 2;
// IO_STATUS_BLOCK.Information after NtCreateFile made a new file.
const FILE_CREATED: usize = 2;
// A symlink's reparse data says its target is relative to the link.
const SYMLINK_FLAG_RELATIVE: u32 = 1;
// The most a reparse point holds after its tag and length.
const MAX_REPARSE_DATA_LEN: usize = 16 * 1024 - 8;

const S_ISUID: u32 = 0o04_000;
const S_IXGRP: u32 = 0o00_010;
const S_ISGID: u32 = 0o02_000;
const S_IFLNK: i32 = 0o12_0000;
// Linux's, as the guest gives them: Windows has no such files.
const S_IFIFO: i32 = 0o1_0000;
const S_IFSOCK: i32 = 0o14_0000;
const S_IFBLK: i32 = 0o6_0000;

// Linux file types for d_type
pub const DT_UNKNOWN: u32 = 0;
pub const DT_FIFO: u32 = 1;
pub const DT_CHR: u32 = 2;
pub const DT_DIR: u32 = 4;
pub const DT_BLK: u32 = 6;
pub const DT_REG: u32 = 8;
pub const DT_LNK: u32 = 10;
pub const DT_SOCK: u32 = 12;

// Linux xattr flags
pub const XATTR_CREATE: u32 = 1;
pub const XATTR_REPLACE: u32 = 2;

// Handle guard ensures CloseHandle on all exit paths
#[derive(Debug)]
struct HandleGuard(HANDLE);

impl HandleGuard {
    fn as_raw(&self) -> HANDLE {
        self.0
    }

    fn into_raw(self) -> HANDLE {
        let handle = self.0;
        mem::forget(self);
        handle
    }
}

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// Removes the entry created at `path` beneath `root` when dropped before `keep`, so a failure after the
/// host entry was created leaves nothing the guest was never told about.
struct CreatedEntry<'a> {
    root: Root<'a>,
    path: PathBuf,
    remove: bool,
}

impl<'a> CreatedEntry<'a> {
    /// An entry a drop leaves alone until `mark_created` records that the open made it, so a
    /// failed open of an entry that already existed does not remove it. It is declared
    /// before the handle it guards, so the entry is closed when the drop removes it.
    fn pending(root: Root<'a>, path: &Path) -> Self {
        Self {
            root,
            path: path.to_path_buf(),
            remove: false,
        }
    }

    fn mark_created(&mut self) {
        self.remove = true;
    }

    fn keep(mut self) {
        self.remove = false;
    }
}

impl Drop for CreatedEntry<'_> {
    fn drop(&mut self) {
        if self.remove {
            let _ = remove_entry(self.root, &self.path);
        }
    }
}

/// Where a share's files are opened from: every path is relative to it, and an empty one is the
/// root itself.
#[derive(Clone, Copy)]
struct Root<'a> {
    dir: HANDLE,
    /// Makes every call that takes a path or an ID, in place of this process.
    opener: Option<&'a dyn FsOpener>,
}

impl Root<'_> {
    /// The directory open as `dir`, whose entries this process opens itself. A null one stands
    /// for none: paths are full Win32 paths then.
    fn unaided(dir: HANDLE) -> Self {
        Root { dir, opener: None }
    }
}

/// The status an opener refused with, as an error. It can't refuse with a success.
fn opener_error(status: NTSTATUS) -> io::Error {
    nt_status_to_io_error(match status {
        status if status < 0 => status,
        _ => STATUS_UNSUCCESSFUL,
    })
}

/// An `OBJECT_ATTRIBUTES` naming `path` beneath the open directory `root`: every path the server
/// keeps is relative to its share's root, and an empty one is the root itself. With a null `root`,
/// `path` is a full Win32 path instead.
struct ObjectName {
    // What the attributes point to, on the heap so that they can be moved.
    _name: Vec<u16>,
    _string: Box<UNICODE_STRING>,
    attributes: OBJECT_ATTRIBUTES,
}

impl ObjectName {
    fn new(root: HANDLE, path: &Path) -> io::Result<Self> {
        let mut name = nt_name(root, path);
        // The length is counted in 16 bits: cut short, it would name another file.
        let len = u16::try_from(mem::size_of_val(name.as_slice()))
            .map_err(|_| io::Error::from_raw_os_error(ERROR_FILENAME_EXCED_RANGE as i32))?;
        let string = Box::new(UNICODE_STRING {
            Length: len,
            MaximumLength: len,
            Buffer: name.as_mut_ptr(),
        });
        let attributes = OBJECT_ATTRIBUTES {
            Length: mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: root,
            ObjectName: &*string,
            Attributes: 0, // no OBJ_CASE_INSENSITIVE → case-sensitive
            SecurityDescriptor: ptr::null(),
            SecurityQualityOfService: ptr::null(),
        };
        Ok(Self {
            _name: name,
            _string: string,
            attributes,
        })
    }
}

/// `path` as the NT calls take it: as it is beneath `root`, or with a null `root` an
/// object-manager path (`\??\C:\...`).
fn nt_name(root: HANDLE, path: &Path) -> Vec<u16> {
    let path: Vec<u16> = path.as_os_str().encode_wide().collect();
    if !root.is_null() {
        return path;
    }
    let mut name: Vec<u16> = r"\??\".encode_utf16().collect();
    let verbatim: Vec<u16> = r"\\?\".encode_utf16().collect();
    name.extend_from_slice(path.strip_prefix(&verbatim[..]).unwrap_or(&path));
    name
}

thread_local! {
    /// The status this thread's last error was made from. Several have the Win32 code
    /// ERROR_ACCESS_DENIED: also a file being deleted, or a read-only one that can't be.
    static LAST_STATUS: Cell<NTSTATUS> = const { Cell::new(0) };
}

/// Whether `e`, the error an open on this thread just failed with, is the file's access control
/// list refusing this process.
fn is_denied(e: &io::Error) -> bool {
    e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32)
        && LAST_STATUS.get() == STATUS_ACCESS_DENIED
}

/// Whether `e`, the error an open on this thread just failed with, is that the file was deleted
/// and is only waiting for its last handle to close.
fn is_being_deleted(e: &io::Error) -> bool {
    e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32)
        && LAST_STATUS.get() == STATUS_DELETE_PENDING
}

fn nt_status_to_io_error(status: NTSTATUS) -> io::Error {
    LAST_STATUS.set(status);
    let win32_err = unsafe { RtlNtStatusToDosErrorNoTeb(status) };
    io::Error::from_raw_os_error(win32_err as i32)
}

type Inode = u64;
type Handle = u64;

#[derive(Clone, Copy, PartialOrd, Ord, PartialEq, Eq)]
struct InodeAltKey {
    file_index: u64,
    volume_serial: u32,
}

struct InodeData {
    inode: Inode,
    parent_inode: Inode,
    file_index: u64,
    volume_serial: u32,
    // Children of a junction or volume mount point may live on another volume.
    is_mount_point: bool,
    // Never a request's parent nor opened: Windows follows a symlink anywhere in a path.
    is_symlink: bool,
    // Relative to the root of the share, which is empty itself.
    path: RwLock<Arc<PathBuf>>,
    refcount: AtomicU64,
    // Set once a write has dropped `security.capability` and the suid/sgid bits, so the
    // guest's kill-priv flag on every later write costs no host I/O. Only this server
    // writes them and the guest cannot set `security.capability`, so only `setattr` can
    // bring them back; a host process editing them directly is not noticed until the
    // inode is forgotten.
    privs_dropped: AtomicBool,
    // The stored owner and mode as last read, with the entry's ChangeTime then.
    override_stat: Mutex<Option<(i64, OverrideStat)>>,
    // Serializes the read-modify-write of the packed xattr EA.
    xattr_lock: Mutex<()>,
}

impl InodeData {
    /// The stored owner and mode of this entry, whose ChangeTime is `change_time`, calling
    /// `read` when it has to be read from the host.
    fn override_stat(&self, change_time: i64, read: impl FnOnce() -> OverrideStat) -> OverrideStat {
        let mut cached = self.override_stat.lock().unwrap();
        if let Some((cached_at, value)) = *cached
            && cached_at == change_time
        {
            return value;
        }
        let value = read();
        // Writing metadata moves ChangeTime only to the next timestamp tick, so a change
        // made in the tick this was read in would go unnoticed: keep only what was read
        // once ChangeTime had settled.
        *cached =
            (filetime_now() - change_time >= SETTLED_CHANGE_TIME).then_some((change_time, value));
        value
    }

    fn get_path(&self) -> Arc<PathBuf> {
        Arc::clone(&self.path.read().unwrap())
    }

    fn update_path_if_changed(&self, new_path: &Path) {
        if **self.path.read().unwrap() != *new_path {
            *self.path.write().unwrap() = Arc::new(new_path.to_path_buf());
        }
    }
}

struct CachedDirEntry {
    ino: u64,
    name: Vec<u8>,
    type_: u32,
}

/// Options that configure the behavior of the file system.
#[derive(Debug, Clone)]
pub struct Config {
    /// How long the FUSE client should consider directory entries to be valid. If the contents of a
    /// directory can only be modified by the FUSE client (i.e., the file system has exclusive
    /// access), then this should be a large value.
    ///
    /// The default value for this option is 5 seconds.
    pub entry_timeout: Duration,

    /// How long the FUSE client should consider file and directory attributes to be valid. If the
    /// attributes of a file or directory can only be modified by the FUSE client (i.e., the file
    /// system has exclusive access), then this should be set to a large value.
    ///
    /// The default value for this option is 5 seconds.
    pub attr_timeout: Duration,

    /// The caching policy the file system should use. See the documentation of `CachePolicy` for
    /// more details.
    pub cache_policy: CachePolicy,

    /// Whether the file system should enabled writeback caching. This can improve performance as it
    /// allows the FUSE client to cache and coalesce multiple writes before sending them to the file
    /// system. However, enabling this option can increase the risk of data corruption if the file
    /// contents can change without the knowledge of the FUSE client (i.e., the server does **NOT**
    /// have exclusive access). Additionally, the file system should have read access to all files
    /// in the directory it is serving as the FUSE client may send read requests even for files
    /// opened with `O_WRONLY`.
    ///
    /// Therefore callers should only enable this option when they can guarantee that: 1) the file
    /// system has exclusive access to the directory and 2) the file system has read permissions for
    /// all files in that directory.
    ///
    /// The default value for this option is `false`.
    pub writeback: bool,

    /// The path of the root directory.
    ///
    /// The default is `C:\\`.
    pub root_dir: PathBuf,

    /// `root_dir` already open, which then isn't opened again. Everything in the share is reached
    /// from this handle, so with it a server can be made, and serve, in a process that may no
    /// longer traverse the directories above the share.
    pub root: Option<Arc<SharedRoot>>,

    /// Whether the file system should support Extended Attributes (xattr). Enabling this feature may
    /// have a significant impact on performance, especially on write parallelism. This is the result
    /// of FUSE attempting to remove the special file privileges after each write request.
    ///
    /// The default value for this options is `false`.
    pub xattr: bool,

    /// ID of this filesystem to uniquely identify exports.
    pub export_fsid: u64,

    /// Table of exported FDs to share with other subsystems.
    pub export_table: Option<ExportTable>,

    /// The permission semantics to be emulated. See the documentation for `PermissionSemantics` for
    /// more details.
    pub semantics: PermissionSemantics,

    /// The owner that `PermissionSemantics::LinuxSimplifiedFixedOwner` reports for every file.
    pub fixed_owner: Option<(u32, u32)>,

    /// The permission bits a regular file reports in the simplified semantics while it has none
    /// stored: 0o644 without one. A Windows file has no execute bit, so this is how a share's
    /// files are made runnable in the guest. The Read-Only attribute still takes the write bits
    /// away, and a mode the guest or WSL stored still wins.
    pub default_file_mode: Option<u32>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            entry_timeout: Duration::from_secs(5),
            attr_timeout: Duration::from_secs(5),
            cache_policy: Default::default(),
            writeback: false,
            root_dir: PathBuf::from("C:\\"),
            root: None,
            xattr: true,
            export_fsid: 0,
            export_table: None,
            semantics: PermissionSemantics::LinuxComplete,
            fixed_owner: None,
            default_file_mode: None,
        }
    }
}

/// Put a path under the `\\?\` prefix that makes Win32 take it verbatim. The shared directory
/// is opened this way, by its name as given: Win32 otherwise drops the dots and spaces that end
/// a path. A `/` becomes `\`, as a verbatim path takes no `/` for a separator.
fn verbatim(path: &Path) -> PathBuf {
    const SEP: u16 = b'\\' as u16;
    let prefix = [SEP, SEP, b'?' as u16, SEP];
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .map(|c| if c == b'/' as u16 { SEP } else { c })
        .collect();
    if wide.starts_with(&prefix) {
        PathBuf::from(OsString::from_wide(&wide))
    } else {
        let mut prefixed = Vec::with_capacity(prefix.len() + wide.len());
        prefixed.extend_from_slice(&prefix);
        prefixed.extend_from_slice(&wide);
        PathBuf::from(OsString::from_wide(&prefixed))
    }
}

fn cstr_to_path(name: &CStr) -> PathBuf {
    PathBuf::from(String::from_utf8_lossy(name.to_bytes()).as_ref())
}

/// Refuse a name a request carried that is not a single entry of a directory.
///
/// Windows reads `\` as a path separator, and `Path::join` keeps only the drive of a name that
/// has a root, so a name holding one reaches an entry the request did not name — one outside
/// the shared directory at that. A `:` names an alternate data stream of another entry rather
/// than an entry of its own.
fn check_name(name: &CStr) -> io::Result<()> {
    let bytes = name.to_bytes();
    if bytes.is_empty()
        || bytes == b"."
        || bytes == b".."
        || bytes.iter().any(|b| matches!(b, b'\\' | b'/' | b':'))
    {
        return Err(einval());
    }
    Ok(())
}

/// The path of the entry `name` of `parent`, a directory beneath `root`.
fn child_path(root: Root, parent: &Path, name: &CStr) -> io::Result<PathBuf> {
    check_name(name)?;
    let path = parent.join(cstr_to_path(name));
    refuse_short_name(root, parent, name.to_bytes())?;
    Ok(path)
}

/// Whether `name` has the shape of a generated 8.3 name: at most eight characters, a dot and
/// three more, ASCII, with a `~`.
fn is_short_name_shape(name: &[u8]) -> bool {
    let (base, ext) = match name.iter().rposition(|&b| b == b'.') {
        Some(dot) => (&name[..dot], &name[dot + 1..]),
        None => (name, &[][..]),
    };
    name.contains(&b'~')
        && name.is_ascii()
        && (1..=8).contains(&base.len())
        && ext.len() <= 3
        && !base.contains(&b'.')
}

/// Refuse `name` in `dir` beneath `root` as missing if it is only the 8.3 short name of a file whose own name
/// is another: NTFS resolves both, so a guest could reach a file under a name no rule on its
/// own name sees. A file whose own name is `name` stays reachable.
fn refuse_short_name(root: Root, dir: &Path, name: &[u8]) -> io::Result<()> {
    if !is_short_name_shape(name) {
        return Ok(());
    }
    let own = open_handle(
        root,
        dir,
        &OpenFlags {
            desired_access: FILE_LIST_DIRECTORY,
            create_disposition: FILE_OPEN,
            create_options: FILE_SYNCHRONOUS_IO_NONALERT | FILE_DIRECTORY_FILE,
        },
    )
    .map(HandleGuard)
    .and_then(|dir| own_entry(dir.as_raw(), &String::from_utf8_lossy(name)));
    // Nothing has that name, as its own or a short one.
    let Ok(Some(own)) = own else {
        return Ok(());
    };
    if own.as_bytes().eq_ignore_ascii_case(name) {
        return Ok(());
    }
    Err(io::Error::from_raw_os_error(linux_errno_raw(libc::ENOENT)))
}

/// The name the directory open as `dir` keeps for its entry `name`, in its own case and never an
/// 8.3 short one. `None` if it has no such entry.
///
/// Asked of the directory, not of the entry: the path of an open file can only be read by a
/// process that may traverse every directory above it.
fn own_entry(dir: HANDLE, name: &str) -> io::Result<Option<String>> {
    // The call would take these for wildcards; no name has one.
    if name.contains(['*', '?', '<', '>', '"']) {
        return Err(io::Error::from_raw_os_error(ERROR_INVALID_NAME as i32));
    }
    let mut wide: Vec<u16> = name.encode_utf16().collect();
    let byte_len = mem::size_of_val(wide.as_slice()) as u16;
    let pattern = UNICODE_STRING {
        Length: byte_len,
        MaximumLength: byte_len,
        Buffer: wide.as_mut_ptr(),
    };
    // One entry with the longest name there is, aligned for it.
    let mut buf = [0u64; 128];
    let mut iosb: IO_STATUS_BLOCK = unsafe { mem::zeroed() };
    // SAFETY: the handle is open, and the call writes at most the size of `buf` to it.
    let status = unsafe {
        NtQueryDirectoryFile(
            dir,
            ptr::null_mut(),
            None,
            ptr::null(),
            &mut iosb,
            buf.as_mut_ptr() as *mut c_void,
            mem::size_of_val(&buf) as u32,
            FileIdBothDirectoryInformation,
            true,
            &pattern,
            true,
        )
    };
    match status {
        STATUS_NO_SUCH_FILE | STATUS_NO_MORE_FILES => return Ok(None),
        status if status < 0 => return Err(nt_status_to_io_error(status)),
        _ => {}
    }
    // SAFETY: the call filled in one entry, its name after it in the same buffer.
    let own = unsafe {
        let entry = buf.as_ptr() as *const FILE_ID_BOTH_DIR_INFORMATION;
        let name = ptr::addr_of!((*entry).FileName) as *const u16;
        slice::from_raw_parts(name, (*entry).FileNameLength as usize / 2)
    };
    Ok(Some(String::from_utf16_lossy(own)))
}

/// Refuse a symlink target that resolves outside the shared directory from a link made `depth`
/// directories below the shared root.
///
/// A host program that opens the link follows it, reading the target as a Windows path: `\` is
/// a separator, `:` names a drive or a stream, a target starting with `/` starts at the root of
/// a drive, and Win32 drops the trailing dots and spaces of a component, so a component made
/// only of them does not name what it spells.
fn check_symlink_target(target: &CStr, mut depth: usize) -> io::Result<()> {
    let bytes = target.to_bytes();
    if bytes.first() == Some(&b'/') || bytes.iter().any(|b| matches!(b, b'\\' | b':')) {
        return Err(einval());
    }
    for component in bytes.split(|b| *b == b'/') {
        match component {
            b"" | b"." => {}
            b".." => depth = depth.checked_sub(1).ok_or_else(einval)?,
            _ if component.iter().all(|b| matches!(b, b'.' | b' ')) => return Err(einval()),
            _ => depth += 1,
        }
    }
    Ok(())
}

const FILETIME_UNIX_EPOCH_DIFF: i64 = 116_444_736_000_000_000;
const FILETIME_TICKS_PER_SEC: i64 = 10_000_000;
const FILETIME_NSEC_PER_TICK: i64 = 100;

fn filetime_to_unix_secs(ft: u64) -> i64 {
    let ft = ft as i64;
    (ft - FILETIME_UNIX_EPOCH_DIFF) / FILETIME_TICKS_PER_SEC
}

fn filetime_to_unix_nsec(ft: u64) -> u32 {
    let ft = ft as i64;

    // rem_euclid guarantees a positive result between 0 and 9,999,999
    let ticks = (ft - FILETIME_UNIX_EPOCH_DIFF).rem_euclid(FILETIME_TICKS_PER_SEC);

    // 9,999,999 * 100 = 999,999,900, which easily fits in a u32 without panicking
    (ticks * FILETIME_NSEC_PER_TICK) as u32
}

fn unix_to_filetime(secs: i64, nsec: u32) -> u64 {
    let ticks = secs * FILETIME_TICKS_PER_SEC + (nsec as i64) / FILETIME_NSEC_PER_TICK;
    (ticks + FILETIME_UNIX_EPOCH_DIFF) as u64
}

type FileInfo = FILE_STAT_INFORMATION;

/// `FILE_FS_FULL_SIZE_INFORMATION`: a volume's size and room, in allocation units.
#[repr(C)]
#[derive(Default)]
struct FileFsFullSize {
    total_units: i64,
    /// Left for this user, whose quota may be less than what's free.
    caller_available_units: i64,
    available_units: i64,
    sectors_per_unit: u32,
    bytes_per_sector: u32,
}

/// `(uid, gid, mode)` as stored for an entry.
type OverrideStat = (Option<u32>, Option<u32>, Option<u32>);

/// What a caller already knows of an entry's stored ownership and mode.
#[derive(Clone, Copy)]
enum Stored {
    /// Just written, or queried along with the entry's attributes.
    Known(OverrideStat),
    Unknown,
}

/// How long after its last change an entry's stored owner and mode are trusted to stay as read:
/// one second, in FILETIME units.
const SETTLED_CHANGE_TIME: i64 = 10_000_000;

fn filetime_now() -> i64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    unix_to_filetime(now.as_secs() as i64, now.subsec_nanos()) as i64
}

fn query_information<T>(handle: HANDLE, info: &mut T, class: i32) -> NTSTATUS {
    let mut iosb: IO_STATUS_BLOCK = unsafe { mem::zeroed() };
    unsafe {
        NtQueryInformationFile(
            handle,
            &mut iosb,
            info as *mut T as *mut c_void,
            mem::size_of::<T>() as u32,
            class,
        )
    }
}

// Borrows the handle. The caller is responsible for closing it.
fn get_file_info_by_handle(handle: HANDLE) -> io::Result<FileInfo> {
    let mut info = FileInfo::default();
    match query_information(handle, &mut info, FileStatInformation) {
        status if status >= 0 => Ok(info),
        // FAT, exFAT and some network redirectors don't implement FileStatInformation.
        STATUS_INVALID_INFO_CLASS
        | STATUS_NOT_IMPLEMENTED
        | STATUS_NOT_SUPPORTED
        | STATUS_INVALID_PARAMETER => get_file_info_by_handle_compat(handle),
        status => Err(nt_status_to_io_error(status)),
    }
}

/// Query `path` beneath `root` without opening it, which costs a fraction of an open, query and close.
/// Like an open with `FILE_OPEN_REPARSE_POINT`, a reparse point describes itself, not its
/// target. `None` when the file system cannot answer by name.
fn get_file_info_by_name(root: Root, path: &Path) -> io::Result<Option<FileInfo>> {
    query_information_by_name(root, path, FileStatInformation)
}

/// As `get_file_info_by_name`, with the WSL metadata extended attributes.
fn get_lx_info_by_name(root: Root, path: &Path) -> io::Result<Option<FILE_STAT_LX_INFORMATION>> {
    query_information_by_name(root, path, FileStatLxInformation)
}

/// As `get_file_info_by_handle`, with the WSL metadata extended attributes, which the
/// handle needs FILE_READ_EA for.
fn get_lx_info_by_handle(handle: HANDLE) -> io::Result<FILE_STAT_LX_INFORMATION> {
    let mut lx: FILE_STAT_LX_INFORMATION = unsafe { mem::zeroed() };
    match query_information(handle, &mut lx, FileStatLxInformation) {
        status if status >= 0 => Ok(lx),
        status => Err(nt_status_to_io_error(status)),
    }
}

/// `path`'s attributes and the ownership and mode its WSL metadata extended attributes hold,
/// queried by name. `None` when the file system cannot answer by name.
fn query_by_name(root: Root, path: &Path) -> io::Result<Option<(FileInfo, Option<OverrideStat>)>> {
    let lx = match get_lx_info_by_name(root, path) {
        Ok(lx) => lx,
        // A missing name is the common failure and the plain query would only repeat it;
        // any other may be the file system refusing just this information class.
        Err(e) if is_missing(&e) => return Err(e),
        Err(_) => None,
    };
    if let Some(lx) = lx {
        let info = FileInfo {
            FileId: lx.FileId,
            CreationTime: lx.CreationTime,
            LastAccessTime: lx.LastAccessTime,
            LastWriteTime: lx.LastWriteTime,
            ChangeTime: lx.ChangeTime,
            AllocationSize: lx.AllocationSize,
            EndOfFile: lx.EndOfFile,
            FileAttributes: lx.FileAttributes,
            ReparseTag: lx.ReparseTag,
            NumberOfLinks: lx.NumberOfLinks,
            EffectiveAccess: lx.EffectiveAccess,
        };
        return Ok(Some((info, lx_metadata(&lx))));
    }
    Ok(get_file_info_by_name(root, path)?.map(|info| (info, None)))
}

fn is_missing(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(code)
        if code == ERROR_FILE_NOT_FOUND as i32 || code == ERROR_PATH_NOT_FOUND as i32)
}

/// `T` must be the plain-data structure `class` fills.
fn query_information_by_name<T>(root: Root, path: &Path, class: i32) -> io::Result<Option<T>> {
    let name = ObjectName::new(root.dir, path)?;
    let mut info: T = unsafe { mem::zeroed() };
    let queried = match root.opener {
        Some(opener) => {
            // SAFETY: `T` is plain data with no padding a byte of it may not be written to.
            let out = unsafe {
                slice::from_raw_parts_mut((&raw mut info).cast::<u8>(), mem::size_of::<T>())
            };
            opener.query(path, class, out)
        }
        None => {
            let mut iosb: IO_STATUS_BLOCK = unsafe { mem::zeroed() };
            let status = unsafe {
                NtQueryInformationByName(
                    &name.attributes,
                    &mut iosb,
                    &mut info as *mut T as *mut c_void,
                    mem::size_of::<T>() as u32,
                    class,
                )
            };
            if status >= 0 { Ok(()) } else { Err(status) }
        }
    };
    let Err(status) = queried else {
        return Ok(Some(info));
    };
    match status {
        // Network redirectors and third-party file systems refuse an unsupported class
        // with any of these.
        STATUS_INVALID_INFO_CLASS
        | STATUS_NOT_IMPLEMENTED
        | STATUS_NOT_SUPPORTED
        | STATUS_INVALID_PARAMETER
        | STATUS_INVALID_DEVICE_REQUEST => Ok(None),
        status => Err(opener_error(status)),
    }
}

/// Whether `handle` is open on the file with the ID `file_index`.
fn is_file(handle: HANDLE, file_index: u64) -> io::Result<bool> {
    let mut id = FILE_INTERNAL_INFORMATION { IndexNumber: 0 };
    match query_information(handle, &mut id, FileInternalInformation) {
        status if status >= 0 => Ok(id.IndexNumber as u64 == file_index),
        status => Err(nt_status_to_io_error(status)),
    }
}

fn get_file_info_by_handle_compat(handle: HANDLE) -> io::Result<FileInfo> {
    // Each on its own: FileAllInformation has the file's path too, and is refused to a process
    // that may not traverse the directories above it.
    fn query<T>(handle: HANDLE, class: i32) -> io::Result<T> {
        // SAFETY: `T` is plain data, the structure `class` fills.
        let mut info: T = unsafe { mem::zeroed() };
        match query_information(handle, &mut info, class) {
            status if status >= 0 => Ok(info),
            status => Err(nt_status_to_io_error(status)),
        }
    }
    let basic: FILE_BASIC_INFORMATION = query(handle, FileBasicInformation)?;
    let standard: FILE_STANDARD_INFORMATION = query(handle, FileStandardInformation)?;
    let internal: FILE_INTERNAL_INFORMATION = query(handle, FileInternalInformation)?;
    let access: FILE_ACCESS_INFORMATION = query(handle, FileAccessInformation)?;
    let mut tag_info: FILE_ATTRIBUTE_TAG_INFO = unsafe { mem::zeroed() };
    if basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        let status = query_information(handle, &mut tag_info, FileAttributeTagInformation);
        if status < 0 {
            return Err(nt_status_to_io_error(status));
        }
    }

    Ok(FileInfo {
        FileId: internal.IndexNumber,
        CreationTime: basic.CreationTime,
        LastAccessTime: basic.LastAccessTime,
        LastWriteTime: basic.LastWriteTime,
        ChangeTime: basic.ChangeTime,
        AllocationSize: standard.AllocationSize,
        EndOfFile: standard.EndOfFile,
        FileAttributes: basic.FileAttributes,
        ReparseTag: tag_info.ReparseTag,
        NumberOfLinks: standard.NumberOfLinks,
        EffectiveAccess: access.AccessFlags,
    })
}

fn get_volume_serial_by_handle(handle: HANDLE) -> io::Result<u32> {
    let mut serial = 0u32;
    let res = unsafe {
        GetVolumeInformationByHandleW(
            handle,
            ptr::null_mut(),
            0,
            &mut serial,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        )
    };
    if res == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(serial)
    }
}

fn as_file_handle(handle: Handle) -> Option<HANDLE> {
    (handle != 0 && (handle & (1 << 63)) == 0).then_some(handle as HANDLE)
}

/// The access rights granted to `handle`.
fn handle_access(handle: HANDLE) -> Option<u32> {
    let mut access_info: FILE_ACCESS_INFORMATION = unsafe { mem::zeroed() };
    (query_information(handle, &mut access_info, FileAccessInformation) >= 0)
        .then_some(access_info.AccessFlags)
}

pub fn is_handle_read_only(handle: u64) -> bool {
    // Ignore directory entries
    let Some(raw_handle) = as_file_handle(handle) else {
        return true;
    };

    // If the handle lacks both standard WRITE and APPEND permissions, it was opened Read-Only.
    // If the kernel query fails for some reason, assume it's writable to let standard error
    // handling catch any violations later.
    handle_access(raw_handle)
        .is_some_and(|access| access & (FILE_WRITE_DATA | FILE_APPEND_DATA) == 0)
}

#[allow(clippy::too_many_arguments)]
fn build_stat64(
    ctx: &Context,
    semantics: PermissionSemantics,
    fixed_owner: Option<(u32, u32)>,
    default_file_mode: Option<u32>,
    info: &FileInfo,
    ino: u64,
    handle: Option<HANDLE>,
    override_stat: Option<OverrideStat>,
) -> stat64 {
    let file_attributes = info.FileAttributes;

    let is_directory = (file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    let is_reparse = (file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;

    // If it's a reparse point and not a mount point, it's a symlink
    let is_symlink = is_reparse && info.ReparseTag != IO_REPARSE_TAG_MOUNT_POINT;

    let mut size = info.EndOfFile;

    let stored_mode = override_stat.and_then(|(_, _, mode)| mode);

    let (base_mode, nlink) = if is_symlink {
        if let Some(Ok(target)) = handle.map(read_symlink_by_handle) {
            // st_size MUST match the exact length returned by readlink()
            size = target.len() as i64;
        }
        (S_IFLNK as u32 | 0o777, 1u32)
    } else if is_directory {
        let mode_bits = match semantics {
            PermissionSemantics::LinuxSimplified
            | PermissionSemantics::LinuxSimplifiedFixedOwner => {
                stored_mode.map_or(0o755, |mode| mode & 0o777)
            }
            PermissionSemantics::LinuxComplete => 0o755,
        };
        (libc::S_IFDIR as u32 | mode_bits, 2u32)
    } else {
        let is_readonly = (file_attributes & FILE_ATTRIBUTE_READONLY) != 0;
        // A FIFO, socket or device node made by mknod is an empty file on the host: only
        // its stored mode says what it is.
        let kind = match stored_mode.map(|mode| mode & libc::S_IFMT as u32) {
            Some(kind)
                if [S_IFIFO, S_IFSOCK, libc::S_IFCHR, S_IFBLK]
                    .iter()
                    .any(|special| *special as u32 == kind) =>
            {
                kind
            }
            _ => libc::S_IFREG as u32,
        };
        let mode_bits = match semantics {
            PermissionSemantics::LinuxSimplified
            | PermissionSemantics::LinuxSimplifiedFixedOwner => {
                // The Read-Only attribute decides writability, so the stored
                // owner-write bit gives way to it; every other permission bit
                // a chmod keeps is reported as stored.
                let write = if is_readonly { 0 } else { 0o200 };
                match stored_mode {
                    Some(mode) => write | (mode & 0o777 & !0o200),
                    None if is_readonly => default_file_mode.unwrap_or(0o644) & !0o222,
                    None => default_file_mode.unwrap_or(0o644),
                }
            }
            PermissionSemantics::LinuxComplete => 0o644,
        };
        (kind | mode_bits, info.NumberOfLinks)
    };

    let access = info.LastAccessTime as u64;
    let write = info.LastWriteTime as u64;
    let change = info.ChangeTime as u64;

    let mut st = stat64 {
        st_dev: 0,
        st_ino: ino,
        st_nlink: nlink,
        st_mode: base_mode,
        st_uid: 0,
        st_gid: 0,
        st_rdev: 0,
        st_size: size,
        st_atime: filetime_to_unix_secs(access),
        st_atime_nsec: filetime_to_unix_nsec(access),
        st_mtime: filetime_to_unix_secs(write),
        st_mtime_nsec: filetime_to_unix_nsec(write),
        st_ctime: filetime_to_unix_secs(change),
        st_ctime_nsec: filetime_to_unix_nsec(change),
        st_blksize: 4096,
        st_blocks: (size + 511) / 512,
    };

    match semantics {
        PermissionSemantics::LinuxSimplified => {
            st.st_uid = ctx.uid;
            st.st_gid = ctx.gid;
        }
        PermissionSemantics::LinuxSimplifiedFixedOwner => {
            (st.st_uid, st.st_gid) = fixed_owner.unwrap_or((ctx.uid, ctx.gid));
        }
        PermissionSemantics::LinuxComplete => {
            if let Some((uid, gid, mode)) = override_stat {
                if let Some(uid) = uid {
                    st.st_uid = uid;
                }
                if let Some(gid) = gid {
                    st.st_gid = gid;
                }
                if let Some(mode) = mode {
                    if mode & libc::S_IFMT as u32 == 0 {
                        st.st_mode = (st.st_mode & libc::S_IFMT as u32) | mode;
                    } else {
                        st.st_mode = mode;
                    }
                }
            }
        }
    }

    st
}

/// The target of the symlink `handle` is open on, as `readlink` gives it to the guest.
fn read_symlink_by_handle(handle: HANDLE) -> io::Result<Vec<u8>> {
    let mut target = match read_lx_symlink_by_handle(handle) {
        Ok(target) => target,
        // Windows' own separates by '\\', and the guest by '/'.
        Err(_) => read_link_by_handle(handle)?.replace('\\', "/").into_bytes(),
    };
    // Cap to PATH_MAX (4096) to match Linux parity exactly.
    // While Windows NT paths can be 32k, FUSE/Linux expects a max of 4096 bytes.
    target.truncate(4096);
    Ok(target)
}

fn read_lx_symlink_by_handle(handle: HANDLE) -> io::Result<Vec<u8>> {
    let mut buffer = [0u8; 16384];
    let mut bytes_returned = 0u32;

    let result = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_GET_REPARSE_POINT,
            std::ptr::null(),
            0,
            buffer.as_mut_ptr() as *mut _,
            buffer.len() as u32,
            &mut bytes_returned,
            std::ptr::null_mut(),
        )
    };

    if result == 0 || bytes_returned < 8 {
        return Err(io::Error::last_os_error());
    }

    // Inspect ReparseTag (first 4 bytes)
    let tag = u32::from_le_bytes(buffer[0..4].try_into().unwrap());
    if tag != IO_REPARSE_TAG_LX_SYMLINK as u32 {
        return Err(io::Error::other("Not an LX_SYMLINK reparse point"));
    }

    let data_len = u16::from_le_bytes(buffer[4..6].try_into().unwrap()) as usize;
    if bytes_returned < (8 + data_len) as u32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Truncated LX_SYMLINK payload",
        ));
    }

    // The version, and the target in UTF-8 with no NUL.
    match buffer[8..8 + data_len].split_first_chunk() {
        Some((version, target)) if u32::from_le_bytes(*version) == LX_SYMLINK_VERSION => {
            Ok(target.to_vec())
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Unsupported LX_SYMLINK version",
        )),
    }
}

/// The target of the Windows symlink or junction open as `handle`, as it's stored.
fn read_link_by_handle(handle: HANDLE) -> io::Result<String> {
    let mut buffer = [0u8; 16384];
    let mut returned = 0u32;
    // SAFETY: the call writes at most the size of `buffer` to it.
    let result = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_GET_REPARSE_POINT,
            ptr::null(),
            0,
            buffer.as_mut_ptr() as *mut _,
            buffer.len() as u32,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if result == 0 {
        return Err(io::Error::last_os_error());
    }
    let data = &buffer[..returned as usize];
    let malformed = || io::Error::new(io::ErrorKind::InvalidData, "Truncated reparse point");
    let half = |at: usize| {
        let bytes = data.get(at..at + 2).ok_or_else(malformed)?;
        Ok::<_, io::Error>(u16::from_le_bytes([bytes[0], bytes[1]]) as usize)
    };
    let tag = data.get(..4).ok_or_else(malformed)?;
    // The names follow the tag, the length, four offsets and lengths and, in a symlink, flags.
    let names = match u32::from_le_bytes(tag.try_into().unwrap()) {
        IO_REPARSE_TAG_SYMLINK => 20,
        IO_REPARSE_TAG_MOUNT_POINT => 16,
        _ => return Err(io::Error::other("Unsupported reparse point type")),
    };
    let start = names + half(8)?;
    let target = data.get(start..start + half(10)?).ok_or_else(malformed)?;
    let target: Vec<u16> = target
        .as_chunks::<2>()
        .0
        .iter()
        .map(|unit| u16::from_le_bytes(*unit))
        .collect();
    let target = String::from_utf16_lossy(&target);
    // An absolute one is kept as the NT path of what Win32 calls by its drive or its server.
    Ok(match target.strip_prefix(r"\??\UNC\") {
        Some(server) => format!(r"\\{server}"),
        None => target.strip_prefix(r"\??\").unwrap_or(&target).to_owned(),
    })
}

/// Make a symlink at `link` beneath `root`, to `target`, a relative path: a Windows one, to a
/// file, or the kind WSL makes, an LX symlink, where Windows refuses that. A Windows symlink
/// needs the right to make them, as `CreateSymbolicLinkW` does, or developer mode; an LX one
/// needs neither, and the guest follows both, but programs on Windows can't open an LX one.
///
/// Returns the link itself, open with `access` as well.
fn create_symlink(root: Root, target: &Path, link: &Path, access: u32) -> io::Result<HandleGuard> {
    let data = nt_symlink_data(target)?;
    let handle = HandleGuard(open_handle(
        root,
        link,
        &OpenFlags {
            desired_access: FILE_WRITE_ATTRIBUTES | DELETE | access,
            create_disposition: FILE_CREATE,
            create_options: FILE_SYNCHRONOUS_IO_NONALERT
                | FILE_OPEN_REPARSE_POINT
                | FILE_NON_DIRECTORY_FILE,
        },
    )?);
    let mut made = set_reparse_point(handle.as_raw(), IO_REPARSE_TAG_SYMLINK, &data);
    if let Err(e) = &made
        && e.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD as i32)
    {
        let mut data = LX_SYMLINK_VERSION.to_le_bytes().to_vec();
        data.extend_from_slice(target.as_os_str().as_encoded_bytes());
        made = set_reparse_point(handle.as_raw(), IO_REPARSE_TAG_LX_SYMLINK as u32, &data);
    }
    if made.is_err() {
        // An empty file otherwise, which the guest didn't ask for.
        let _ = set_delete_disposition(handle.as_raw());
    }
    made.map(|()| handle)
}

/// What a Windows symlink to `target`, a relative path, holds.
fn nt_symlink_data(target: &Path) -> io::Result<Vec<u8>> {
    let target: Vec<u8> = target
        .as_os_str()
        .encode_wide()
        .flat_map(u16::to_le_bytes)
        .collect();
    // The offsets and lengths of two names, the flags, and the name shown and the one followed.
    let len = 12 + 2 * target.len();
    if len > MAX_REPARSE_DATA_LEN {
        return Err(io::Error::from_raw_os_error(
            ERROR_FILENAME_EXCED_RANGE as i32,
        ));
    }
    let mut data = Vec::with_capacity(len);
    let size = target.len() as u16;
    for half in [size, size, 0, size] {
        data.extend_from_slice(&half.to_le_bytes());
    }
    data.extend_from_slice(&SYMLINK_FLAG_RELATIVE.to_le_bytes());
    data.extend_from_slice(&target);
    data.extend_from_slice(&target);
    Ok(data)
}

/// Make the file `handle` is open on a reparse point of the kind `tag`, holding `data`, which is
/// at most `MAX_REPARSE_DATA_LEN` long.
fn set_reparse_point(handle: HANDLE, tag: u32, data: &[u8]) -> io::Result<()> {
    let mut buffer = Vec::with_capacity(8 + data.len());
    buffer.extend_from_slice(&tag.to_le_bytes());
    // The length, and two reserved bytes.
    buffer.extend_from_slice(&(data.len() as u32).to_le_bytes());
    buffer.extend_from_slice(data);
    let mut returned = 0u32;
    // SAFETY: the call reads `buffer` and writes nothing back.
    let result = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_SET_REPARSE_POINT,
            buffer.as_ptr() as *const _,
            buffer.len() as u32,
            ptr::null_mut(),
            0,
            &mut returned,
            ptr::null_mut(),
        )
    };
    match result {
        0 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

/// The ownership and mode the WSL metadata extended attributes of `lx` hold, if any.
fn lx_metadata(lx: &FILE_STAT_LX_INFORMATION) -> Option<OverrideStat> {
    let has = |flag| lx.LxFlags & flag != 0;
    (has(LX_FILE_METADATA_HAS_UID)
        || has(LX_FILE_METADATA_HAS_GID)
        || has(LX_FILE_METADATA_HAS_MODE))
    .then(|| {
        (
            has(LX_FILE_METADATA_HAS_UID).then_some(lx.LxUid),
            has(LX_FILE_METADATA_HAS_GID).then_some(lx.LxGid),
            has(LX_FILE_METADATA_HAS_MODE).then_some(lx.LxMode),
        )
    })
}

/// The extended attributes holding the parts of `stat` that are set.
fn lx_metadata_values((uid, gid, mode): OverrideStat) -> Vec<(&'static [u8], Vec<u8>)> {
    [
        (b"$LXUID".as_slice(), uid),
        (b"$LXGID".as_slice(), gid),
        (b"$LXMOD".as_slice(), mode),
    ]
    .into_iter()
    .filter_map(|(name, value)| Some((name, value?.to_le_bytes().to_vec())))
    .collect()
}

/// The entries of an owned extended attribute list, as references.
fn ea_pairs<'a>(values: &'a [(&'static [u8], Vec<u8>)]) -> Vec<(&'a [u8], &'a [u8])> {
    values
        .iter()
        .map(|(name, value)| (*name, value.as_slice()))
        .collect()
}

/// A byte buffer aligned for the `FILE_FULL_EA_INFORMATION` and `FILE_GET_EA_INFORMATION`
/// lists that NtSetEaFile and NtQueryEaFile read and write, which must be four-byte
/// aligned: the kernel rejects a misaligned buffer with STATUS_DATATYPE_MISALIGNMENT.
struct EaBuffer {
    words: Vec<u32>,
    len: usize,
}

impl EaBuffer {
    fn with_len(len: usize) -> Self {
        let mut buffer = Self {
            words: Vec::new(),
            len: 0,
        };
        buffer.resize(len);
        buffer
    }

    fn len(&self) -> usize {
        self.len
    }

    fn resize(&mut self, len: usize) {
        let old = self.len;
        self.words.resize(len.div_ceil(mem::size_of::<u32>()), 0);
        self.len = len;
        if len > old {
            self.as_bytes_mut()[old..].fill(0);
        }
    }

    fn push(&mut self, byte: u8) {
        let len = self.len;
        self.resize(len + 1);
        self.as_bytes_mut()[len] = byte;
    }

    fn extend_from_slice(&mut self, bytes: &[u8]) {
        let len = self.len;
        self.resize(len + bytes.len());
        self.as_bytes_mut()[len..].copy_from_slice(bytes);
    }

    fn as_bytes(&self) -> &[u8] {
        // SAFETY: the first `len` bytes of `words` are initialised.
        unsafe { slice::from_raw_parts(self.words.as_ptr() as *const u8, self.len) }
    }

    fn as_bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: as `as_bytes`; this is the only mutable view.
        unsafe { slice::from_raw_parts_mut(self.words.as_mut_ptr() as *mut u8, self.len) }
    }

    fn as_ptr(&self) -> *const c_void {
        self.words.as_ptr() as *const c_void
    }

    fn as_mut_ptr(&mut self) -> *mut c_void {
        self.words.as_mut_ptr() as *mut c_void
    }
}

/// Set the extended attributes `eas` of the entry open as `handle`, which needs
/// `FILE_WRITE_EA` access. An empty value deletes the attribute.
fn set_eas(handle: HANDLE, eas: &[(&[u8], &[u8])]) -> io::Result<()> {
    debug_assert!(!eas.is_empty());
    // A FILE_FULL_EA_INFORMATION list: each entry is NextEntryOffset, Flags, EaNameLength,
    // EaValueLength, the NUL-terminated name and the value, padded to 4 bytes but the last.
    let mut buf = EaBuffer::with_len(0);
    for (i, (name, value)) in eas.iter().enumerate() {
        debug_assert!(name.len() <= u8::MAX as usize);
        debug_assert!(value.len() <= MAX_EA_VALUE_LEN);
        let start = buf.len();
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.push(0);
        buf.push(name.len() as u8);
        buf.extend_from_slice(&(value.len() as u16).to_le_bytes());
        buf.extend_from_slice(name);
        buf.push(0);
        buf.extend_from_slice(value);
        if i + 1 < eas.len() {
            let padded = buf.len().next_multiple_of(4);
            buf.resize(padded);
            let next = (padded - start) as u32;
            buf.as_bytes_mut()[start..start + 4].copy_from_slice(&next.to_le_bytes());
        }
    }

    let mut iosb: IO_STATUS_BLOCK = unsafe { mem::zeroed() };
    let status = unsafe { NtSetEaFile(handle, &mut iosb, buf.as_ptr(), buf.len() as u32) };
    if status < 0 {
        Err(nt_status_to_io_error(status))
    } else {
        Ok(())
    }
}

/// The value of extended attribute `name` of the entry open as `handle`, which needs
/// `FILE_READ_EA` access, or an empty vector when it has none.
fn query_ea(handle: HANDLE, name: &[u8]) -> io::Result<Vec<u8>> {
    Ok(query_eas(handle, &[name])?
        .into_iter()
        .next()
        .map_or_else(Vec::new, |(_, value)| value))
}

/// The `(name, value)` pairs of the extended attributes `names` of the entry open as
/// `handle`, which needs `FILE_READ_EA` access. Attributes it does not have are left out.
fn query_eas(handle: HANDLE, names: &[&[u8]]) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
    // A FILE_GET_EA_INFORMATION list: each entry is NextEntryOffset, EaNameLength and the
    // NUL-terminated name, padded to 4 bytes but the last.
    let mut list = EaBuffer::with_len(0);
    for (i, name) in names.iter().enumerate() {
        let start = list.len();
        list.extend_from_slice(&0u32.to_le_bytes());
        list.push(name.len() as u8);
        list.extend_from_slice(name);
        list.push(0);
        if i + 1 < names.len() {
            let padded = list.len().next_multiple_of(4);
            list.resize(padded);
            let next = (padded - start) as u32;
            list.as_bytes_mut()[start..start + 4].copy_from_slice(&next.to_le_bytes());
        }
    }

    let mut buf = EaBuffer::with_len(512);
    loop {
        let mut iosb: IO_STATUS_BLOCK = unsafe { mem::zeroed() };
        let status = unsafe {
            NtQueryEaFile(
                handle,
                &mut iosb,
                buf.as_mut_ptr(),
                buf.len() as u32,
                false,
                list.as_ptr(),
                list.len() as u32,
                ptr::null(),
                true,
            )
        };
        if status == STATUS_NO_EAS_ON_FILE || status == STATUS_NONEXISTENT_EA_ENTRY {
            return Ok(Vec::new());
        }
        if status == STATUS_BUFFER_OVERFLOW {
            let limit = MAX_EA_LEN.saturating_mul(names.len().max(1));
            let grown = (buf.len() * 2).min(limit);
            if grown == buf.len() {
                return Err(nt_status_to_io_error(status));
            }
            buf.resize(grown);
            continue;
        }
        if status < 0 {
            return Err(nt_status_to_io_error(status));
        }
        let returned = &buf.as_bytes()[..iosb.Information.min(buf.len())];
        return Ok(parse_ea_entries(returned));
    }
}

/// The `(name, value)` pairs in a `FILE_FULL_EA_INFORMATION` list, stopping at the first
/// entry that does not fit the bytes the file system reported.
fn parse_ea_entries(eas: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut entries = Vec::new();
    let mut pos = 0;
    while let Some(header) = eas.get(pos..pos + EA_HEADER_LEN) {
        let name_start = pos + EA_HEADER_LEN;
        let value_start = name_start + header[EA_NAME_LENGTH_OFFSET] as usize + 1;
        let value_len = u16::from_le_bytes([
            header[EA_VALUE_LENGTH_OFFSET],
            header[EA_VALUE_LENGTH_OFFSET + 1],
        ]) as usize;
        let Some(value) = eas.get(value_start..value_start + value_len) else {
            break;
        };
        entries.push((eas[name_start..value_start - 1].to_vec(), value.to_vec()));
        let next = u32::from_le_bytes(header[..mem::size_of::<u32>()].try_into().unwrap()) as usize;
        if next == 0 {
            break;
        }
        pos += next;
    }
    entries
}

/// Open the entry at `path` for extended attribute access, not the entry a symlink there
/// names: a symlink's xattrs are its own.
fn open_for_ea(root: Root, path: &Path, desired_access: u32) -> io::Result<HandleGuard> {
    open_entry(root, path, desired_access)
}

/// Set the extended attributes `eas` of the entry at `path`.
fn write_eas(root: Root, path: &Path, eas: &[(&[u8], &[u8])]) -> io::Result<()> {
    set_eas(open_for_ea(root, path, FILE_WRITE_EA)?.as_raw(), eas)
}

/// The xattrs packed in a `$KRUNXATTR` value, in the order they were written.
fn parse_xattrs(blob: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut xattrs = Vec::new();
    let mut pos = 0;
    while pos + 3 <= blob.len() {
        let name_len = blob[pos] as usize;
        let value_len = u16::from_le_bytes([blob[pos + 1], blob[pos + 2]]) as usize;
        let start = pos + 3;
        let Some(end) = start
            .checked_add(name_len + value_len)
            .filter(|end| *end <= blob.len())
        else {
            break;
        };
        xattrs.push((
            blob[start..start + name_len].to_vec(),
            blob[start + name_len..end].to_vec(),
        ));
        pos = end;
    }
    xattrs
}

/// Pack `xattrs` into a `$KRUNXATTR` value. Names must be 1..=255 bytes and values at most
/// 65535, as `check_xattr_name`, `check_secctx` and the `setxattr` value check ensure.
fn pack_xattrs(xattrs: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut blob = Vec::new();
    for (name, value) in xattrs {
        debug_assert!(!name.is_empty() && name.len() <= u8::MAX as usize);
        debug_assert!(value.len() <= MAX_EA_VALUE_LEN);
        blob.push(name.len() as u8);
        blob.extend_from_slice(&(value.len() as u16).to_le_bytes());
        blob.extend_from_slice(name);
        blob.extend_from_slice(value);
    }
    blob
}

/// Reject a security context whose packed entry `$KRUNXATTR` cannot hold.
fn check_secctx(secctx: Option<&SecContext>) -> io::Result<()> {
    let Some(secctx) = secctx else {
        return Ok(());
    };
    let name = secctx.name.as_bytes();
    // The guest must not forge `security.capability`, which is kept apart in `$KRUNCAP`.
    if is_reserved_xattr(name) {
        return Err(io::Error::from_raw_os_error(linux_errno_raw(libc::EACCES)));
    }
    // The packed entry carries a three-byte header, and its length is the value of the
    // extended attribute, itself limited to 16 bits.
    let packed_len = PACKED_XATTR_HEADER_LEN + name.len() + secctx.secctx.len();
    if name.is_empty() || name.len() > u8::MAX as usize || packed_len > MAX_EA_VALUE_LEN {
        return Err(io::Error::from_raw_os_error(linux_errno_raw(libc::E2BIG)));
    }
    Ok(())
}

/// Store ownership and mode for the entry at `path`, open as `handle` when given.
/// A security context the guest sent is stored in the same call.
fn write_new_metadata(
    root: Root,
    path: &Path,
    handle: Option<HANDLE>,
    stat: OverrideStat,
    secctx: Option<&SecContext>,
) -> io::Result<()> {
    check_secctx(secctx)?;
    let mut values = lx_metadata_values(stat);
    if let Some(secctx) = secctx {
        let xattrs = [(secctx.name.as_bytes().to_vec(), secctx.secctx.clone())];
        values.push((KRUN_XATTR_EA, pack_xattrs(&xattrs)));
    }
    let eas = ea_pairs(&values);
    let result = match handle {
        Some(h) => match set_eas(h, &eas) {
            // A handle opened for reading only lacks FILE_WRITE_EA.
            Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => {
                write_eas(root, path, &eas)
            }
            result => result,
        },
        None => write_eas(root, path, &eas),
    };
    match result {
        // A volume without extended attributes stores nothing, and the create still
        // succeeds with no stored metadata.
        Err(e) if e.raw_os_error() == Some(ERROR_EAS_NOT_SUPPORTED as i32) => Ok(()),
        result => result.map_err(win_err_to_linux),
    }
}

/// Clear suid/sgid bits from mode.
/// sgid is cleared only if group executable bit is set.
fn clear_suid_sgid(mode: u32) -> u32 {
    let mut new_mode = mode;

    // Clear suid bit
    new_mode &= !S_ISUID;

    // Clear sgid bit only if group executable bit is set
    if (mode & S_IXGRP) != 0 {
        new_mode &= !S_ISGID;
    }

    new_mode
}

/// Whether a name names the `security.capability` this backend keeps apart from the packed
/// xattrs. Linux xattr names are case-sensitive.
fn is_reserved_xattr(name: &[u8]) -> bool {
    name == SECURITY_CAPABILITY
}

/// Reject an xattr name `$KRUNXATTR` cannot frame. The guest kernel enforces the same limits.
fn check_xattr_name(name: &[u8]) -> io::Result<()> {
    if name.is_empty() {
        return Err(einval());
    }
    if name.len() > u8::MAX as usize {
        return Err(io::Error::from_raw_os_error(linux_errno_raw(libc::ERANGE)));
    }
    Ok(())
}

fn enodata() -> io::Error {
    io::Error::from_raw_os_error(linux_errno_raw(libc::ENODATA))
}

#[derive(Clone, Copy)]
struct OpenFlags {
    desired_access: u32,
    create_disposition: u32,
    create_options: u32,
}

impl OpenFlags {
    /// The access to ask for: a handle for synchronous I/O needs SYNCHRONIZE as well.
    fn access(&self) -> u32 {
        match self.create_options & FILE_SYNCHRONOUS_IO_NONALERT {
            0 => self.desired_access,
            _ => self.desired_access | SYNCHRONIZE,
        }
    }

    fn for_opener(&self) -> FsOpen {
        FsOpen {
            access: self.access(),
            disposition: self.create_disposition,
            options: self.create_options,
        }
    }
}

/// Opens an entry itself to ask what it is. The right to list a directory gives this much of
/// everything in it, and no more: SYNCHRONIZE is the entry's own to give. So the handle is not
/// one for synchronous I/O, which the calls that query a file's information don't need.
const TO_IDENTIFY: OpenFlags = OpenFlags {
    desired_access: FILE_READ_ATTRIBUTES,
    create_disposition: FILE_OPEN,
    create_options: FILE_OPEN_REPARSE_POINT,
};

fn parse_linux_open_flags(linux_flags: i32, writeback: bool) -> OpenFlags {
    let mut access = 0u32;
    let mut disposition = FILE_OPEN;
    let mut options = FILE_SYNCHRONOUS_IO_NONALERT;

    let mut flags = linux_flags;

    // When writeback caching is on the kernel may read from O_WRONLY files.
    // However on Windows, we need to open the file for reading and writing.
    if writeback && (flags & 0b11) == 1 {
        flags = (flags & !0b11) | 2;
    }
    match flags & 0b11 {
        0 => access |= GENERIC_READ,
        1 => access |= GENERIC_WRITE | FILE_READ_ATTRIBUTES,
        2 => access |= GENERIC_READ | GENERIC_WRITE,
        _ => {}
    }

    if flags & LINUX_O_CREAT != 0 {
        if flags & LINUX_O_EXCL != 0 {
            disposition = FILE_CREATE;
        } else {
            disposition = FILE_OPEN_IF;
        }
    }
    // The O_TRUNC dispositions overwrite by replacing the file, which drops the extended
    // attributes holding its Linux metadata. Callers truncate the opened file instead,
    // which like Linux asks for write access whatever mode the guest opened it with.
    if flags & LINUX_O_TRUNC != 0 {
        access |= GENERIC_WRITE;
    }

    if flags & LINUX_O_NOFOLLOW != 0 {
        options |= FILE_OPEN_REPARSE_POINT;
    }
    if flags & LINUX_O_DIRECTORY != 0 {
        options |= FILE_DIRECTORY_FILE;
    }

    OpenFlags {
        desired_access: access,
        create_disposition: disposition,
        create_options: options,
    }
}

/// Open the file at `path` beneath `root` via NtCreateFile with case-sensitive semantics.
fn open_handle(root: Root, path: &Path, flags: &OpenFlags) -> io::Result<HANDLE> {
    open_handle_reporting_creation(root, path, flags).map(|(h, _)| h)
}

/// Like `open_handle`, also telling whether the call created the file.
fn open_handle_reporting_creation(
    root: Root,
    path: &Path,
    flags: &OpenFlags,
) -> io::Result<(HANDLE, bool)> {
    let name = ObjectName::new(root.dir, path)?;
    if let Some(opener) = root.opener {
        let opened = opener
            .open(path, &flags.for_opener())
            .map_err(opener_error)?;
        return Ok((opened.handle.into_raw_handle(), opened.created));
    }
    let mut iosb: IO_STATUS_BLOCK = unsafe { mem::zeroed() };
    let mut handle: HANDLE = INVALID_HANDLE_VALUE;

    let status = unsafe {
        NtCreateFile(
            &mut handle,
            flags.access(),
            &name.attributes,
            &mut iosb,
            std::ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            flags.create_disposition,
            flags.create_options,
            std::ptr::null(),
            0,
        )
    };

    if status >= 0 {
        Ok((handle, iosb.Information == FILE_CREATED))
    } else {
        Err(nt_status_to_io_error(status))
    }
}

/// Open an existing file by its NTFS file index, on the volume of `root`.
fn open_by_id(root: Root, file_index: u64, flags: &OpenFlags) -> io::Result<HANDLE> {
    if let Some(opener) = root.opener {
        let opened = opener.open_id(file_index, &flags.for_opener());
        return Ok(opened.map_err(opener_error)?.handle.into_raw_handle());
    }
    let id_bytes = file_index.to_le_bytes();
    let mut us = UNICODE_STRING {
        Length: 8,
        MaximumLength: 8,
        Buffer: id_bytes.as_ptr() as *mut u16,
    };

    let oa = OBJECT_ATTRIBUTES {
        Length: mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: root.dir,
        ObjectName: &mut us,
        Attributes: 0,
        SecurityDescriptor: std::ptr::null(),
        SecurityQualityOfService: std::ptr::null(),
    };

    let mut iosb: IO_STATUS_BLOCK = unsafe { mem::zeroed() };
    let mut handle: HANDLE = INVALID_HANDLE_VALUE;

    let status = unsafe {
        NtCreateFile(
            &mut handle,
            flags.access(),
            &oa,
            &mut iosb,
            std::ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            flags.create_disposition,
            flags.create_options | FILE_OPEN_BY_FILE_ID,
            std::ptr::null(),
            0,
        )
    };

    if status >= 0 {
        Ok(handle)
    } else {
        Err(nt_status_to_io_error(status))
    }
}

/// Open a child entry relative to a parent handle by name.
fn open_relative(parent_handle: HANDLE, name: &CStr, flags: &OpenFlags) -> io::Result<HANDLE> {
    // The callers pass this function's errors through win_err_to_linux, so a refused name is
    // reported as the Windows code that it maps to EINVAL.
    if check_name(name).is_err() {
        return Err(io::Error::from_raw_os_error(ERROR_INVALID_NAME as i32));
    }
    // Before the open, which may create, truncate or delete what the name reaches.
    if is_short_name_shape(name.to_bytes()) {
        let own = own_entry(parent_handle, &name.to_string_lossy())?;
        if own.is_some_and(|own| !own.as_bytes().eq_ignore_ascii_case(name.to_bytes())) {
            return Err(io::Error::from_raw_os_error(ERROR_FILE_NOT_FOUND as i32));
        }
    }
    open_handle(Root::unaided(parent_handle), &cstr_to_path(name), flags)
}

/// A directory to open an entry of.
enum Parent<'a> {
    /// Wherever the directory is now.
    Open(HandleGuard),
    /// An opener takes no other handle than its own: it's told the path.
    At(Root<'a>, Arc<PathBuf>),
}

impl Parent<'_> {
    /// Open the entry `name`. Fails with the guest's errno.
    fn open(&self, name: &CStr, flags: &OpenFlags) -> io::Result<HANDLE> {
        match self {
            Self::Open(dir) => open_relative(dir.as_raw(), name, flags),
            Self::At(root, dir) => open_handle(*root, &child_path(*root, dir, name)?, flags),
        }
        .map_err(win_err_to_linux)
    }
}

/// Duplicate a handle within this process, with the same access rights.
fn duplicate_handle(handle: HANDLE) -> io::Result<HANDLE> {
    const DUPLICATE_SAME_ACCESS: u32 = 2;
    let current_process = unsafe { windows_sys::Win32::System::Threading::GetCurrentProcess() };
    let mut dup_h: HANDLE = INVALID_HANDLE_VALUE;

    let res = unsafe {
        windows_sys::Win32::Foundation::DuplicateHandle(
            current_process,
            handle,
            current_process,
            &mut dup_h,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };

    if res != 0 {
        Ok(dup_h)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Give the entry open as `handle` the name `path` beneath `root`: instead of its own, or for
/// `FileLinkInformation`, whose structure is the same, as another. `flags` are
/// `FileRenameInformationEx`'s; the other classes know only `FILE_RENAME_REPLACE_IF_EXISTS`.
fn name_by_handle(
    handle: HANDLE,
    root: Root,
    path: &Path,
    class: i32,
    flags: u32,
) -> io::Result<()> {
    if let Some(opener) = root.opener {
        // SAFETY: the caller has it open.
        let file = unsafe { BorrowedHandle::borrow_raw(handle) };
        return opener.name(file, path, class, flags).map_err(opener_error);
    }
    let name = nt_name(root.dir, path);
    let name = name.as_slice();
    let offset = mem::offset_of!(FILE_RENAME_INFORMATION, FileName);
    let len = offset + mem::size_of_val(name);
    // Words of u64 keep the buffer aligned for the structure, and hold at least all of it.
    let size = len.max(mem::size_of::<FILE_RENAME_INFORMATION>());
    let mut buf = vec![0u64; size.div_ceil(mem::size_of::<u64>())];
    let info = buf.as_mut_ptr() as *mut FILE_RENAME_INFORMATION;
    // SAFETY: the buffer holds the structure and the name after it. The other classes read the
    // flags' first byte as whether to replace.
    unsafe {
        (*info).Anonymous.Flags = flags;
        (*info).RootDirectory = root.dir;
        (*info).FileNameLength = mem::size_of_val(name) as u32;
        ptr::copy_nonoverlapping(
            name.as_ptr(),
            ptr::addr_of_mut!((*info).FileName) as *mut u16,
            name.len(),
        );
    }
    let mut iosb: IO_STATUS_BLOCK = unsafe { mem::zeroed() };
    let status = unsafe {
        NtSetInformationFile(
            handle,
            &mut iosb,
            buf.as_ptr() as *const c_void,
            size as u32,
            class,
        )
    };
    if status >= 0 {
        Ok(())
    } else {
        Err(nt_status_to_io_error(status))
    }
}

/// Give the entry `handle` names the name `path`, which must not exist.
fn rename_by_handle(handle: HANDLE, root: Root, path: &Path) -> io::Result<()> {
    name_by_handle(handle, root, path, FileRenameInformation, 0)
}

/// Rename the entry open as `handle` to `new` beneath `root`. As `std::fs::rename`, which takes
/// only full paths: `new` is replaced if it's there, also when it is read-only or open elsewhere,
/// as far as POSIX semantics allow it.
fn rename_entry(handle: HANDLE, root: Root, new: &Path) -> io::Result<()> {
    let replace = FILE_RENAME_REPLACE_IF_EXISTS;
    match name_by_handle(handle, root, new, FileRenameInformation, replace) {
        Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => name_by_handle(
            handle,
            root,
            new,
            FileRenameInformationEx,
            replace | FILE_RENAME_POSIX_SEMANTICS,
        )
        .map_err(|posix| match posix.raw_os_error() {
            Some(code) if code == ERROR_DIR_NOT_EMPTY as i32 => posix,
            _ => e,
        }),
        result => result,
    }
}

/// Exchange the names of the entries open as `old` and `new`, which are at `old_path` and
/// `new_path`.
fn exchange_entries(
    root: Root,
    old: HANDLE,
    old_path: &Path,
    new: HANDLE,
    new_path: &Path,
) -> io::Result<()> {
    if let Some(opener) = root.opener {
        // SAFETY: the caller has both open.
        let (old, new) = unsafe {
            (
                BorrowedHandle::borrow_raw(old),
                BorrowedHandle::borrow_raw(new),
            )
        };
        return opener
            .exchange(old, old_path, new, new_path)
            .map_err(opener_error);
    }
    // Atomic exchange is not natively supported by the base Win32 API without TxF;
    // emulate via a temporary file exchange sequence, on files both open before it.
    let tmp = new_path.with_extension(".__exchange_tmp__");
    rename_entry(new, root, &tmp)?;
    if let Err(e) = rename_entry(old, root, new_path) {
        let _ = rename_entry(new, root, new_path); // Rollback
        return Err(e);
    }
    rename_entry(new, root, old_path)
}

/// Remove the entry at `path`, itself and not what a symlink there leads to.
fn remove_entry(root: Root, path: &Path) -> io::Result<()> {
    set_delete_disposition(open_entry(root, path, DELETE)?.as_raw())
}

/// Open the entry at `path` itself, not what a symlink there leads to.
fn open_entry(root: Root, path: &Path, desired_access: u32) -> io::Result<HandleGuard> {
    open_handle(
        root,
        path,
        &OpenFlags {
            desired_access,
            create_disposition: FILE_OPEN,
            create_options: FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
        },
    )
    .map(HandleGuard)
}

/// Mark an open handle for deletion, with POSIX semantics where the volume
/// has them: the name goes at once, even while other handles hold the file
/// open, as an unlink does on Linux. Without them the name stays until the
/// last handle closes, and its directory cannot be removed until then.
fn set_delete_disposition(handle: HANDLE) -> io::Result<()> {
    let info_ex = FILE_DISPOSITION_INFORMATION_EX {
        Flags: FILE_DISPOSITION_DELETE | FILE_DISPOSITION_POSIX_SEMANTICS,
    };
    let mut iosb: IO_STATUS_BLOCK = unsafe { mem::zeroed() };
    let status = unsafe {
        NtSetInformationFile(
            handle,
            &mut iosb,
            &info_ex as *const _ as *const core::ffi::c_void,
            mem::size_of::<FILE_DISPOSITION_INFORMATION_EX>() as u32,
            FileDispositionInformationEx,
        )
    };
    match status {
        status if status >= 0 => return Ok(()),
        // An older Windows 10, or a filesystem other than NTFS, may not know
        // the class.
        STATUS_INVALID_INFO_CLASS | STATUS_INVALID_PARAMETER | STATUS_NOT_SUPPORTED => {}
        status => return Err(nt_status_to_io_error(status)),
    }

    let info = FILE_DISPOSITION_INFORMATION { DeleteFile: true };
    let mut iosb: IO_STATUS_BLOCK = unsafe { mem::zeroed() };

    let status = unsafe {
        NtSetInformationFile(
            handle,
            &mut iosb,
            &info as *const _ as *const c_void,
            mem::size_of::<FILE_DISPOSITION_INFORMATION>() as u32,
            FileDispositionInformation,
        )
    };

    if status >= 0 {
        Ok(())
    } else {
        Err(nt_status_to_io_error(status))
    }
}

/// The directory a share serves, open for as long as anything serves it. The handle has only the
/// right to read the directory's attributes, which every open beneath it can start from.
pub struct SharedRoot {
    dir: HandleGuard,
    /// Asked for what is in the directory, and for the directory itself by its path or ID.
    opener: Option<Arc<dyn FsOpener>>,
}

impl fmt::Debug for SharedRoot {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("SharedRoot")
            .field("dir", &self.dir)
            .field("opener", &self.opener.is_some())
            .finish()
    }
}

// A HANDLE may be used from any thread.
unsafe impl Send for SharedRoot {}
unsafe impl Sync for SharedRoot {}

impl SharedRoot {
    /// Open the directory `path`, which may not be a reparse point (symlink or junction).
    pub fn open(path: &Path) -> io::Result<Self> {
        let root = open_entry(
            Root::unaided(ptr::null_mut()),
            &verbatim(path),
            FILE_READ_ATTRIBUTES,
        )?;
        let info = get_file_info_by_handle(root.as_raw())?;
        if (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(linux_error(io::Error::other(
                "Reparse point detected — path is not safe",
            )));
        }
        #[cfg(not(test))]
        let opener = None;
        #[cfg(test)]
        let opener = tests::opener_of_the_run(&root);
        Ok(Self { dir: root, opener })
    }

    /// The directory open as `dir`, with at least the right to read its attributes. Fails with
    /// `ENOTDIR` if it's a file or a reparse point.
    ///
    /// With an `opener`, what is in it is reached only through that.
    pub fn from_handle(dir: OwnedHandle, opener: Option<Arc<dyn FsOpener>>) -> io::Result<Self> {
        let root = HandleGuard(dir.into_raw_handle());
        let info = get_file_info_by_handle(root.as_raw())?;
        let kind = FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT;
        if info.FileAttributes & kind != FILE_ATTRIBUTE_DIRECTORY {
            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
        }
        Ok(Self { dir: root, opener })
    }

    fn as_raw(&self) -> HANDLE {
        self.dir.as_raw()
    }

    fn as_root(&self) -> Root<'_> {
        Root {
            dir: self.as_raw(),
            opener: self.opener.as_deref(),
        }
    }
}

/// Set file attributes together with access and modification times in a
/// single metadata update. `None` leaves the corresponding field untouched.
fn set_file_basic_info(
    h: HANDLE,
    attributes: Option<u32>,
    atime: Option<u64>,
    mtime: Option<u64>,
) -> io::Result<()> {
    let info = FILE_BASIC_INFO {
        CreationTime: 0,
        LastAccessTime: atime.map_or(0, |v| v as i64),
        LastWriteTime: mtime.map_or(0, |v| v as i64),
        ChangeTime: 0,
        // Zero means "unchanged" here, so an empty attribute set must be
        // spelled FILE_ATTRIBUTE_NORMAL.
        FileAttributes: match attributes {
            Some(0) => FILE_ATTRIBUTE_NORMAL,
            Some(attrs) => attrs,
            None => 0,
        },
    };

    let res = unsafe {
        SetFileInformationByHandle(
            h,
            FileBasicInfo,
            &info as *const _ as *const c_void,
            mem::size_of::<FILE_BASIC_INFO>() as u32,
        )
    };
    if res == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn set_file_size_by_handle(h: HANDLE, size: i64) -> io::Result<()> {
    let info = FILE_END_OF_FILE_INFO { EndOfFile: size };
    let res = unsafe {
        SetFileInformationByHandle(
            h,
            FileEndOfFileInfo,
            &info as *const _ as *const c_void,
            mem::size_of::<FILE_END_OF_FILE_INFO>() as u32,
        )
    };
    if res == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn forget_one(
    inodes: &mut MultikeyBTreeMap<Inode, InodeAltKey, Arc<InodeData>>,
    inode: Inode,
    count: u64,
) {
    if let Some(data) = inodes.get(&inode) {
        // Acquiring the write lock on the inode map prevents new lookups from incrementing the
        // refcount but there is the possibility that a previous lookup already acquired a
        // reference to the inode data and is in the process of updating the refcount so we need
        // to loop here until we can decrement successfully.
        loop {
            let refcount = data.refcount.load(Ordering::Relaxed);

            // Saturating sub because it doesn't make sense for a refcount to go below zero and
            // we don't want misbehaving clients to cause integer overflow.
            let new_count = refcount.saturating_sub(count);

            // Synchronizes with the acquire load in `do_lookup`.
            if data
                .refcount
                .compare_exchange(refcount, new_count, Ordering::Release, Ordering::Relaxed)
                .unwrap()
                == refcount
            {
                if new_count == 0 {
                    // We just removed the last refcount for this inode. There's no need for an
                    // acquire fence here because we hold a write lock on the inode map and any
                    // thread that is waiting to do a forget on the same inode will have to wait
                    // until we release the lock. So there's is no other release store for us to
                    // synchronize with before deleting the entry.
                    inodes.remove(&inode);
                }
                break;
            }
        }
    }
}

pub struct PassthroughFs {
    inodes: RwLock<MultikeyBTreeMap<Inode, InodeAltKey, Arc<InodeData>>>,
    inode_alloc: Arc<InodeAllocator>,

    next_handle: AtomicU64,

    dir_caches: RwLock<BTreeMap<Handle, Mutex<Vec<CachedDirEntry>>>>,

    /// The root directory, which every file is opened from, by its path beneath it or its ID.
    root: Arc<SharedRoot>,
    /// File IDs only resolve on this volume.
    root_volume_serial: u32,

    writeback: AtomicBool,
    announce_submounts: AtomicBool,
    cfg: Config,

    /// Guest file handles currently open, per inode.
    open_files: Mutex<BTreeMap<Inode, Vec<Handle>>>,
}

// Windows HANDLEs (*mut c_void) are thread-safe to move and share across OS threads.
unsafe impl Send for PassthroughFs {}
unsafe impl Sync for PassthroughFs {}

impl PassthroughFs {
    pub fn new(cfg: Config, inode_alloc: Arc<InodeAllocator>) -> io::Result<Self> {
        let root = match &cfg.root {
            Some(root) => root.clone(),
            None => Arc::new(SharedRoot::open(&cfg.root_dir)?),
        };
        // Removed since it was opened, though the handle still reaches it.
        if get_file_info_by_handle_compat(root.as_raw())?.NumberOfLinks == 0 {
            return Err(io::Error::from_raw_os_error(ERROR_FILE_NOT_FOUND as i32));
        }
        let root_volume_serial = get_volume_serial_by_handle(root.as_raw())?;

        Ok(PassthroughFs {
            inodes: RwLock::new(MultikeyBTreeMap::new()),
            inode_alloc,
            next_handle: AtomicU64::new(1),
            dir_caches: RwLock::new(BTreeMap::new()),
            root,
            root_volume_serial,
            writeback: AtomicBool::new(false),
            announce_submounts: AtomicBool::new(false),
            cfg,
            open_files: Mutex::new(BTreeMap::new()),
        })
    }

    fn inode_data(&self, inode: Inode) -> io::Result<Arc<InodeData>> {
        self.inodes
            .read()
            .unwrap()
            .get(&inode)
            .cloned()
            .ok_or_else(ebadf)
    }

    /// The data of `inode` as the directory a request names an entry of: refused, as
    /// `ENOTDIR`, when it is a symlink.
    fn parent_data(&self, inode: Inode) -> io::Result<Arc<InodeData>> {
        let data = self.inode_data(inode)?;
        if data.is_symlink {
            return Err(io::Error::from_raw_os_error(linux_errno_raw(libc::ENOTDIR)));
        }
        Ok(data)
    }

    fn parent_path(&self, inode: Inode) -> io::Result<Arc<PathBuf>> {
        Ok(self.parent_data(inode)?.get_path())
    }

    /// Open the existing file `data` is: by its ID when it lives on the root's volume, or else by
    /// the path it was last at, if that still leads to it.
    ///
    /// The path may lead elsewhere since, for one to a link the guest put there: what that leads
    /// to isn't opened, nor another file. Fails as refused, not as missing, where the ID is and
    /// the path no longer leads to the file: it's there.
    fn open_inode(&self, data: &InodeData, flags: &OpenFlags) -> io::Result<HANDLE> {
        let root = self.root.as_root();
        let flags = OpenFlags {
            create_disposition: FILE_OPEN,
            ..*flags
        };
        let mut refused = None;
        if data.volume_serial == self.root_volume_serial {
            match open_by_id(root, data.file_index, &flags) {
                // An opener's answer, which isn't about this process's rights.
                Err(e) if is_denied(&e) && root.opener.is_some() => return Err(e),
                Err(e) if is_denied(&e) => refused = Some(e),
                Err(_) => {}
                opened => return opened,
            }
        }
        // A junction leads to another directory, with an ID of its own.
        let follows = data.is_mount_point && flags.create_options & FILE_OPEN_REPARSE_POINT == 0;
        let by_path = OpenFlags {
            create_options: match follows {
                true => flags.create_options,
                false => flags.create_options | FILE_OPEN_REPARSE_POINT,
            },
            ..flags
        };
        let opened = open_handle(root, &data.get_path(), &by_path)
            .map(HandleGuard)
            .and_then(
                |opened| match follows || is_file(opened.as_raw(), data.file_index)? {
                    true => Ok(opened.into_raw()),
                    false => Err(io::Error::from_raw_os_error(ERROR_FILE_NOT_FOUND as i32)),
                },
            );
        match (opened, refused) {
            (Err(_), Some(refused)) => {
                LAST_STATUS.set(STATUS_ACCESS_DENIED);
                Err(refused)
            }
            (opened, _) => opened,
        }
    }

    /// Open the directory `data` for what is in it.
    fn open_parent(&self, data: &InodeData) -> io::Result<Parent<'_>> {
        let root = self.root.as_root();
        if root.opener.is_some() {
            return Ok(Parent::At(root, data.get_path()));
        }
        let list = OpenFlags {
            desired_access: GENERIC_READ,
            create_disposition: FILE_OPEN,
            create_options: FILE_SYNCHRONOUS_IO_NONALERT | FILE_DIRECTORY_FILE,
        };
        let dir = self.open_inode(data, &list).map_err(win_err_to_linux)?;
        Ok(Parent::Open(HandleGuard(dir)))
    }

    /// Open the entry of `data` for extended attribute access, not the entry a symlink
    /// there names: a symlink's xattrs are its own.
    ///
    /// A handle the guest holds open is duplicated when it grants `desired_access`, which
    /// costs less than an open. Not every one does: a handle opened read-only lacks
    /// FILE_WRITE_EA, so an fchmod() through it opens the file.
    ///
    /// Not by its path alone: once a rename replaced the file, or an unlink took its name,
    /// while the guest holds it open, the path leads to another file or to none.
    fn open_inode_for_ea(&self, data: &InodeData, desired_access: u32) -> io::Result<HandleGuard> {
        if let Some(guard) = self.dup_open_file(data.inode, desired_access) {
            return Ok(guard);
        }
        let flags = OpenFlags {
            desired_access,
            create_disposition: FILE_OPEN,
            create_options: FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
        };
        self.open_inode(data, &flags).map(HandleGuard)
    }

    /// Set the extended attributes `eas` of the entry of `data`.
    fn write_inode_eas(&self, data: &InodeData, eas: &[(&[u8], &[u8])]) -> io::Result<()> {
        set_eas(self.open_inode_for_ea(data, FILE_WRITE_EA)?.as_raw(), eas)
    }

    /// The ownership and mode stored for the entry of `data` in its WSL metadata extended
    /// attributes. Queried by name, which costs a fraction of an open, when that name still
    /// leads to the entry.
    fn read_metadata(&self, data: &InodeData) -> OverrideStat {
        let lx = match get_lx_info_by_name(self.root.as_root(), &data.get_path()) {
            Ok(Some(lx)) if lx.FileId as u64 == data.file_index => Some(lx),
            // The file system cannot answer by name.
            Ok(None) => None,
            // The name leads to another file, or to none.
            _ => self
                .open_inode_for_ea(data, FILE_READ_ATTRIBUTES | FILE_READ_EA)
                .and_then(|h| get_lx_info_by_handle(h.as_raw()))
                .ok(),
        };
        lx.and_then(|lx| lx_metadata(&lx))
            .unwrap_or((None, None, None))
    }

    /// As `read_metadata`, from `handle`, open on the entry, if it has the right to read them.
    fn read_metadata_through(&self, data: &InodeData, handle: Option<HANDLE>) -> OverrideStat {
        match handle.map(get_lx_info_by_handle) {
            Some(Ok(lx)) => lx_metadata(&lx).unwrap_or_default(),
            _ => self.read_metadata(data),
        }
    }

    /// Rename `old_path` over `new_path`, an entry of `newdir`, after `rename_entry` was
    /// refused. Returns `Ok(false)`, having changed nothing, unless `new_path` names a file
    /// the guest holds open.
    ///
    /// The guest's files are opened by their file ID, and NTFS refuses to replace a file
    /// while a handle opened by its file ID is open, even with a POSIX rename. It still lets
    /// that file be renamed and deleted. So move the file aside to a name of its own, rename
    /// the source onto the name, then delete the file with POSIX semantics, as replacing it
    /// would have. Unlike a rename, this is not atomic: between the first two steps no entry
    /// has the name. Both files are opened before, so that only the renames fall in between.
    fn replace_open_file(
        &self,
        newdir: &InodeData,
        old_path: &Path,
        new_path: &Path,
    ) -> io::Result<bool> {
        // Neither may be a directory, which a file cannot replace, nor be replaced by one.
        let root = self.root.as_root();
        let open_file = |path: &Path| {
            open_handle(
                root,
                path,
                &OpenFlags {
                    desired_access: DELETE | FILE_READ_ATTRIBUTES,
                    create_disposition: FILE_OPEN,
                    create_options: FILE_SYNCHRONOUS_IO_NONALERT
                        | FILE_OPEN_REPARSE_POINT
                        | FILE_NON_DIRECTORY_FILE,
                },
            )
            .map(HandleGuard)
        };
        let Ok(target) = open_file(new_path) else {
            return Ok(false);
        };
        let Ok(info) = get_file_info_by_handle(target.as_raw()) else {
            return Ok(false);
        };
        // A replace refuses a READONLY file, and so does this.
        if info.FileAttributes & FILE_ATTRIBUTE_READONLY != 0
            || !self.guest_holds_open(newdir, target.as_raw(), &info)
        {
            return Ok(false);
        }
        let Ok(source) = open_file(old_path) else {
            return Ok(false);
        };

        let aside = new_path.with_file_name(format!(".krun-replaced-{:016x}", info.FileId as u64));
        if rename_by_handle(target.as_raw(), root, &aside).is_err() {
            return Ok(false);
        }
        if let Err(e) = rename_by_handle(source.as_raw(), root, new_path) {
            if let Err(e) = rename_by_handle(target.as_raw(), root, new_path) {
                error!("rename: restore {}: {e}", new_path.display());
            }
            return Err(e);
        }
        if let Err(e) = set_delete_disposition(target.as_raw()) {
            error!("rename: delete {}: {e}", aside.display());
        }
        Ok(true)
    }

    /// Whether the guest holds open the file of `dir` that `handle`, described by `info`,
    /// names.
    fn guest_holds_open(&self, dir: &InodeData, handle: HANDLE, info: &FileInfo) -> bool {
        let volume_serial = if dir.is_mount_point {
            match get_volume_serial_by_handle(handle) {
                Ok(serial) => serial,
                Err(_) => return false,
            }
        } else {
            dir.volume_serial
        };
        let key = InodeAltKey {
            file_index: info.FileId as u64,
            volume_serial,
        };
        let Some(inode) = self
            .inodes
            .read()
            .unwrap()
            .get_alt(&key)
            .map(|data| data.inode)
        else {
            return false;
        };
        self.open_files
            .lock()
            .unwrap()
            .get(&inode)
            .is_some_and(|handles| !handles.is_empty())
    }

    fn inode_path(&self, inode: Inode) -> io::Result<Arc<PathBuf>> {
        Ok(self.inode_data(inode)?.get_path())
    }

    /// Point the cached paths a rename moved from `old` to `new` at their new
    /// names. The guest keeps the inode it held before the rename, so without
    /// this a path-based operation on the moved entry, or on a child of a moved
    /// directory, would use the name it had before the rename and fail.
    fn update_paths_after_rename(&self, moves: &[(&Path, &Path)]) {
        let inodes = self.inodes.read().unwrap();
        for data in inodes.values() {
            let path = data.get_path();
            let Some(&(old, new)) = moves.iter().find(|(old, _)| path.starts_with(old)) else {
                continue;
            };
            let rest = path.strip_prefix(old).unwrap_or(Path::new(""));
            let target = if rest.as_os_str().is_empty() {
                new.to_path_buf()
            } else {
                new.join(rest)
            };
            data.update_path_if_changed(&target);
        }
    }

    /// The attributes of `data`, from `info` queried on `handle`, or by name when there is no
    /// handle.
    fn attr_of(
        &self,
        ctx: &Context,
        data: &InodeData,
        info: &FileInfo,
        handle: Option<HANDLE>,
        stored: Stored,
    ) -> stat64 {
        let override_stat = Some(match stored {
            Stored::Known(stat) => stat,
            Stored::Unknown => {
                data.override_stat(info.ChangeTime, || self.read_metadata_through(data, handle))
            }
        });
        build_stat64(
            ctx,
            self.cfg.semantics,
            self.cfg.fixed_owner,
            self.cfg.default_file_mode,
            info,
            data.inode,
            handle,
            override_stat,
        )
    }

    /// Drop `security.capability` and the suid/sgid bits, as a write or truncating open by
    /// an unprivileged guest process requires.
    fn kill_priv(&self, data: &InodeData) {
        if !matches!(self.cfg.semantics, PermissionSemantics::LinuxComplete)
            || data.privs_dropped.swap(true, Ordering::Relaxed)
        {
            return;
        }

        let mut values = vec![(KRUN_CAP_EA, Vec::new())];
        if let (_, _, Some(mode)) = self.read_metadata(data) {
            let new_mode = clear_suid_sgid(mode);
            if new_mode != mode {
                values.push((b"$LXMOD".as_slice(), new_mode.to_le_bytes().to_vec()));
            }
        }
        // A volume without extended attributes stores no privileges to drop; treating the
        // failure as success keeps every later write from retrying it.
        if let Err(e) = self.write_inode_eas(data, &ea_pairs(&values))
            && e.raw_os_error() != Some(ERROR_EAS_NOT_SUPPORTED as i32)
        {
            error!("drop privileges for inode {}: {e}", data.inode);
            data.privs_dropped.store(false, Ordering::Relaxed);
        }
    }

    fn do_lookup(&self, ctx: &Context, parent: Inode, name: &CStr) -> io::Result<Entry> {
        let name_bytes = name.to_bytes();
        if name_bytes == b"." {
            let (attr, _) = self.do_getattr(ctx, parent, None)?;
            return Ok(Entry {
                inode: parent,
                generation: 0,
                attr,
                attr_flags: 0,
                attr_timeout: self.cfg.attr_timeout,
                entry_timeout: self.cfg.entry_timeout,
            });
        }
        if name_bytes == b".." {
            let parent_data = self.parent_data(parent)?;
            let grand_parent = parent_data.parent_inode;
            let (attr, _) = self.do_getattr(ctx, grand_parent, None)?;
            return Ok(Entry {
                inode: grand_parent,
                generation: 0,
                attr,
                attr_flags: 0,
                attr_timeout: self.cfg.attr_timeout,
                entry_timeout: self.cfg.entry_timeout,
            });
        }
        let parent_data = self.parent_data(parent)?;
        let child_path = child_path(self.root.as_root(), &parent_data.get_path(), name)?;

        // A child of a mount point needs a handle to learn its volume, and a symlink one to
        // read its target.
        let mut known = None;
        if !parent_data.is_mount_point
            && let Some((info, stored)) =
                query_by_name(self.root.as_root(), &child_path).map_err(win_err_to_linux)?
        {
            let stored = stored.unwrap_or_default();
            if info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
                return self.entry_from_info(
                    ctx,
                    parent,
                    &parent_data,
                    &child_path,
                    &info,
                    parent_data.volume_serial,
                    None,
                    Stored::Known(stored),
                );
            }
            known = Some(stored);
        }

        let flags = OpenFlags {
            desired_access: FILE_READ_ATTRIBUTES,
            create_disposition: FILE_OPEN,
            create_options: FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
        };
        let handle = HandleGuard(
            open_handle(self.root.as_root(), &child_path, &flags).map_err(win_err_to_linux)?,
        );
        self.entry_from_handle(
            ctx,
            parent,
            &parent_data,
            &child_path,
            handle.as_raw(),
            known,
        )
    }

    /// Register the child opened as `handle` and build its entry. `handle`
    /// must refer to `child_path` itself, not to a reparse point's target.
    /// `known_override` spares reading back an override_stat just written.
    fn entry_from_handle(
        &self,
        ctx: &Context,
        parent: Inode,
        parent_data: &InodeData,
        child_path: &Path,
        handle: HANDLE,
        known_override: Option<OverrideStat>,
    ) -> io::Result<Entry> {
        let file_info = get_file_info_by_handle(handle).map_err(win_err_to_linux)?;
        let volume_serial = if parent_data.is_mount_point {
            // Fail rather than guess: a wrong serial would let file indexes
            // from two volumes collide in the inode map.
            get_volume_serial_by_handle(handle).map_err(win_err_to_linux)?
        } else {
            parent_data.volume_serial
        };
        self.entry_from_info(
            ctx,
            parent,
            parent_data,
            child_path,
            &file_info,
            volume_serial,
            Some(handle),
            known_override.map_or(Stored::Unknown, Stored::Known),
        )
    }

    /// Register the child described by `file_info` and build its entry.
    #[allow(clippy::too_many_arguments)]
    fn entry_from_info(
        &self,
        ctx: &Context,
        parent: Inode,
        parent_data: &InodeData,
        child_path: &Path,
        file_info: &FileInfo,
        volume_serial: u32,
        handle: Option<HANDLE>,
        stored: Stored,
    ) -> io::Result<Entry> {
        let alt_key = InodeAltKey {
            file_index: file_info.FileId as u64,
            volume_serial,
        };

        let data = {
            let handle_existing = |existing: &Arc<InodeData>| {
                existing.refcount.fetch_add(1, Ordering::Acquire);
                existing.update_path_if_changed(child_path);
                Arc::clone(existing)
            };

            let map = self.inodes.read().unwrap();
            if let Some(existing) = map.get_alt(&alt_key) {
                handle_existing(existing)
            } else {
                drop(map);

                let mut write_map = self.inodes.write().unwrap();

                // To avoid a potential race when 2 threads tries to lookup for the same file
                // we check again the existance of the entry after acquiring the write lock
                if let Some(existing) = write_map.get_alt(&alt_key) {
                    handle_existing(existing)
                } else {
                    // Safe to create a new one now
                    let inode = self.inode_alloc.next();
                    let data = Arc::new(InodeData {
                        inode,
                        parent_inode: parent,
                        file_index: file_info.FileId as u64,
                        volume_serial,
                        is_mount_point: file_info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT
                            != 0
                            && file_info.ReparseTag == IO_REPARSE_TAG_MOUNT_POINT,
                        is_symlink: file_info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
                            && file_info.ReparseTag != IO_REPARSE_TAG_MOUNT_POINT,
                        path: RwLock::new(Arc::new(child_path.to_path_buf())),
                        refcount: AtomicU64::new(1),
                        privs_dropped: AtomicBool::new(false),
                        override_stat: Mutex::new(None),
                        xattr_lock: Mutex::new(()),
                    });
                    write_map.insert(inode, alt_key, Arc::clone(&data));
                    data
                }
            }
        };
        let inode = data.inode;

        let st = self.attr_of(ctx, &data, file_info, handle, stored);

        let mut attr_flags = 0u32;
        if st.st_mode & libc::S_IFMT as u32 == libc::S_IFDIR as u32
            && self.announce_submounts.load(Ordering::Relaxed)
        {
            // Different volume ⟹ submount
            if volume_serial != parent_data.volume_serial {
                attr_flags |= fuse::ATTR_SUBMOUNT;
            }
        }

        Ok(Entry {
            inode,
            generation: 0,
            attr: st,
            attr_flags,
            attr_timeout: self.cfg.attr_timeout,
            entry_timeout: self.cfg.entry_timeout,
        })
    }

    fn open_for_setattr(&self, data: &InodeData, desired_access: u32) -> io::Result<HandleGuard> {
        // A setattr on a symlink inode targets the link itself.
        let flags = OpenFlags {
            desired_access,
            create_disposition: FILE_OPEN,
            create_options: FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
        };
        self.open_inode(data, &flags)
            .map(HandleGuard)
            .map_err(win_err_to_linux)
    }

    fn do_getattr(
        &self,
        ctx: &Context,
        inode: Inode,
        handle: Option<Handle>,
    ) -> io::Result<(stat64, Duration)> {
        let data = self.inode_data(inode)?;
        let path = data.get_path();

        let (raw_h, _guard) = match handle.and_then(as_file_handle) {
            Some(h) => (h as HANDLE, None),
            _ if inode == fuse::ROOT_ID => (self.root.as_raw(), None),
            None if let Some(guard) = self.dup_open_file(inode, FILE_READ_ATTRIBUTES) => {
                (guard.as_raw(), Some(guard))
            }
            _ => {
                // A symlink needs a handle to read its target.
                if let Some((info, stored)) =
                    query_by_name(self.root.as_root(), &path).map_err(win_err_to_linux)?
                    && info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
                {
                    let stored = Stored::Known(stored.unwrap_or_default());
                    let stat = self.attr_of(ctx, &data, &info, None, stored);
                    return Ok((stat, self.cfg.attr_timeout));
                }
                let h = open_handle(
                    self.root.as_root(),
                    &path,
                    &OpenFlags {
                        desired_access: FILE_READ_ATTRIBUTES,
                        create_disposition: FILE_OPEN,
                        create_options: FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
                    },
                )
                .map_err(win_err_to_linux)?;
                // HandleGuard will call CloseHandle automatically when dropped at end of scope!
                (h, Some(HandleGuard(h)))
            }
        };

        let info = get_file_info_by_handle(raw_h).map_err(win_err_to_linux)?;

        let stat = self.attr_of(ctx, &data, &info, Some(raw_h), Stored::Unknown);
        Ok((stat, self.cfg.attr_timeout))
    }

    // To avoid global lookup maps we reuse Win32 HANDLE for file descriptors and
    // a sequential incremental integer token for directories.
    //
    // 1. REGULAR FILES: The FUSE Handle ID returned to the guest is simply the
    //    raw user-space pointer address of the active Win32 HANDLE itself (h as u64).
    //
    // 2. DIRECTORIES: Directories are read entirely into a RAM vector cache (`dir_caches`)
    //    immediately upon `opendir`, and their physical Win32 handles are dropped to
    //    prevent Windows host-side Directory Locking violations. They are tracked via a
    //    fake, sequential incremental integer token.
    //
    // On 64-bit Windows architectures, user-space memory pointers are strictly partitioned
    // by the OS kernel into the lower half of the virtual address space (ranging from
    // 0x00000000'00000000 to 0x00007FFF'FFFFFFFF). This guarantees that bit 63 (the highest bit)
    // of a real file HANDLE pointer is always 0.
    //
    // By manually bitwise-OR tagging directory integer tokens with the highest bit set to 1
    // (`| (1 << 63)`), we force directory handle tokens into a completely separate value space
    // (0x80000000'00000000+). This allows to avoid collisions between files and directories
    fn do_open(
        &self,
        inode: Inode,
        kill_priv: bool,
        linux_flags: u32,
    ) -> io::Result<(Option<Handle>, OpenOptions)> {
        // Opening a symlink would open what it leads to, or list it as a directory.
        if self.inode_data(inode)?.is_symlink {
            return Err(io::Error::from_raw_os_error(linux_errno_raw(libc::ELOOP)));
        }
        let wb = self.writeback.load(Ordering::Relaxed);
        let oflags = parse_linux_open_flags(linux_flags as i32, wb);

        let is_dir = oflags.create_options & FILE_DIRECTORY_FILE != 0;

        // Virtual addresses
        // If it's a directory, generate a handle ID for the cache map
        if is_dir {
            let handle_id = self.next_handle.fetch_add(1, Ordering::Relaxed) | (1 << 63);
            let mut opts = OpenOptions::empty();
            if let CachePolicy::Always = self.cfg.cache_policy {
                opts |= OpenOptions::CACHE_DIR;
            }
            return Ok((Some(handle_id), opts));
        }

        let data = self.inode_data(inode)?;
        let h = self.open_inode(&data, &oflags).map_err(win_err_to_linux)?;
        if (linux_flags as i32 & LINUX_O_TRUNC) != 0
            && let Err(e) = set_file_size_by_handle(h, 0)
        {
            unsafe { CloseHandle(h) };
            return Err(win_err_to_linux(e));
        }

        if kill_priv {
            self.kill_priv(&data);
        }

        let mut opts = OpenOptions::empty();
        match self.cfg.cache_policy {
            CachePolicy::Never => opts.set(OpenOptions::DIRECT_IO, !is_dir),
            CachePolicy::Always => opts |= OpenOptions::KEEP_CACHE,
            _ => {}
        }

        self.register_open_file(inode, h as u64);
        Ok((Some(h as u64), opts))
    }

    fn do_release(&self, inode: Inode, handle: Handle) -> io::Result<()> {
        // Check if it's a tagged directory handle or a raw file handle
        if handle & (1 << 63) != 0 {
            self.dir_caches.write().unwrap().remove(&handle);
        } else {
            self.unregister_open_file(inode, handle);
            let h = handle as HANDLE;
            if h != INVALID_HANDLE_VALUE && !h.is_null() {
                unsafe { CloseHandle(h) };
            }
        }
        Ok(())
    }

    fn register_open_file(&self, inode: Inode, handle: Handle) {
        self.open_files
            .lock()
            .unwrap()
            .entry(inode)
            .or_default()
            .push(handle);
    }

    fn unregister_open_file(&self, inode: Inode, handle: Handle) {
        let mut open_files = self.open_files.lock().unwrap();
        if let Some(handles) = open_files.get_mut(&inode) {
            handles.retain(|&h| h != handle);
            if handles.is_empty() {
                open_files.remove(&inode);
            }
        }
    }

    /// Duplicate a guest file handle of `inode` that grants `desired_access`.
    ///
    /// Requests without a file handle (e.g. utimensat() or stat() by path)
    /// often target a file the guest still holds open: close(2) returns
    /// before the kernel sends RELEASE, so an extractor restoring timestamps
    /// right after writing a file races its own release. Reopening such a
    /// file is expensive, as filter drivers (e.g. antivirus) process the new
    /// open and closing it is the last-handle close that commits NTFS
    /// metadata. A duplicate shares the open file instead, and closing it is
    /// cheap since the guest's handle keeps the file open.
    fn dup_open_file(&self, inode: Inode, desired_access: u32) -> Option<HandleGuard> {
        let open_files = self.open_files.lock().unwrap();
        let handle = open_files
            .get(&inode)?
            .iter()
            .map(|&h| h as HANDLE)
            .find(|&h| handle_access(h).is_some_and(|a| a & desired_access == desired_access))?;
        duplicate_handle(handle).ok().map(HandleGuard)
    }

    /// Open a fresh file handle via `open_by_id` (falling back to
    /// path-based open).  The caller owns the returned `File`; the
    /// underlying handle is closed on drop.
    fn reopen_inode(&self, inode: Inode, handle: Handle, desired_access: u32) -> io::Result<File> {
        // If the handle is a valid persistent raw file handle (not zero, and no directory tag bit)
        if let Some(raw_handle) = as_file_handle(handle) {
            return duplicate_handle(raw_handle)
                .map(|dup_h| unsafe { File::from_raw_handle(dup_h as RawHandle) })
                .map_err(win_err_to_linux);
        }

        let data = self.inode_data(inode)?;
        let flags = OpenFlags {
            desired_access,
            create_disposition: FILE_OPEN,
            create_options: FILE_SYNCHRONOUS_IO_NONALERT,
        };
        let h = self.open_inode(&data, &flags)?;
        Ok(unsafe { File::from_raw_handle(h as RawHandle) })
    }

    fn fill_dir_cache(&self, inode: Inode, handle: Handle) -> io::Result<()> {
        // Fast path: cache already populated
        if self.dir_caches.read().unwrap().contains_key(&handle) {
            return Ok(());
        }

        let inode_data = self.inode_data(inode)?;

        let dir_flags = OpenFlags {
            desired_access: GENERIC_READ,
            create_disposition: FILE_OPEN,
            create_options: FILE_SYNCHRONOUS_IO_NONALERT | FILE_DIRECTORY_FILE,
        };
        let dir_g = HandleGuard(
            self.open_inode(&inode_data, &dir_flags)
                .map_err(win_err_to_linux)?,
        );

        let mut entries = Vec::new();

        entries.push(CachedDirEntry {
            ino: inode,
            name: b".".to_vec(),
            type_: DT_DIR,
        });

        let parent_ino = inode_data.parent_inode;
        entries.push(CachedDirEntry {
            ino: parent_ino,
            name: b"..".to_vec(),
            type_: DT_DIR,
        });

        let mut buf = vec![0u8; 64 * 1024];
        let mut first = true;
        loop {
            let mut iosb: IO_STATUS_BLOCK = unsafe { mem::zeroed() };
            let status = unsafe {
                NtQueryDirectoryFile(
                    dir_g.as_raw(),
                    std::ptr::null_mut(),
                    None,
                    std::ptr::null(),
                    &mut iosb,
                    buf.as_mut_ptr() as *mut c_void,
                    buf.len() as u32,
                    FileIdBothDirectoryInformation,
                    false,
                    std::ptr::null(),
                    first,
                )
            };
            first = false;

            if status == STATUS_NO_MORE_FILES {
                break;
            }
            if status < 0 {
                return Err(nt_status_to_io_error(status));
            }

            let mut offset = 0usize;
            loop {
                let entry_ptr =
                    buf.as_ptr().wrapping_add(offset) as *const FILE_ID_BOTH_DIR_INFORMATION;
                let entry = unsafe { &*entry_ptr };

                let name_len_bytes = entry.FileNameLength as usize;
                let name_slice = unsafe {
                    std::slice::from_raw_parts(entry.FileName.as_ptr(), name_len_bytes / 2)
                };
                let name_os = OsString::from_wide(name_slice);
                let name_bytes = name_os.to_string_lossy().into_owned().into_bytes();

                if name_bytes != b"." && name_bytes != b".." {
                    let attrs = entry.FileAttributes;
                    let d_type = if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0
                        && [IO_REPARSE_TAG_SYMLINK, IO_REPARSE_TAG_LX_SYMLINK as u32]
                            .contains(&entry.EaSize)
                    {
                        DT_LNK
                    } else if attrs & FILE_ATTRIBUTE_DIRECTORY != 0 {
                        DT_DIR
                    } else {
                        DT_REG
                    };

                    entries.push(CachedDirEntry {
                        ino: entry.FileId as u64,
                        name: name_bytes,
                        type_: d_type,
                    });
                }

                if entry.NextEntryOffset == 0 {
                    break;
                }
                offset += entry.NextEntryOffset as usize;
            }
        }

        self.dir_caches
            .write()
            .unwrap()
            .insert(handle, Mutex::new(entries));
        Ok(())
    }
}

impl FileSystem for PassthroughFs {
    type Inode = Inode;
    type Handle = Handle;

    fn init(&self, capable: FsOptions) -> io::Result<FsOptions> {
        let file_info = get_file_info_by_handle(self.root.as_raw()).map_err(win_err_to_linux)?;

        let alt_key = InodeAltKey {
            file_index: file_info.FileId as u64,
            volume_serial: self.root_volume_serial,
        };

        let mut inodes = self.inodes.write().unwrap();
        inodes.insert(
            fuse::ROOT_ID,
            alt_key,
            Arc::new(InodeData {
                inode: fuse::ROOT_ID,
                parent_inode: fuse::ROOT_ID,
                file_index: file_info.FileId as u64,
                volume_serial: self.root_volume_serial,
                // SharedRoot::open() refuses a reparse point as the shared root.
                is_mount_point: false,
                is_symlink: false,
                path: RwLock::new(Arc::new(PathBuf::new())),
                refcount: AtomicU64::new(2),
                privs_dropped: AtomicBool::new(false),
                override_stat: Mutex::new(None),
                xattr_lock: Mutex::new(()),
            }),
        );

        // Windows is notoriously "chatty" when it comes to filesystem metadata
        // By enabling READDIRPLUS we allow the filesystem to return both the name and the metadata in a single response.
        // READDIRPLUS_AUTO allows the kernel to decide when to use READDIRPLUS or READDIR.
        let mut opts = FsOptions::DO_READDIRPLUS | FsOptions::READDIRPLUS_AUTO;

        if self.cfg.writeback && capable.contains(FsOptions::WRITEBACK_CACHE) {
            opts |= FsOptions::WRITEBACK_CACHE;
            self.writeback.store(true, Ordering::Relaxed);
        }
        if capable.contains(FsOptions::SUBMOUNTS) {
            opts |= FsOptions::SUBMOUNTS;
            self.announce_submounts.store(true, Ordering::Relaxed);
        }

        Ok(opts)
    }

    fn destroy(&self) {
        self.dir_caches.write().unwrap().clear();
        self.open_files.lock().unwrap().clear();
        self.inodes.write().unwrap().clear();
        // The root stays open, for an init() that mounts the share again.
    }

    fn statfs(&self, _ctx: Context, inode: Inode) -> io::Result<bindings::statvfs64> {
        let data = self.inode_data(inode)?;
        let flags = OpenFlags {
            desired_access: FILE_READ_ATTRIBUTES,
            create_disposition: FILE_OPEN,
            // A junction's volume is the one it leads to; a symlink is never followed.
            create_options: if data.is_symlink {
                FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT
            } else {
                FILE_SYNCHRONOUS_IO_NONALERT
            },
        };
        // The root's volume is open already.
        let on_root = data.volume_serial == self.root_volume_serial && !data.is_mount_point;
        let handle = match on_root {
            true => duplicate_handle(self.root.as_raw()),
            false => self.open_inode(&data, &flags),
        };
        let handle = HandleGuard(handle.map_err(win_err_to_linux)?);
        let mut size = FileFsFullSize::default();
        let mut iosb: IO_STATUS_BLOCK = unsafe { mem::zeroed() };
        // SAFETY: the handle is open, and the call fills in the structure of `size`'s class.
        let status = unsafe {
            NtQueryVolumeInformationFile(
                handle.as_raw(),
                &mut iosb,
                &mut size as *mut _ as *mut c_void,
                mem::size_of::<FileFsFullSize>() as u32,
                FileFsFullSizeInformation,
            )
        };
        if status < 0 {
            return Err(win_err_to_linux(nt_status_to_io_error(status)));
        }
        let unit = size.sectors_per_unit as u64 * size.bytes_per_sector as u64;
        let total = size.total_units as u64 * unit;
        let free_avail = size.caller_available_units as u64 * unit;
        let total_free = size.available_units as u64 * unit;

        let bsize: u64 = 4096;
        Ok(bindings::statvfs64 {
            f_bsize: bsize,
            f_frsize: bsize,
            f_blocks: total / bsize,
            f_bfree: total_free / bsize,
            f_bavail: free_avail / bsize,
            f_files: i64::MAX as u64,
            f_ffree: i64::MAX as u64,
            f_favail: i64::MAX as u64,
            f_fsid: self.cfg.export_fsid,
            f_flag: 0,
            f_namemax: 255,
        })
    }

    fn lookup(&self, ctx: Context, parent: Inode, name: &CStr) -> io::Result<Entry> {
        self.do_lookup(&ctx, parent, name)
    }

    fn forget(&self, _ctx: Context, inode: Inode, count: u64) {
        let mut inodes = self.inodes.write().unwrap();
        forget_one(&mut inodes, inode, count);
    }

    fn batch_forget(&self, _ctx: Context, requests: Vec<(Inode, u64)>) {
        let mut inodes = self.inodes.write().unwrap();
        for (inode, count) in requests {
            forget_one(&mut inodes, inode, count);
        }
    }

    fn opendir(
        &self,
        _ctx: Context,
        inode: Inode,
        flags: u32,
    ) -> io::Result<(Option<Handle>, OpenOptions)> {
        self.do_open(inode, false, flags | LINUX_O_DIRECTORY as u32)
    }

    fn releasedir(
        &self,
        _ctx: Context,
        inode: Inode,
        _flags: u32,
        handle: Handle,
    ) -> io::Result<()> {
        self.do_release(inode, handle)
    }

    fn mkdir(
        &self,
        ctx: Context,
        parent: Inode,
        name: &CStr,
        mode: u32,
        umask: u32,
        extensions: Extensions,
    ) -> io::Result<Entry> {
        if matches!(self.cfg.semantics, PermissionSemantics::LinuxComplete) {
            check_secctx(extensions.secctx.as_ref())?;
        }

        let parent_data = self.parent_data(parent)?;
        let child_path = child_path(self.root.as_root(), &parent_data.get_path(), name)?;
        let mut cleanup = CreatedEntry::pending(self.root.as_root(), &child_path);
        let dir = self.open_parent(&parent_data)?;

        let child_g = HandleGuard(dir.open(
            name,
            &OpenFlags {
                desired_access: GENERIC_READ | GENERIC_WRITE,
                create_disposition: FILE_CREATE,
                create_options: FILE_SYNCHRONOUS_IO_NONALERT | FILE_DIRECTORY_FILE,
            },
        )?);
        cleanup.mark_created();

        let dir_mode = mode & !umask;
        match self.cfg.semantics {
            PermissionSemantics::LinuxComplete => {
                write_new_metadata(
                    self.root.as_root(),
                    &child_path,
                    Some(child_g.as_raw()),
                    (
                        Some(ctx.uid),
                        Some(ctx.gid),
                        Some(libc::S_IFDIR as u32 | dir_mode),
                    ),
                    extensions.secctx.as_ref(),
                )?;
            }
            _ => {
                if let Err(e) = write_new_metadata(
                    self.root.as_root(),
                    &child_path,
                    Some(child_g.as_raw()),
                    (None, None, Some(libc::S_IFDIR as u32 | dir_mode)),
                    None,
                ) {
                    debug!("keep the mode of {}: {e}", child_path.display());
                }
            }
        }

        let entry = self.entry_from_handle(
            &ctx,
            parent,
            &parent_data,
            &child_path,
            child_g.as_raw(),
            Some((Some(ctx.uid), Some(ctx.gid), Some(dir_mode))),
        )?;
        cleanup.keep();
        Ok(entry)
    }

    fn rmdir(&self, _ctx: Context, parent: Inode, name: &CStr) -> io::Result<()> {
        let parent_data = self.parent_data(parent)?;
        let dir = self.open_parent(&parent_data)?;

        let child_g = HandleGuard(dir.open(
            name,
            &OpenFlags {
                desired_access: DELETE,
                create_disposition: FILE_OPEN,
                create_options: FILE_SYNCHRONOUS_IO_NONALERT
                    | FILE_DIRECTORY_FILE
                    | FILE_OPEN_REPARSE_POINT,
            },
        )?);

        set_delete_disposition(child_g.as_raw()).map_err(win_err_to_linux)
    }

    fn readdir<F>(
        &self,
        _ctx: Context,
        inode: Inode,
        handle: Handle,
        _size: u32,
        offset: u64,
        mut add_entry: F,
    ) -> io::Result<()>
    where
        F: FnMut(DirEntry) -> io::Result<usize>,
    {
        self.fill_dir_cache(inode, handle)?;
        let caches = self.dir_caches.read().unwrap();
        let entries = caches.get(&handle).ok_or_else(ebadf)?;
        let entries = entries.lock().unwrap();

        for (i, de) in entries.iter().enumerate().skip(offset as usize) {
            let entry = DirEntry {
                ino: de.ino,
                offset: (i + 1) as u64,
                type_: de.type_,
                name: &de.name,
            };
            match add_entry(entry) {
                Ok(size) => {
                    if size == 0 {
                        break;
                    }
                }
                Err(e) => {
                    warn!(
                        "virtio-fs: error adding entry {}: {:?}",
                        String::from_utf8_lossy(&de.name),
                        e
                    );
                    break;
                }
            }
        }
        Ok(())
    }

    fn readdirplus<F>(
        &self,
        ctx: Context,
        inode: Inode,
        handle: Handle,
        _size: u32,
        offset: u64,
        mut add_entry: F,
    ) -> io::Result<()>
    where
        F: FnMut(DirEntry, Entry) -> io::Result<usize>,
    {
        self.fill_dir_cache(inode, handle)?;
        let caches = self.dir_caches.read().unwrap();
        let entries = caches.get(&handle).ok_or_else(ebadf)?;
        let entries = entries.lock().unwrap();

        for (i, de) in entries.iter().enumerate().skip(offset as usize) {
            let name_cstr = match std::ffi::CString::new(de.name.clone()) {
                Ok(c) => c,
                Err(_) => continue,
            };
            let entry = match self.do_lookup(&ctx, inode, &name_cstr) {
                Ok(e) => e,
                Err(_) => continue,
            };

            let written = add_entry(
                DirEntry {
                    ino: entry.inode,
                    offset: (i + 1) as u64,
                    type_: de.type_,
                    name: &de.name,
                },
                entry,
            )?;
            if written == 0 {
                break;
            }
        }
        Ok(())
    }

    fn getattr(
        &self,
        ctx: Context,
        inode: Inode,
        handle: Option<Handle>,
    ) -> io::Result<(stat64, Duration)> {
        self.do_getattr(&ctx, inode, handle)
    }

    fn setattr(
        &self,
        ctx: Context,
        inode: Inode,
        attr: stat64,
        handle: Option<Handle>,
        valid: SetattrValid,
    ) -> io::Result<(stat64, Duration)> {
        let data = self.inode_data(inode)?;

        let mut access = FILE_READ_ATTRIBUTES;
        let times = SetattrValid::ATIME
            | SetattrValid::ATIME_NOW
            | SetattrValid::MTIME
            | SetattrValid::MTIME_NOW;
        let complete = matches!(self.cfg.semantics, PermissionSemantics::LinuxComplete);
        if valid.intersects(times) || valid.contains(SetattrValid::MODE) && !complete {
            access |= FILE_WRITE_ATTRIBUTES;
        }
        if valid.contains(SetattrValid::SIZE) {
            access |= FILE_WRITE_DATA;
        }
        // One handle for the stored metadata too, also to read it for the reply. If the host
        // doesn't let it be opened for all of that, each is opened apart below.
        let stores = valid.contains(SetattrValid::MODE)
            || complete
                && valid.intersects(SetattrValid::UID | SetattrValid::GID | SetattrValid::SIZE);
        let opened = match handle.and_then(as_file_handle) {
            Some(_) => None,
            None => {
                let needed = match stores {
                    true => access | FILE_WRITE_EA,
                    false => access,
                };
                self.dup_open_file(inode, needed)
                    .or_else(|| self.open_for_setattr(&data, needed | FILE_READ_EA).ok())
            }
        };
        let write_eas = |values: &[(&[u8], &[u8])]| match &opened {
            Some(opened) => set_eas(opened.as_raw(), values),
            None => self.write_inode_eas(&data, values),
        };

        let mut mode_writable: Option<bool> = None;
        let mut known_override: Option<OverrideStat> = None;
        match self.cfg.semantics {
            PermissionSemantics::LinuxSimplified
            | PermissionSemantics::LinuxSimplifiedFixedOwner => {
                // In LinuxSimplified mode:
                // 1. UID/GID changes (chown) are ignored since ownership is dynamically returned as ctx.uid/gid.
                // 2. Permission bits are saved in the WSL metadata, while the
                //    owner-write bit maps to the native Windows Read-Only attribute.
                if valid.contains(SetattrValid::MODE) {
                    mode_writable = Some((attr.st_mode & 0o200) != 0);
                    let mode = attr.st_mode & !0o7000;
                    let values = lx_metadata_values((None, None, Some(mode)));
                    match write_eas(&ea_pairs(&values)) {
                        Ok(()) => known_override = Some((None, None, Some(mode))),
                        // A volume without extended attributes stores nothing, as for a
                        // new entry.
                        Err(e) if e.raw_os_error() == Some(ERROR_EAS_NOT_SUPPORTED as i32) => {
                            known_override = Some((None, None, Some(mode)))
                        }
                        Err(e) => debug!("keep the mode of inode {}: {e}", data.inode),
                    }
                }
            }
            PermissionSemantics::LinuxComplete => {
                // In LinuxComplete mode, preserve permissions and ownership using the WSL
                // metadata extended attributes.
                // Check if any state mutation requires updating the metadata
                let uid_change = valid.contains(SetattrValid::UID) && attr.st_uid < UID_MAX;
                let gid_change = valid.contains(SetattrValid::GID) && attr.st_gid < UID_MAX;
                let needs_suid_clear =
                    valid.contains(SetattrValid::SIZE) || uid_change || gid_change;

                if valid.intersects(SetattrValid::MODE | SetattrValid::UID | SetattrValid::GID)
                    || needs_suid_clear
                {
                    // Single read to inspect current state
                    let (mut current_uid, mut current_gid, mut current_mode) =
                        self.read_metadata_through(&data, opened.as_ref().map(HandleGuard::as_raw));

                    let mut override_changed = false;

                    if valid.contains(SetattrValid::MODE) {
                        current_mode = Some(attr.st_mode);
                        override_changed = true;
                    }

                    // An out-of-range id keeps the stored one.
                    if uid_change {
                        current_uid = Some(attr.st_uid);
                        override_changed = true;
                    }

                    if gid_change {
                        current_gid = Some(attr.st_gid);
                        override_changed = true;
                    }

                    // If size or ownership changed, clear capabilities and suid/sgid
                    if needs_suid_clear
                        && !valid.contains(SetattrValid::MODE)
                        && let Some(mode) = current_mode
                    {
                        let new_mode = clear_suid_sgid(mode);
                        if new_mode != mode {
                            current_mode = Some(new_mode);
                            override_changed = true;
                        }
                    }

                    if override_changed {
                        let mut values =
                            lx_metadata_values((current_uid, current_gid, current_mode));
                        if needs_suid_clear {
                            values.push((KRUN_CAP_EA, Vec::new()));
                        }
                        write_eas(&ea_pairs(&values)).map_err(win_err_to_linux)?;
                        data.privs_dropped.store(false, Ordering::Relaxed);
                    } else if needs_suid_clear
                        && let Err(e) = write_eas(&[(KRUN_CAP_EA, &[] as &[u8])])
                        && e.raw_os_error() != Some(ERROR_EAS_NOT_SUPPORTED as i32)
                    {
                        return Err(win_err_to_linux(e));
                    }

                    // The stored metadata now holds these values, so the reply can
                    // skip reading it back.
                    known_override = Some((current_uid, current_gid, current_mode));
                }
            }
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let now_ft = unix_to_filetime(now.as_secs() as i64, now.subsec_nanos());

        let atime = if valid.contains(SetattrValid::ATIME_NOW) {
            Some(now_ft)
        } else if valid.contains(SetattrValid::ATIME) {
            Some(unix_to_filetime(attr.st_atime, attr.st_atime_nsec))
        } else {
            None
        };

        let mtime = if valid.contains(SetattrValid::MTIME_NOW) {
            Some(now_ft)
        } else if valid.contains(SetattrValid::MTIME) {
            Some(unix_to_filetime(attr.st_mtime, attr.st_mtime_nsec))
        } else {
            None
        };

        // Every field is applied on a single handle whose metadata is queried
        // once and patched into the reply.
        let (h, owned_handle) = match handle.and_then(as_file_handle) {
            Some(h) => (h, None),
            None => {
                let guard = match opened {
                    Some(opened) => opened,
                    // A guest's handle may still do for these alone.
                    None => match self.dup_open_file(inode, access) {
                        Some(guard) => guard,
                        None => self.open_for_setattr(&data, access)?,
                    },
                };
                (guard.as_raw(), Some(guard))
            }
        };

        let mut info = get_file_info_by_handle(h).map_err(win_err_to_linux)?;
        let mut changed = false;

        // Truncating to the current size is a no-op
        if valid.contains(SetattrValid::SIZE) && info.EndOfFile != attr.st_size {
            set_file_size_by_handle(h, attr.st_size).map_err(|e| {
                // POSIX: truncating through an fd not open for writing is EBADF.
                if owned_handle.is_none() && e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) {
                    ebadf()
                } else {
                    win_err_to_linux(e)
                }
            })?;
            info.EndOfFile = attr.st_size;
            changed = true;
        }

        let new_attrs = mode_writable
            .map(|is_writable| {
                if is_writable {
                    info.FileAttributes & !FILE_ATTRIBUTE_READONLY
                } else {
                    info.FileAttributes | FILE_ATTRIBUTE_READONLY
                }
            })
            .filter(|&attrs| attrs != info.FileAttributes);

        if new_attrs.is_some() || atime.is_some() || mtime.is_some() {
            match set_file_basic_info(h, new_attrs, atime, mtime) {
                // Linux allows fchmod/futimens through an O_RDONLY fd, whose
                // handle lacks FILE_WRITE_ATTRIBUTES.
                Err(e)
                    if owned_handle.is_none()
                        && e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) =>
                {
                    let guard = self.open_for_setattr(&data, FILE_WRITE_ATTRIBUTES)?;
                    set_file_basic_info(guard.as_raw(), new_attrs, atime, mtime)
                }
                res => res,
            }
            .map_err(win_err_to_linux)?;
            if let Some(attrs) = new_attrs {
                info.FileAttributes = attrs;
            }
            if let Some(atime) = atime {
                info.LastAccessTime = atime as i64;
            }
            if let Some(mtime) = mtime {
                info.LastWriteTime = mtime as i64;
            }
            changed = true;
        }

        if changed {
            info.ChangeTime = now_ft as i64;
        }

        let stat = self.attr_of(
            &ctx,
            &data,
            &info,
            Some(h),
            known_override.map_or(Stored::Unknown, Stored::Known),
        );
        Ok((stat, self.cfg.attr_timeout))
    }

    fn readlink(&self, _ctx: Context, inode: Inode) -> io::Result<Vec<u8>> {
        let data = self
            .inodes
            .read()
            .unwrap()
            .get(&inode)
            .cloned()
            .ok_or_else(ebadf)?;

        let path = data.get_path();

        let handle = HandleGuard(open_handle(
            self.root.as_root(),
            &path,
            &OpenFlags {
                desired_access: FILE_READ_ATTRIBUTES,
                create_disposition: FILE_OPEN,
                create_options: FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
            },
        )?);

        read_symlink_by_handle(handle.as_raw()).map_err(win_err_to_linux)
    }

    /*
     * Makes a Windows symlink, as mklink does, or an LX symlink where the process has no right to
     * make that: the guest follows it alike, but programs on Windows can't open it.
     *
     * The Limitation is that absolute paths from the guest (e.g., "/etc/passwd") are treated as drive-relative
     * on Windows, so they are refused with EINVAL.
     *
     * TODO:
     * An LX symlink could hold an absolute one, and any other Linux path, without host-side resolution.
     */
    fn symlink(
        &self,
        ctx: Context,
        linkname: &CStr,
        parent: Inode,
        name: &CStr,
        extensions: Extensions,
    ) -> io::Result<Entry> {
        if matches!(self.cfg.semantics, PermissionSemantics::LinuxComplete) {
            check_secctx(extensions.secctx.as_ref())?;
        }

        let parent_data = self.parent_data(parent)?;
        let parent_path = parent_data.get_path();
        let root = self.root.as_root();
        let link_path = child_path(root, &parent_path, name)?;
        check_symlink_target(linkname, parent_path.components().count())?;
        let target = cstr_to_path(linkname);
        let complete = matches!(self.cfg.semantics, PermissionSemantics::LinuxComplete);
        let access = match complete {
            true => FILE_READ_ATTRIBUTES | FILE_WRITE_EA,
            false => FILE_READ_ATTRIBUTES,
        };

        // Before the link's handle, which is closed first then.
        let mut cleanup = CreatedEntry::pending(root, &link_path);
        // Windows requires knowing if a symlink target is a file or a directory, which FUSE
        // doesn't say: it's made one to a file.
        let link = create_symlink(root, &target, &link_path, access).map_err(win_err_to_linux)?;
        cleanup.mark_created();

        let mut stored = (None, None, None);
        if complete {
            stored = (Some(ctx.uid), Some(ctx.gid), Some(S_IFLNK as u32 | 0o777));
            write_new_metadata(
                root,
                &link_path,
                Some(link.as_raw()),
                stored,
                extensions.secctx.as_ref(),
            )?;
        }

        let entry = self.entry_from_handle(
            &ctx,
            parent,
            &parent_data,
            &link_path,
            link.as_raw(),
            Some(stored),
        )?;
        cleanup.keep();
        Ok(entry)
    }

    fn mknod(
        &self,
        ctx: Context,
        parent: Inode,
        name: &CStr,
        mode: u32,
        _rdev: u32,
        umask: u32,
        extensions: Extensions,
    ) -> io::Result<Entry> {
        if matches!(self.cfg.semantics, PermissionSemantics::LinuxComplete) {
            check_secctx(extensions.secctx.as_ref())?;
        }

        let parent_data = self.parent_data(parent)?;
        let child_path = child_path(self.root.as_root(), &parent_data.get_path(), name)?;
        let mut cleanup = CreatedEntry::pending(self.root.as_root(), &child_path);

        // Open parent directory securely (matching Linux mknodat's dirfd behavior)
        let dir = self.open_parent(&parent_data)?;

        // Create the child file/node case-sensitively via NtCreateFile
        let child_g = HandleGuard(dir.open(
            name,
            &OpenFlags {
                desired_access: GENERIC_READ | GENERIC_WRITE,
                create_disposition: FILE_CREATE,
                // Ensure FILE_DIRECTORY_FILE is NOT set, as mknod creates files/device nodes
                create_options: FILE_SYNCHRONOUS_IO_NONALERT,
            },
        )?);
        cleanup.mark_created();

        let node_mode = mode & !umask;
        match self.cfg.semantics {
            PermissionSemantics::LinuxComplete => {
                // The mode carries the node's type (S_IFIFO, S_IFCHR, S_IFSOCK, ...), which only
                // the stored metadata records: on the host it is an empty file.
                write_new_metadata(
                    self.root.as_root(),
                    &child_path,
                    Some(child_g.as_raw()),
                    (Some(ctx.uid), Some(ctx.gid), Some(node_mode)),
                    extensions.secctx.as_ref(),
                )?;
            }
            _ => {
                // The node's type too, as above; never the set-id bits, which these
                // semantics don't keep.
                if let Err(e) = write_new_metadata(
                    self.root.as_root(),
                    &child_path,
                    Some(child_g.as_raw()),
                    (None, None, Some(node_mode & !0o7000)),
                    None,
                ) {
                    debug!("keep the mode of {}: {e}", child_path.display());
                }
            }
        }

        let entry = self.entry_from_handle(
            &ctx,
            parent,
            &parent_data,
            &child_path,
            child_g.as_raw(),
            Some((Some(ctx.uid), Some(ctx.gid), Some(node_mode))),
        )?;
        cleanup.keep();
        Ok(entry)
    }

    // There is one minor edge-case to be aware of
    // Windows explicitly blocks DELETE access on files marked with the Windows READONLY attribute, returning an Access Denied error
    // Linux does not care if the file itself is read-only; Linux unlink succeeds as long as the parent directory has write permissions
    // This means that a Linux guest attempting to unlink a readonly file will fail with Access Denied, even if the parent directory is writable
    fn unlink(&self, _ctx: Context, parent: Inode, name: &CStr) -> io::Result<()> {
        let parent_data = self.parent_data(parent)?;
        let dir = self.open_parent(&parent_data)?;

        let child_g = HandleGuard(dir.open(
            name,
            &OpenFlags {
                desired_access: DELETE,
                create_disposition: FILE_OPEN,
                create_options: FILE_SYNCHRONOUS_IO_NONALERT
                    | FILE_OPEN_REPARSE_POINT
                    | FILE_NON_DIRECTORY_FILE,
            },
        )?);

        set_delete_disposition(child_g.as_raw()).map_err(win_err_to_linux)
    }

    fn rename(
        &self,
        _ctx: Context,
        olddir: Inode,
        oldname: &CStr,
        newdir: Inode,
        newname: &CStr,
        flags: u32,
    ) -> io::Result<()> {
        let root = self.root.as_root();
        let old_path = child_path(root, &self.parent_path(olddir)?, oldname)?;
        let new_path = child_path(root, &self.parent_path(newdir)?, newname)?;

        let open_to_rename = |path: &Path| {
            open_entry(root, path, DELETE | FILE_READ_ATTRIBUTES).map_err(win_err_to_linux)
        };

        // RENAME_EXCHANGE (Swap two files)
        if (flags as i32 & LINUX_RENAME_EXCHANGE) != 0 {
            let new = open_to_rename(&new_path)?;
            let old = open_to_rename(&old_path)?;
            exchange_entries(root, old.as_raw(), &old_path, new.as_raw(), &new_path)
                .map_err(win_err_to_linux)?;
            self.update_paths_after_rename(&[(&old_path, &new_path), (&new_path, &old_path)]);
            return Ok(());
        }

        let old = open_to_rename(&old_path)?;
        // RENAME_NOREPLACE (Strictly do not overwrite)
        if (flags as i32 & LINUX_RENAME_NOREPLACE) != 0 {
            // Fails atomically if the target exists.
            rename_by_handle(old.as_raw(), root, &new_path).map_err(win_err_to_linux)?;
            self.update_paths_after_rename(&[(&old_path, &new_path)]);
            return Ok(());
        }

        let renamed = rename_entry(old.as_raw(), root, &new_path);
        drop(old);
        if let Err(e) = renamed {
            // A file the guest holds open is refused as the target.
            if e.raw_os_error() != Some(ERROR_ACCESS_DENIED as i32) {
                return Err(win_err_to_linux(e));
            }
            let newdir_data = self.inode_data(newdir)?;
            if !self
                .replace_open_file(&newdir_data, &old_path, &new_path)
                .map_err(win_err_to_linux)?
            {
                return Err(win_err_to_linux(e));
            }
        }
        self.update_paths_after_rename(&[(&old_path, &new_path)]);
        Ok(())
    }

    fn link(
        &self,
        ctx: Context,
        inode: Inode,
        newparent: Inode,
        newname: &CStr,
    ) -> io::Result<Entry> {
        let existing = self.inode_path(inode)?;
        let root = self.root.as_root();
        let new_path = child_path(root, &self.parent_path(newparent)?, newname)?;

        // If the target already exists, it fails with an error that win_err_to_linux
        // maps to EEXIST.
        // Because NTFS shares MFT records for hard links, the existing metadata
        // is natively shared with the new link!
        open_entry(root, &existing, FILE_WRITE_ATTRIBUTES)
            .and_then(|existing| {
                name_by_handle(existing.as_raw(), root, &new_path, FileLinkInformation, 0)
            })
            .map_err(win_err_to_linux)?;
        self.do_lookup(&ctx, newparent, newname)
    }

    fn open(
        &self,
        _ctx: Context,
        inode: Inode,
        kill_priv: bool,
        flags: u32,
    ) -> io::Result<(Option<Handle>, OpenOptions)> {
        self.do_open(inode, kill_priv, flags)
    }

    fn release(
        &self,
        _ctx: Context,
        inode: Inode,
        _flags: u32,
        handle: Handle,
        _flush: bool,
        _flock_release: bool,
        _lock_owner: Option<u64>,
    ) -> io::Result<()> {
        self.do_release(inode, handle)
    }

    fn create(
        &self,
        ctx: Context,
        parent: Inode,
        name: &CStr,
        mode: u32,
        kill_priv: bool,
        flags: u32,
        umask: u32,
        extensions: Extensions,
    ) -> io::Result<(Entry, Option<Handle>, OpenOptions)> {
        let linux_complete = matches!(self.cfg.semantics, PermissionSemantics::LinuxComplete);
        if linux_complete {
            check_secctx(extensions.secctx.as_ref())?;
        }

        let parent_data = self.parent_data(parent)?;
        let child_path = child_path(self.root.as_root(), &parent_data.get_path(), name)?;
        let mut cleanup = CreatedEntry::pending(self.root.as_root(), &child_path);

        let wb = self.writeback.load(Ordering::Relaxed);
        let mut oflags = parse_linux_open_flags(flags as i32 | LINUX_O_CREAT, wb);
        // The entry of a created file is built from this handle's metadata, and the
        // metadata of a new one is written through it.
        oflags.desired_access |= FILE_READ_ATTRIBUTES;
        // Open what the name is, never what a symlink there leads to (refused below), as the
        // Linux and macOS backends create with O_NOFOLLOW.
        oflags.create_options |= FILE_OPEN_REPARSE_POINT;
        if linux_complete {
            oflags.desired_access |= FILE_WRITE_EA;
        }
        // Only a read-only open without O_EXCL can fall back to a handle that cannot write
        // the metadata: a writable open keeps FILE_WRITE_EA through GENERIC_WRITE, and one
        // with O_EXCL can only create the file, whose metadata it could then not store.
        let may_retry = (flags as i32 & 0b11) == 0 && (flags as i32 & LINUX_O_EXCL) == 0;
        let (h, created) =
            match open_handle_reporting_creation(self.root.as_root(), &child_path, &oflags) {
                Ok(opened) => opened,
                // The host may let the guest only read an existing entry, in which case it
                // cannot carry the metadata this handle was opened to write.
                Err(e)
                    if may_retry
                        && e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32)
                        && oflags.desired_access & FILE_WRITE_EA != 0 =>
                {
                    oflags.desired_access &= !FILE_WRITE_EA;
                    open_handle_reporting_creation(self.root.as_root(), &child_path, &oflags)
                        .map_err(win_err_to_linux)?
                }
                Err(e) => return Err(win_err_to_linux(e)),
            };
        let guard = HandleGuard(h);
        if created {
            cleanup.mark_created();
        } else {
            let info = get_file_info_by_handle(h).map_err(win_err_to_linux)?;
            if info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
                && info.ReparseTag != IO_REPARSE_TAG_MOUNT_POINT
            {
                return Err(io::Error::from_raw_os_error(linux_errno_raw(libc::ELOOP)));
            }
        }

        if !created && (flags as i32 & LINUX_O_TRUNC) != 0 {
            set_file_size_by_handle(h, 0).map_err(win_err_to_linux)?;
        }

        let entry = if created {
            let file_mode = S_IFREG as u32 | (mode & !(umask & 0o777));
            if linux_complete {
                write_new_metadata(
                    self.root.as_root(),
                    &child_path,
                    Some(h),
                    (Some(ctx.uid), Some(ctx.gid), Some(file_mode)),
                    extensions.secctx.as_ref(),
                )?;
            } else {
                if let Err(e) = write_new_metadata(
                    self.root.as_root(),
                    &child_path,
                    Some(h),
                    (None, None, Some(file_mode)),
                    None,
                ) {
                    debug!("keep the mode of {}: {e}", child_path.display());
                }
            }

            self.entry_from_handle(
                &ctx,
                parent,
                &parent_data,
                &child_path,
                h,
                Some((Some(ctx.uid), Some(ctx.gid), Some(file_mode))),
            )?
        } else {
            // An existing name may be a symlink, in which case `h` refers to
            // its target while the entry must describe the link itself.
            let mut entry = self.do_lookup(&ctx, parent, name)?;
            if linux_complete && (flags as i32 & LINUX_O_TRUNC) != 0 && kill_priv {
                let data = self.inode_data(entry.inode)?;
                self.kill_priv(&data);
                // The lookup above read the mode before it lost its suid/sgid bits.
                entry.attr = self.do_getattr(&ctx, entry.inode, None)?.0;
            }
            entry
        };
        cleanup.keep();
        mem::forget(guard);

        let mut opts = OpenOptions::empty();
        match self.cfg.cache_policy {
            CachePolicy::Never => opts |= OpenOptions::DIRECT_IO,
            CachePolicy::Always => opts |= OpenOptions::KEEP_CACHE,
            _ => {}
        }

        self.register_open_file(entry.inode, h as u64);
        Ok((entry, Some(h as u64), opts))
    }

    fn read<W: io::Write + ZeroCopyWriter>(
        &self,
        _ctx: Context,
        inode: Inode,
        handle: Handle,
        mut w: W,
        size: u32,
        offset: u64,
        _lock_owner: Option<u64>,
        _flags: u32,
    ) -> io::Result<usize> {
        debug!("read: {inode:?}");

        // Borrowed, not owned: release() closes the guest handle.
        let borrowed_file = as_file_handle(handle)
            .map(|raw_h| ManuallyDrop::new(unsafe { File::from_raw_handle(raw_h as _) }));

        let opened_file;
        let file_ref: &File = match &borrowed_file {
            Some(file) => file,
            None => {
                opened_file = self
                    .reopen_inode(inode, handle, GENERIC_READ)
                    .map_err(win_err_to_linux)?;
                &opened_file
            }
        };

        w.write_from(file_ref, size as usize, offset)
    }

    fn write<R: io::Read + ZeroCopyReader>(
        &self,
        _ctx: Context,
        inode: Inode,
        handle: Handle,
        mut r: R,
        size: u32,
        offset: u64,
        _lock_owner: Option<u64>,
        delayed_write: bool,
        kill_priv: bool,
        flags: u32,
    ) -> io::Result<usize> {
        // POSIX Compliance: Writing to a Read-Only FD should return EBADF
        let raw_h = match as_file_handle(handle) {
            Some(raw_h) if !is_handle_read_only(handle) => raw_h,
            _ => return Err(ebadf()),
        };

        // Borrowed, not owned: release() closes the guest handle.
        let file = ManuallyDrop::new(unsafe { File::from_raw_handle(raw_h as _) });
        let result = if flags & LINUX_O_APPEND as u32 != 0
            && !delayed_write
            && !self.writeback.load(Ordering::Relaxed)
        {
            // One host write keeps appends spanning multiple guest buffers together.
            let mut data = vec![0; size as usize];
            r.read_exact(&mut data).map_err(win_err_to_linux)?;
            // Windows reserves the all-ones byte offset to select EOF during the write.
            file.seek_write(&data, u64::MAX).map_err(win_err_to_linux)
        } else {
            r.read_to(&file, size as usize, offset)
        };

        if result.is_ok() && kill_priv {
            let data = self.inode_data(inode)?;
            self.kill_priv(&data);
        }

        result
    }

    fn flush(
        &self,
        _ctx: Context,
        _inode: Inode,
        _handle: Handle,
        _lock_owner: u64,
    ) -> io::Result<()> {
        // FUSE `flush` is called on every guest close(2) to give userspace filesystems
        // a chance to flush internal process buffers and return write errors (e.g., ENOSPC).
        // POSIX close(2) carries no durability guarantees; it only expects dirty userspace
        // buffers to reach the OS page cache.
        //
        // Because all guest writes are already dispatched directly to host Windows handles
        // via WriteFile(), there are no uncommitted user-mode buffers held in this VMM process.
        // We intentionally do NOT call FlushFileBuffers() here, as forcing a physical disk sync
        // on every file close adds severe millisecond-level latency. Guests requiring data
        // durability issue fsync(2), which is properly handled by FlushFileBuffers() in `fsync`.
        //
        // With nothing to do, ENOSYS makes the guest kernel stop sending FLUSH altogether,
        // saving a full round trip on every close(2). POSIX locks are not supported either,
        // so no lock owner state needs to be released here
        Err(enosys())
    }

    fn fsync(&self, _ctx: Context, inode: Inode, datasync: bool, handle: Handle) -> io::Result<()> {
        if is_handle_read_only(handle) {
            // A read-only handle has no pending write buffers, so fsync is a no-op!
            return Ok(());
        }

        let file = self
            .reopen_inode(inode, handle, GENERIC_READ | GENERIC_WRITE)
            .map_err(win_err_to_linux)?;

        // Respect the datasync flag just like Linux fdatasync vs fsync
        if datasync {
            file.sync_data().map_err(win_err_to_linux)
        } else {
            file.sync_all().map_err(win_err_to_linux)
        }
    }

    fn fsyncdir(
        &self,
        ctx: Context,
        inode: Inode,
        datasync: bool,
        handle: Handle,
    ) -> io::Result<()> {
        self.fsync(ctx, inode, datasync, handle)
    }

    fn access(&self, ctx: Context, inode: Inode, mask: u32) -> io::Result<()> {
        // POSIX access mode constants (since Windows libc doesn't define them)
        const F_OK: u32 = 0;
        const X_OK: u32 = 1;
        const W_OK: u32 = 2;
        const R_OK: u32 = 4;

        // Get the emulated POSIX stats from the stored metadata
        let (st, _) = self.do_getattr(&ctx, inode, None)?;

        let mode = mask & (R_OK | W_OK | X_OK);

        if mode == F_OK {
            // The file exists since we were able to call `do_getattr` on it.
            return Ok(());
        }

        // Emulate Linux's POSIX access checks based on Context UID/GID
        if (mode & R_OK) != 0
            && ctx.uid != 0
            && (st.st_uid != ctx.uid || st.st_mode & 0o400 == 0)
            && (st.st_gid != ctx.gid || st.st_mode & 0o040 == 0)
            && st.st_mode & 0o004 == 0
        {
            return Err(io::Error::from_raw_os_error(linux_errno_raw(libc::EACCES)));
        }

        if (mode & W_OK) != 0
            && ctx.uid != 0
            && (st.st_uid != ctx.uid || st.st_mode & 0o200 == 0)
            && (st.st_gid != ctx.gid || st.st_mode & 0o020 == 0)
            && st.st_mode & 0o002 == 0
        {
            return Err(io::Error::from_raw_os_error(linux_errno_raw(libc::EACCES)));
        }

        if (mode & X_OK) != 0
            && (ctx.uid != 0 || st.st_mode & 0o111 == 0)
            && (st.st_uid != ctx.uid || st.st_mode & 0o100 == 0)
            && (st.st_gid != ctx.gid || st.st_mode & 0o010 == 0)
            && st.st_mode & 0o001 == 0
        {
            return Err(io::Error::from_raw_os_error(linux_errno_raw(libc::EACCES)));
        }

        Ok(())
    }

    fn setxattr(
        &self,
        _ctx: Context,
        inode: Inode,
        name: &CStr,
        value: &[u8],
        flags: u32,
    ) -> io::Result<()> {
        if matches!(self.cfg.semantics, PermissionSemantics::LinuxSimplified) || !self.cfg.xattr {
            return Err(enosys());
        }

        let name = name.to_bytes();
        check_xattr_name(name)?;

        // The guest must not modify `security.capability` directly: doing so would bypass
        // the privilege checks this server enforces.
        if is_reserved_xattr(name) {
            return Err(io::Error::from_raw_os_error(linux_errno_raw(libc::EACCES)));
        }
        if value.len() > MAX_EA_VALUE_LEN {
            return Err(io::Error::from_raw_os_error(linux_errno_raw(libc::E2BIG)));
        }

        let data = self.inode_data(inode)?;
        let _guard = data.xattr_lock.lock().unwrap();
        let h = self
            .open_inode_for_ea(&data, FILE_READ_EA | FILE_WRITE_EA)
            .map_err(win_err_to_linux)?;
        let mut xattrs =
            parse_xattrs(&query_ea(h.as_raw(), KRUN_XATTR_EA).map_err(win_err_to_linux)?);

        let existing = xattrs.iter().position(|(n, _)| n.as_slice() == name);
        if flags & XATTR_CREATE != 0 && existing.is_some() {
            return Err(io::Error::from_raw_os_error(linux_errno_raw(libc::EEXIST)));
        }
        if flags & XATTR_REPLACE != 0 && existing.is_none() {
            return Err(enodata());
        }

        match existing {
            Some(i) => xattrs[i].1 = value.to_vec(),
            None => xattrs.push((name.to_vec(), value.to_vec())),
        }

        let blob = pack_xattrs(&xattrs);
        if blob.len() > MAX_EA_VALUE_LEN {
            return Err(io::Error::from_raw_os_error(linux_errno_raw(libc::ENOSPC)));
        }
        set_eas(h.as_raw(), &[(KRUN_XATTR_EA, &blob)]).map_err(win_err_to_linux)
    }

    fn getxattr(
        &self,
        _ctx: Context,
        inode: Inode,
        name: &CStr,
        size: u32,
    ) -> io::Result<GetxattrReply> {
        if matches!(self.cfg.semantics, PermissionSemantics::LinuxSimplified) || !self.cfg.xattr {
            return Err(enosys());
        }

        let name = name.to_bytes();
        check_xattr_name(name)?;
        let data = self.inode_data(inode)?;
        let h = self
            .open_inode_for_ea(&data, FILE_READ_EA)
            .map_err(win_err_to_linux)?;

        let value = if is_reserved_xattr(name) {
            let cap = query_ea(h.as_raw(), KRUN_CAP_EA).map_err(win_err_to_linux)?;
            if cap.is_empty() {
                return Err(enodata());
            }
            cap
        } else {
            let blob = query_ea(h.as_raw(), KRUN_XATTR_EA).map_err(win_err_to_linux)?;
            parse_xattrs(&blob)
                .into_iter()
                .find(|(n, _)| n.as_slice() == name)
                .map(|(_, value)| value)
                .ok_or_else(enodata)?
        };

        if size == 0 {
            Ok(GetxattrReply::Count(value.len() as u32))
        } else if size < value.len() as u32 {
            Err(io::Error::from_raw_os_error(linux_errno_raw(libc::ERANGE)))
        } else {
            Ok(GetxattrReply::Value(value))
        }
    }

    fn listxattr(&self, _ctx: Context, inode: Inode, size: u32) -> io::Result<ListxattrReply> {
        if matches!(self.cfg.semantics, PermissionSemantics::LinuxSimplified) || !self.cfg.xattr {
            return Err(enosys());
        }

        let data = self.inode_data(inode)?;
        let h = self
            .open_inode_for_ea(&data, FILE_READ_EA)
            .map_err(win_err_to_linux)?;
        let eas = query_eas(h.as_raw(), &[KRUN_XATTR_EA, KRUN_CAP_EA]).map_err(win_err_to_linux)?;
        let find = |name: &[u8]| {
            eas.iter()
                .find(|(ea_name, _)| ea_name.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.as_slice())
        };

        let mut buf = Vec::new();
        if let Some(blob) = find(KRUN_XATTR_EA) {
            for (name, _) in parse_xattrs(blob) {
                buf.extend_from_slice(&name);
                buf.push(0);
            }
        }
        if find(KRUN_CAP_EA).is_some_and(|cap| !cap.is_empty()) {
            buf.extend_from_slice(SECURITY_CAPABILITY);
            buf.push(0);
        }

        if size == 0 {
            Ok(ListxattrReply::Count(buf.len() as u32))
        } else if size < buf.len() as u32 {
            Err(io::Error::from_raw_os_error(linux_errno_raw(libc::ERANGE)))
        } else {
            Ok(ListxattrReply::Names(buf))
        }
    }

    fn removexattr(&self, _ctx: Context, inode: Inode, name: &CStr) -> io::Result<()> {
        if matches!(self.cfg.semantics, PermissionSemantics::LinuxSimplified) || !self.cfg.xattr {
            return Err(enosys());
        }

        let name = name.to_bytes();
        check_xattr_name(name)?;
        if is_reserved_xattr(name) {
            return Err(io::Error::from_raw_os_error(linux_errno_raw(libc::EACCES)));
        }

        let data = self.inode_data(inode)?;
        let _guard = data.xattr_lock.lock().unwrap();
        let h = self
            .open_inode_for_ea(&data, FILE_READ_EA | FILE_WRITE_EA)
            .map_err(win_err_to_linux)?;
        let mut xattrs =
            parse_xattrs(&query_ea(h.as_raw(), KRUN_XATTR_EA).map_err(win_err_to_linux)?);
        let before = xattrs.len();
        xattrs.retain(|(n, _)| n.as_slice() != name);
        if xattrs.len() == before {
            return Err(enodata());
        }
        let blob = pack_xattrs(&xattrs);
        set_eas(h.as_raw(), &[(KRUN_XATTR_EA, &blob)]).map_err(win_err_to_linux)
    }

    fn fallocate(
        &self,
        _ctx: Context,
        inode: Inode,
        handle: Handle,
        _mode: u32,
        offset: u64,
        length: u64,
    ) -> io::Result<()> {
        // EBADF - fd is not a valid file descriptor, or is not opened for writing.
        if is_handle_read_only(handle) {
            return Err(ebadf());
        }

        let file = self
            .reopen_inode(inode, handle, GENERIC_READ | GENERIC_WRITE)
            .map_err(win_err_to_linux)?;

        // EFBIG - offset+size exceeds the maximum file size.
        let target = offset
            .checked_add(length)
            .ok_or_else(|| io::Error::from_raw_os_error(linux_errno_raw(libc::EFBIG)))?;
        let current = file.metadata().map_err(win_err_to_linux)?.len();
        if target > current {
            file.set_len(target).map_err(win_err_to_linux)?;
        }
        Ok(())
    }

    fn lseek(
        &self,
        _ctx: Context,
        inode: Inode,
        handle: Handle,
        offset: u64,
        whence: u32,
    ) -> io::Result<u64> {
        // All I/O uses explicit offsets (pread/pwrite), so there is no
        // persistent file-position cursor. SEEK_SET and SEEK_CUR are
        // pure arithmetic; SEEK_END needs the current file length.
        match whence {
            0 => Ok(offset), // SEEK_SET
            1 => Ok(offset), // SEEK_CUR (cursor always at 0)
            2 => {
                // SEEK_END
                let file = self
                    .reopen_inode(inode, handle, FILE_READ_ATTRIBUTES)
                    .map_err(win_err_to_linux)?;
                let len = file.metadata().map_err(win_err_to_linux)?.len();
                Ok((len as i64 + offset as i64) as u64)
            }
            3 => Ok(offset), // SEEK_DATA
            4 => {
                // SEEK_HOLE — return EOF
                let file = self
                    .reopen_inode(inode, handle, FILE_READ_ATTRIBUTES)
                    .map_err(win_err_to_linux)?;
                let len = file.metadata().map_err(win_err_to_linux)?.len();
                Ok(len)
            }
            _ => Err(einval()),
        }
    }

    fn setupmapping(
        &self,
        _ctx: Context,
        inode: Inode,
        handle: Handle,
        foffset: u64,
        len: u64,
        flags: u64,
        moffset: u64,
        host_shm_base: u64,
        shm_size: u64,
    ) -> io::Result<()> {
        use std::os::windows::io::AsRawHandle;
        use std::ptr;
        use windows_sys::Win32::System::Memory::{
            CreateFileMappingW, FILE_MAP_READ, FILE_MAP_WRITE, MapViewOfFileEx, PAGE_READONLY,
            PAGE_READWRITE,
        };

        let mut sys_info: SYSTEM_INFO = unsafe { std::mem::zeroed() };
        unsafe { GetSystemInfo(&mut sys_info) };
        let granularity = sys_info.dwAllocationGranularity as u64;

        if !foffset.is_multiple_of(granularity) {
            error!("foffset {foffset} is not aligned to {granularity}");
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }

        if (moffset + len) > shm_size {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }

        let is_write = (flags & fuse::SetupmappingFlags::WRITE.bits()) != 0;
        let page_flags = if is_write {
            PAGE_READWRITE
        } else {
            PAGE_READONLY
        };
        let map_flags = if is_write {
            FILE_MAP_READ | FILE_MAP_WRITE
        } else {
            FILE_MAP_READ
        };

        let addr = host_shm_base + moffset;
        debug!("setupmapping: ino {inode:?} addr={addr:x} len={len}");

        let file = self
            .reopen_inode(inode, handle, GENERIC_READ)
            .map_err(win_err_to_linux)?;
        let handle_raw = file.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;

        // 1. Create a file mapping object from the open file handle
        let mapping_handle =
            unsafe { CreateFileMappingW(handle_raw, ptr::null(), page_flags, 0, 0, ptr::null()) };

        if mapping_handle.is_null() {
            return Err(io::Error::last_os_error());
        }

        // 2. Map the view exactly into the guest's DAX window address
        let ret = unsafe {
            MapViewOfFileEx(
                mapping_handle,
                map_flags,
                (foffset >> 32) as u32,
                (foffset & 0xFFFFFFFF) as u32,
                len as usize,
                addr as *mut _,
            )
        };

        // The mapping handle can be safely closed after the view is mapped;
        // the mapping remains valid until UnmapViewOfFile is called.
        unsafe { windows_sys::Win32::Foundation::CloseHandle(mapping_handle) };

        if ret.Value.is_null() {
            return Err(io::Error::last_os_error());
        }

        Ok(())
    }

    fn removemapping(
        &self,
        _ctx: Context,
        requests: Vec<fuse::RemovemappingOne>,
        host_shm_base: u64,
        shm_size: u64,
    ) -> io::Result<()> {
        use windows_sys::Win32::System::Memory::UnmapViewOfFile;

        for req in requests {
            let addr = host_shm_base + req.moffset;
            if (req.moffset + req.len) > shm_size {
                return Err(einval());
            }
            debug!("removemapping: addr={addr:x} len={}", req.len);

            // Unmap the file view from the guest's DAX window
            let ret = unsafe {
                UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                    Value: addr as *mut _,
                })
            };
            if ret == 0 {
                return Err(io::Error::last_os_error());
            }
        }

        Ok(())
    }
}

/// Who the host itself is, for a policy that asks after a file's mode: the stored owner and mode
/// as they are, not as a guest user would be shown them.
const HOST_CTX: Context = Context {
    uid: 0,
    gid: 0,
    pid: 0,
};

impl PassthroughFs {
    /// `info` as the policy sees a host file: its volume and file ID, its type and stored
    /// permission bits, and its links.
    fn host_node_of(&self, info: &FileInfo, volume_serial: u32, stored: OverrideStat) -> HostNode {
        let st = build_stat64(
            &HOST_CTX,
            PermissionSemantics::LinuxComplete,
            None,
            None,
            info,
            0,
            None,
            Some(stored),
        );
        HostNode {
            dev: volume_serial as u64,
            ino: info.FileId as u64,
            mnt_id: None,
            mode: st.st_mode,
            nlink: info.NumberOfLinks as u64,
        }
    }

    /// `path`'s attributes, stored owner and mode, and volume, never what a reparse point leads
    /// to; `None` if there's no such file. `volume_serial` is the volume to take unless the
    /// entry has to be opened to learn it.
    fn host_info(
        &self,
        path: &Path,
        volume_serial: Option<u32>,
    ) -> io::Result<Option<(FileInfo, OverrideStat, u32)>> {
        if let Some(volume_serial) = volume_serial {
            match query_by_name(self.root.as_root(), path) {
                Ok(Some((info, stored))) => {
                    return Ok(Some((info, stored.unwrap_or_default(), volume_serial)));
                }
                // The file system can't answer by name: open the entry instead.
                Ok(None) => {}
                Err(e) if is_missing(&e) || is_being_deleted(&e) => return Ok(None),
                Err(e) => return Err(e),
            }
        }
        let handle = match open_handle(self.root.as_root(), path, &TO_IDENTIFY) {
            Ok(handle) => HandleGuard(handle),
            Err(e) if is_missing(&e) || is_being_deleted(&e) => return Ok(None),
            Err(e) => return Err(e),
        };
        let info = get_file_info_by_handle_compat(handle.as_raw())?;
        let volume_serial = get_volume_serial_by_handle(handle.as_raw())?;
        Ok(Some((info, OverrideStat::default(), volume_serial)))
    }
}

/// Where `handle` is now, as the host resolves it: its NT path, normalized to the case the file
/// system keeps. `None` if no name reaches it.
fn final_path(handle: HANDLE) -> io::Result<Option<PathBuf>> {
    let mut buf = vec![0u16; 512];
    loop {
        // SAFETY: the handle is open, and the call writes at most `buf.len()` units to `buf`.
        let n = unsafe {
            GetFinalPathNameByHandleW(
                handle,
                buf.as_mut_ptr(),
                buf.len() as u32,
                FILE_NAME_NORMALIZED | VOLUME_NAME_NT,
            )
        } as usize;
        if n == 0 {
            let e = io::Error::last_os_error();
            return if is_missing(&e) { Ok(None) } else { Err(e) };
        }
        if n < buf.len() {
            buf.truncate(n);
            return Ok(Some(PathBuf::from(OsString::from_wide(&buf))));
        }
        // Too short: `n` is the length it needs, with the NUL.
        buf.resize(n, 0);
    }
}

/// Where the file open as `handle` is now beneath the directory open as `root`, as `final_path`.
/// `None` if it's elsewhere, or was removed.
fn path_beneath(root: HANDLE, handle: HANDLE) -> io::Result<Option<PathBuf>> {
    let Some(path) = final_path(handle)? else {
        return Ok(None);
    };
    let Some(root) = final_path(root)? else {
        return Ok(None);
    };
    // Asked after the path, so a file removed while it was read back isn't given one.
    if get_file_info_by_handle_compat(handle)?.NumberOfLinks == 0 {
        return Ok(None);
    }
    Ok(path.strip_prefix(&root).ok().map(Path::to_path_buf))
}

impl PassthroughFs {
    /// The entry of `data` itself, as the server reaches it, opened to read its attributes.
    fn open_host_node(&self, data: &InodeData) -> io::Result<HandleGuard> {
        if data.inode == fuse::ROOT_ID {
            return duplicate_handle(self.root.as_raw()).map(HandleGuard);
        }
        self.open_inode(data, &TO_IDENTIFY).map(HandleGuard)
    }
}

impl PassthroughFs {
    /// The path of a node ID in the share, `None` where there is none or the drive can't tell.
    fn path_in_share(&self, inode: Inode) -> io::Result<Option<PathBuf>> {
        let data = self.inode_data(inode)?;
        if let Some(opener) = self.root.as_root().opener {
            // The ID of a file on another volume, which a junction leads to, is not of the
            // share's: neither is its path.
            return match data.volume_serial == self.root_volume_serial {
                true if inode == fuse::ROOT_ID => Ok(Some(PathBuf::new())),
                true => opener
                    .path(data.file_index)
                    .map_err(|status| win_err_to_linux(opener_error(status))),
                false => Ok(None),
            };
        }
        let handle = match self.open_host_node(&data) {
            Ok(handle) => handle,
            Err(e) if is_missing(&e) || is_being_deleted(&e) => return Ok(None),
            Err(e) => return Err(win_err_to_linux(e)),
        };
        path_beneath(self.root.as_raw(), handle.as_raw()).map_err(win_err_to_linux)
    }
}

impl HostNodes for PassthroughFs {
    fn host_node(&self, inode: Inode) -> io::Result<HostNode> {
        let data = self.inode_data(inode)?;
        let missing = HostNode {
            dev: data.volume_serial as u64,
            ino: data.file_index,
            mnt_id: None,
            mode: 0,
            nlink: 0,
        };
        if inode != fuse::ROOT_ID
            && data.volume_serial == self.root_volume_serial
            // Costs less than an open, and tells all of it. Any failure is the open's to tell.
            && let Ok(Some((info, stored))) =
                query_by_name(self.root.as_root(), &data.get_path())
            && info.FileId as u64 == data.file_index
        {
            let stored = stored.unwrap_or_default();
            return Ok(self.host_node_of(&info, data.volume_serial, stored));
        }
        // No name reaches the file any more. It is still the file the ID stands for, with no
        // links, as the Linux backend says of it through the descriptor it keeps.
        let handle = match self.open_host_node(&data) {
            Ok(handle) => handle,
            Err(e) if is_missing(&e) || is_being_deleted(&e) => return Ok(missing),
            Err(e) => return Err(win_err_to_linux(e)),
        };
        let info = get_file_info_by_handle_compat(handle.as_raw()).map_err(win_err_to_linux)?;
        if info.FileId as u64 != data.file_index {
            return Ok(missing);
        }
        let stored = data.override_stat(info.ChangeTime, || self.read_metadata(&data));
        Ok(self.host_node_of(&info, data.volume_serial, stored))
    }

    fn host_child(&self, parent: Inode, name: &CStr) -> io::Result<Option<HostNode>> {
        let parent_data = self.parent_data(parent)?;
        let path = child_path(self.root.as_root(), &parent_data.get_path(), name)?;
        // A child of a junction or volume mount point may be on another volume.
        let volume = (!parent_data.is_mount_point).then_some(parent_data.volume_serial);
        Ok(self
            .host_info(&path, volume)
            .map_err(win_err_to_linux)?
            .map(|(info, stored, volume_serial)| self.host_node_of(&info, volume_serial, stored)))
    }

    fn host_place(&self, inode: Inode) -> io::Result<HostPlace> {
        Ok(match self.path_in_share(inode)? {
            Some(path) => HostPlace::Inside(path),
            None => HostPlace::Unknown,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::ffi::CString;
    use std::fs;
    use std::io::{Read, Write};
    use std::os::windows::fs::FileExt;
    use std::os::windows::fs::symlink_file;
    use std::os::windows::io::AsRawHandle;
    use std::process;
    use std::sync::atomic::AtomicI32;

    use windows_sys::Win32::Foundation::{
        LocalFree, STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_NOT_FOUND,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSidToSidW, EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW,
        SE_FILE_OBJECT, SetEntriesInAclW, SetNamedSecurityInfoW, TRUSTEE_IS_SID,
    };
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, CreateRestrictedToken, DACL_SECURITY_INFORMATION,
        DISABLE_MAX_PRIVILEGE, DuplicateTokenEx, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, PSID,
        RevertToSelf, SE_PRIVILEGE_REMOVED, SID_AND_ATTRIBUTES, SUB_CONTAINERS_AND_OBJECTS_INHERIT,
        SecurityImpersonation, TOKEN_ALL_ACCESS, TOKEN_PRIVILEGES, TokenImpersonation,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcessToken, SetThreadToken,
    };

    use super::super::super::dynamic_root::{DynamicRootFs, DynamicShares};
    use super::super::super::policy::tests::identity_at;
    use super::super::super::policy::{Deferrals, FsPolicy, FsRequest, FsVerdict, PolicyFs};
    use super::super::opener::FsOpened;
    use super::*;

    /// As a root, for a path that is a full one: the tests look from outside the share.
    const FULL_PATH: Root = Root {
        dir: ptr::null_mut(),
        opener: None,
    };

    const CTX: Context = Context {
        uid: 0,
        gid: 0,
        pid: 0,
    };

    /// A shared directory holding one entry, with a file beside the share that no name
    /// of an entry can reach. Taken down with everything under it when a test ends.
    /// Set for a run of these tests in which every share has an opener.
    const THROUGH_OPENER: &str = "KRUN_TEST_THROUGH_OPENER";

    pub(super) fn opener_of_the_run(root: &HandleGuard) -> Option<Arc<dyn FsOpener>> {
        env::var_os(THROUGH_OPENER)?;
        Some(Elsewhere::new(root, false))
    }

    /// An opener that makes the calls on threads of their own, which go by the process's own
    /// token, and records what it's asked.
    struct Elsewhere {
        root: SharedRoot,
        /// Whether what a junction in the share leads to is refused, as to a process that has no
        /// rights on it.
        keeps_inside: bool,
        asked: Mutex<Vec<String>>,
        /// The status everything is refused with, or 0.
        refusal: AtomicI32,
    }

    impl Elsewhere {
        fn new(root: &HandleGuard, keeps_inside: bool) -> Arc<Self> {
            let root = duplicate_handle(root.as_raw()).unwrap();
            Arc::new(Self {
                root: SharedRoot {
                    dir: HandleGuard(root),
                    opener: None,
                },
                keeps_inside,
                asked: Mutex::new(Vec::new()),
                refusal: AtomicI32::new(0),
            })
        }

        /// An opener for `share`, and its root, open.
        fn with_dir(share: &Share) -> (Arc<Self>, OwnedHandle) {
            let root = open_entry(FULL_PATH, &share.root, FILE_READ_ATTRIBUTES).unwrap();
            (Self::new(&root, true), owned(root.into_raw()))
        }

        /// The root of `share` with an opener, and that.
        fn of(share: &Share) -> (Arc<Self>, SharedRoot) {
            let (opener, dir) = Self::with_dir(share);
            let root = SharedRoot::from_handle(dir, Some(opener.clone())).unwrap();
            (opener, root)
        }

        fn take(&self) -> Vec<String> {
            mem::take(&mut self.asked.lock().unwrap())
        }

        fn answer<T: Send>(
            &self,
            asked: String,
            path: &Path,
            call: impl FnOnce(Root) -> io::Result<T> + Send,
        ) -> Result<T, i32> {
            self.asked.lock().unwrap().push(asked);
            assert_relative(path);
            let refusal = self.refusal.load(Ordering::SeqCst);
            if refusal != 0 {
                return Err(refusal);
            }
            std::thread::scope(|scope| {
                scope
                    .spawn(|| {
                        let root = self.root.as_root();
                        if let Some(dir) = path.parent()
                            && self.keeps_inside
                        {
                            let through = OpenFlags {
                                create_options: 0,
                                ..TO_IDENTIFY
                            };
                            let dir = open_handle(root, dir, &through).map(HandleGuard);
                            let dir = dir.map_err(|_| LAST_STATUS.get())?;
                            if path_beneath(root.dir, dir.as_raw()).unwrap().is_none() {
                                return Err(STATUS_ACCESS_DENIED);
                            }
                        }
                        call(root).map_err(|_| LAST_STATUS.get())
                    })
                    .join()
                    .unwrap()
            })
        }
    }

    fn assert_relative(path: &Path) {
        let text = path.to_str().unwrap();
        assert!(
            text.is_empty()
                || text
                    .split('\\')
                    .all(|name| !["", ".", ".."].contains(&name) && !name.contains(['/', ':'])),
            "{text} isn't relative to the root"
        );
    }

    fn how_of(how: &FsOpen) -> OpenFlags {
        OpenFlags {
            desired_access: how.access,
            create_disposition: how.disposition,
            create_options: how.options,
        }
    }

    fn owned(handle: HANDLE) -> OwnedHandle {
        // SAFETY: the caller has just opened it.
        unsafe { OwnedHandle::from_raw_handle(handle) }
    }

    impl FsOpener for Elsewhere {
        fn open(&self, path: &Path, how: &FsOpen) -> Result<FsOpened, i32> {
            self.answer(format!("open {}", path.display()), path, |root| {
                let opened = open_handle_reporting_creation(root, path, &how_of(how));
                opened.map(|(handle, created)| FsOpened {
                    handle: owned(handle),
                    created,
                })
            })
        }

        fn open_id(&self, id: u64, how: &FsOpen) -> Result<FsOpened, i32> {
            assert_eq!(how.disposition, FILE_OPEN);
            self.answer("open_id".into(), Path::new(""), |root| {
                Ok(FsOpened {
                    handle: owned(open_by_id(root, id, &how_of(how))?),
                    created: false,
                })
            })
        }

        fn query(&self, path: &Path, class: i32, out: &mut [u8]) -> Result<(), i32> {
            fn bytes<T>(root: Root, path: &Path, class: i32) -> io::Result<Vec<u8>> {
                let info: T = query_information_by_name(root, path, class)?.unwrap();
                // SAFETY: `T` is plain data that the call filled.
                let info = unsafe {
                    slice::from_raw_parts((&raw const info).cast::<u8>(), mem::size_of::<T>())
                };
                Ok(info.to_vec())
            }
            #[allow(non_upper_case_globals)]
            let read = match class {
                FileStatInformation => bytes::<FileInfo>,
                FileStatLxInformation => bytes::<FILE_STAT_LX_INFORMATION>,
                class => panic!("class {class} was asked for"),
            };
            let info = self.answer(format!("query {}", path.display()), path, |root| {
                read(root, path, class)
            })?;
            out.copy_from_slice(&info);
            Ok(())
        }

        fn name(
            &self,
            file: BorrowedHandle<'_>,
            path: &Path,
            class: i32,
            flags: u32,
        ) -> Result<(), i32> {
            self.answer(format!("name {}", path.display()), path, |root| {
                name_by_handle(file.as_raw_handle(), root, path, class, flags)
            })
        }

        fn exchange(
            &self,
            a: BorrowedHandle<'_>,
            a_path: &Path,
            b: BorrowedHandle<'_>,
            b_path: &Path,
        ) -> Result<(), i32> {
            let asked = format!("exchange {} {}", a_path.display(), b_path.display());
            assert_relative(b_path);
            self.answer(asked, a_path, |root| {
                exchange_entries(root, a.as_raw_handle(), a_path, b.as_raw_handle(), b_path)
            })
        }

        fn path(&self, id: u64) -> Result<Option<PathBuf>, i32> {
            self.answer("path".into(), Path::new(""), |root| {
                match open_by_id(root, id, &TO_IDENTIFY).map(HandleGuard) {
                    Ok(file) => path_beneath(root.dir, file.as_raw()),
                    Err(_) if LAST_STATUS.get() == STATUS_INVALID_PARAMETER => Ok(None),
                    Err(e) => Err(e),
                }
            })
        }
    }

    /// The tests of this file system once more, each on shares with an opener.
    #[test]
    fn every_test_passes_through_an_opener() {
        if env::var_os(THROUGH_OPENER).is_some() {
            return;
        }
        let run = process::Command::new(env::current_exe().unwrap())
            .arg("virtio::fs::")
            .env(THROUGH_OPENER, "1")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&run.stdout);
        assert!(run.status.success(), "{said}");
        assert!(!said.contains("running 0 tests"), "{said}");
    }

    /// Asks all there is to ask of a request's files, and allows it.
    struct Curious;

    impl FsPolicy for Curious {
        fn check(&self, request: &FsRequest) -> FsVerdict {
            for object in [Some(request.object()), request.target()]
                .into_iter()
                .flatten()
            {
                object.node();
                object.parent();
                object.path();
                assert!(!object.unidentified());
            }
            FsVerdict::Allow
        }
    }

    /// Each call may be another process's to make, so one more is one to notice.
    #[test]
    fn an_operation_asks_an_opener_no_more_than_it_has_to() {
        for policed in [false, true] {
            let share = Share::new(&format!("opener-counts-{policed}"));
            let (opener, root) = Elsewhere::of(&share);
            let config = Config {
                root: Some(Arc::new(root)),
                ..Default::default()
            };
            serve_confined(config, |fs| {
                if policed {
                    let deferrals = Arc::new(Deferrals::new().unwrap());
                    count_calls(&PolicyFs::new(fs, Arc::new(Curious), deferrals), &opener, 1);
                } else {
                    count_calls(&fs, &opener, 0);
                }
            });
        }
    }

    /// Do one of each operation in the directory "sub", and compare how often each asks `opener`
    /// with what it may, which is `column` of each.
    fn count_calls<F>(fs: &F, opener: &Elsewhere, column: usize)
    where
        F: FileSystem<Inode = Inode, Handle = Handle>,
    {
        let top = fuse::ROOT_ID;
        let ext = Extensions::default;
        let rw = libc::O_RDWR as u32;
        let sub = fs.lookup(CTX, top, c"sub").unwrap().inode;
        opener.take();
        let mut counts = Vec::new();
        let mut count = |what: &'static str, expected: [usize; 2]| {
            let asked = opener.take();
            println!("{what}: {asked:?}");
            counts.push((what, asked.len(), expected[column]));
        };

        let file = fs.lookup(CTX, sub, c"inside.txt").unwrap().inode;
        count("lookup", [1, 1]);
        assert!(fs.lookup(CTX, sub, c"none").is_err());
        count("lookup of no file", [1, 1]);
        fs.getattr(CTX, file, None).unwrap();
        count("getattr", [1, 1]);
        fs.getattr(CTX, top, None).unwrap();
        // For what is stored for it, which isn't kept while it may still change.
        count("getattr of the root, just made", [1, 1]);
        fs.statfs(CTX, file).unwrap();
        count("statfs", [0, 0]);
        let handle = fs.open(CTX, file, false, rw).unwrap().0.unwrap();
        count("open", [1, 3]);
        fs.getattr(CTX, file, Some(handle)).unwrap();
        fs.fsync(CTX, file, false, handle).unwrap();
        fs.release(CTX, file, 0, handle, false, false, None)
            .unwrap();
        count("getattr, fsync and release of an open file", [0, 0]);
        let listing = fs.opendir(CTX, sub, 0).unwrap().0.unwrap();
        fs.readdir(CTX, sub, listing, 4096, 0, |_| Ok(1)).unwrap();
        fs.releasedir(CTX, sub, 0, listing).unwrap();
        count("opendir and readdir", [1, 3]);
        let made = fs
            .create(CTX, sub, c"made", 0o644, false, rw, 0, ext())
            .unwrap();
        let handle = made.1.unwrap();
        fs.release(CTX, made.0.inode, 0, handle, false, false, None)
            .unwrap();
        count("create", [1, 4]);
        fs.mkdir(CTX, sub, c"dir", 0o755, 0, ext()).unwrap();
        count("mkdir", [1, 4]);
        fs.mknod(CTX, sub, c"node", S_IFREG as u32 | 0o644, 0, 0, ext())
            .unwrap();
        count("mknod", [1, 4]);
        let link = fs.symlink(CTX, c"made", sub, c"link", ext()).unwrap().inode;
        count("symlink", [1, 4]);
        fs.readlink(CTX, link).unwrap();
        count("readlink", [1, 3]);
        fs.lookup(CTX, sub, c"link").unwrap();
        count("lookup of a symlink", [2, 2]);
        let attr = || stat64 {
            st_mode: 0o600,
            st_size: 1,
            // SAFETY: plain data, for which all-zero bytes are a valid value.
            ..unsafe { mem::zeroed() }
        };
        let mode = SetattrValid::MODE;
        fs.setattr(CTX, file, attr(), None, mode).unwrap();
        count("chmod", [1, 3]);
        let times = SetattrValid::ATIME | SetattrValid::MTIME;
        fs.setattr(CTX, file, attr(), None, times).unwrap();
        count("utimes", [1, 3]);
        fs.setattr(CTX, file, attr(), None, SetattrValid::SIZE)
            .unwrap();
        count("truncate", [1, 3]);
        fs.setxattr(CTX, file, c"user.a", b"1", 0).unwrap();
        count("setxattr", [1, 3]);
        let _ = fs.getxattr(CTX, file, c"user.a", 0).unwrap();
        count("getxattr", [1, 3]);
        let _ = fs.listxattr(CTX, file, 0).unwrap();
        count("listxattr", [1, 3]);
        fs.removexattr(CTX, file, c"user.a").unwrap();
        count("removexattr", [1, 3]);
        fs.link(CTX, file, sub, c"linked").unwrap();
        count("link", [3, 8]);
        fs.rename(CTX, sub, c"made", sub, c"moved", 0).unwrap();
        count("rename", [2, 8]);
        fs.rename(CTX, sub, c"moved", sub, c"node", 0).unwrap();
        count("rename over a file", [2, 8]);
        let exchange = LINUX_RENAME_EXCHANGE as u32;
        fs.rename(CTX, sub, c"node", sub, c"linked", exchange)
            .unwrap();
        count("exchange", [3, 9]);
        fs.unlink(CTX, sub, c"node").unwrap();
        count("unlink", [1, 4]);
        fs.rmdir(CTX, sub, c"dir").unwrap();
        count("rmdir", [1, 4]);
        fs.unlink(CTX, sub, c"link").unwrap();
        count("unlink of a symlink", [1, 4]);
        let handle = fs
            .create(CTX, top, c"top", 0o644, false, rw, 0, ext())
            .unwrap();
        count("create in the root", [1, 3]);
        fs.release(
            CTX,
            handle.0.inode,
            0,
            handle.1.unwrap(),
            false,
            false,
            None,
        )
        .unwrap();
        fs.unlink(CTX, top, c"top").unwrap();
        count("unlink in the root", [1, 3]);

        let off: Vec<_> = counts
            .iter()
            .filter(|(_, asked, expected)| asked > expected)
            .collect();
        assert!(off.is_empty(), "asked, expected: {off:?}");
    }

    /// The entry of a dynamic share, which is added by a process that can't reach it, under a
    /// path that leads nowhere.
    #[test]
    fn a_dynamic_share_is_served_through_its_opener() {
        let share = Share::new("opener-dynamic");
        let (opener, dir) = Elsewhere::with_dir(&share);
        confined(|| {
            let shares = DynamicShares::new();
            let nowhere = Path::new(r"Q:\nowhere\at all");
            shares
                .add_open("entry", nowhere, dir, Some(opener.clone()), false)
                .unwrap();
            let fs = DynamicRootFs::new(Config::default(), &shares);
            let deferrals = Arc::new(Deferrals::new().unwrap());
            let fs = PolicyFs::new(fs, Arc::new(Curious), deferrals);
            fs.init(FsOptions::empty()).unwrap();
            let entry = fs.lookup(CTX, fuse::ROOT_ID, c"entry").unwrap().inode;
            let sub = fs.lookup(CTX, entry, c"sub").unwrap().inode;
            opener.take();
            fs.unlink(CTX, sub, c"inside.txt").unwrap();
            assert_eq!(
                opener.take(),
                [
                    "query sub\\inside.txt",
                    "query sub",
                    "path",
                    "open sub\\inside.txt"
                ]
            );
        });
        assert!(host_names(&share.root.join("sub")).is_empty());
    }

    #[test]
    fn what_an_opener_refuses_has_the_errno_of_its_status() {
        let share = Share::new("opener-refuses");
        let (opener, root) = Elsewhere::of(&share);
        let config = Config {
            root: Some(Arc::new(root)),
            ..Default::default()
        };
        serve_confined(config, |fs| {
            let top = fuse::ROOT_ID;
            let file = inside(&fs);
            let sub = fs.lookup(CTX, top, c"sub").unwrap().inode;
            for (status, errno) in [
                (STATUS_ACCESS_DENIED, libc::EACCES),
                (STATUS_OBJECT_NAME_NOT_FOUND, libc::ENOENT),
                (STATUS_OBJECT_NAME_COLLISION, libc::EEXIST),
                // Not a refusal: a failure all the same.
                (1, libc::EIO),
            ] {
                opener.refusal.store(status, Ordering::SeqCst);
                let expected = || match errno {
                    libc::EIO => win_err_to_linux(opener_error(1)),
                    errno => io::Error::from_raw_os_error(linux_errno_raw(errno)),
                };
                let ext = Extensions::default;
                refused(fs.open(CTX, file, false, 0), expected(), "open");
                refused(fs.lookup(CTX, sub, c"inside.txt"), expected(), "lookup");
                refused(
                    fs.mkdir(CTX, sub, c"d", 0o755, 0, ext()),
                    expected(),
                    "mkdir",
                );
                refused(fs.unlink(CTX, sub, c"inside.txt"), expected(), "unlink");
                refused(
                    fs.rename(CTX, sub, c"inside.txt", top, c"up", 0),
                    expected(),
                    "rename",
                );
                let exchange = LINUX_RENAME_EXCHANGE as u32;
                refused(
                    fs.rename(CTX, sub, c"inside.txt", top, c"sub", exchange),
                    expected(),
                    "exchange",
                );
                refused(fs.host_path(file), expected(), "path");
                // A policy is told of a file that isn't there, or that it can't be told.
                match (status, fs.host_node(file)) {
                    (STATUS_OBJECT_NAME_NOT_FOUND, node) => assert_eq!(node.unwrap().nlink, 0),
                    (_, node) => refused(node, expected(), "node"),
                }
            }
            // Asked by its ID once, and not again by its path.
            opener.refusal.store(STATUS_ACCESS_DENIED, Ordering::SeqCst);
            opener.take();
            assert!(fs.open(CTX, file, false, 0).is_err());
            assert_eq!(opener.take(), ["open_id"]);
        });
        assert_eq!(host_names(&share.root), ["sub"]);
        assert_eq!(host_names(&share.root.join("sub")), ["inside.txt"]);
    }

    struct Share {
        base: PathBuf,
        root: PathBuf,
        outside: PathBuf,
    }

    impl Share {
        fn new(tag: &str) -> Share {
            let base = env::temp_dir().join(format!("libkrun-fs-{tag}-{}", process::id()));
            let root = base.join("share");
            let outside = base.join("outside.txt");
            let _ = fs::remove_dir_all(&base);
            fs::create_dir_all(root.join("sub")).unwrap();
            fs::write(root.join("sub").join("inside.txt"), b"shared").unwrap();
            fs::write(&outside, b"host").unwrap();
            Share {
                base,
                root,
                outside,
            }
        }

        fn served(&self) -> PassthroughFs {
            self.served_as(Config::default().semantics)
        }

        fn served_as(&self, semantics: PermissionSemantics) -> PassthroughFs {
            let cfg = Config {
                root_dir: self.root.clone(),
                semantics,
                ..Default::default()
            };
            let fs = PassthroughFs::new(cfg, Arc::new(InodeAllocator::new())).unwrap();
            fs.init(FsOptions::empty()).unwrap();
            fs
        }
    }

    impl Drop for Share {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    fn name_of(path: &Path) -> CString {
        CString::new(path.to_str().unwrap()).unwrap()
    }

    /// The inode of the one file the shared directory holds.
    fn inside(fs: &PassthroughFs) -> Inode {
        let dir = fs.lookup(CTX, fuse::ROOT_ID, c"sub").unwrap().inode;
        fs.lookup(CTX, dir, c"inside.txt").unwrap().inode
    }

    struct WriteData<'a>(&'a [u8]);

    impl Read for WriteData<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl ZeroCopyReader for WriteData<'_> {
        fn read_to(&mut self, file: &File, count: usize, off: u64) -> io::Result<usize> {
            let written = file.seek_write(&self.0[..count.min(self.0.len())], off)?;
            self.0 = &self.0[written..];
            Ok(written)
        }
    }

    #[test]
    fn append_follows_host_writes_and_delayed_write_keeps_offset() {
        let share = Share::new("append");
        let fs = share.served();
        let inode = inside(&fs);
        let (handle, _) = fs.open(CTX, inode, false, libc::O_WRONLY as u32).unwrap();
        let handle = handle.unwrap();
        let path = share.root.join("sub").join("inside.txt");
        let guest_offset = fs::metadata(&path).unwrap().len();
        fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"host")
            .unwrap();

        let flags = (libc::O_WRONLY | LINUX_O_APPEND) as u32;
        let written = fs
            .write(
                CTX,
                inode,
                handle,
                WriteData(b"guest"),
                5,
                guest_offset,
                None,
                false,
                false,
                flags,
            )
            .unwrap();
        assert_eq!(written, 5);
        assert_eq!(fs::read(&path).unwrap(), b"sharedhostguest");

        let written = fs
            .write(
                CTX,
                inode,
                handle,
                WriteData(b"S"),
                1,
                0,
                None,
                true,
                false,
                flags,
            )
            .unwrap();
        assert_eq!(written, 1);
        assert_eq!(fs::read(&path).unwrap(), b"Sharedhostguest");
        fs.release(CTX, inode, flags, handle, false, false, None)
            .unwrap();
    }

    fn eacces() -> io::Error {
        io::Error::from_raw_os_error(linux_errno_raw(libc::EACCES))
    }

    fn refused(result: io::Result<impl Sized>, expected: io::Error, what: &str) {
        match result {
            Ok(_) => panic!("{what}"),
            Err(e) => assert_eq!(e.raw_os_error(), expected.raw_os_error(), "{what}: {e:?}"),
        }
    }

    /// Set the WSL metadata extended attributes of the entry at `path` for the values given,
    /// leaving the others alone, the way a host process would.
    fn write_lx_metadata(path: &Path, stat: OverrideStat) -> io::Result<()> {
        let values = lx_metadata_values(stat);
        write_eas(FULL_PATH, path, &ea_pairs(&values))
    }

    #[test]
    fn a_name_that_is_not_one_entry_is_refused() {
        for name in [c"a\\b", c"a/b", c"a:b", c"\\Windows", c"..", c".", c""] {
            assert!(check_name(name).is_err(), "{name:?}");
        }
        assert!(check_name(c"a").is_ok());
    }

    #[test]
    fn a_symlink_target_outside_the_share_is_refused() {
        for (target, depth) in [
            (c"/etc/passwd", 2),
            (c"..", 0),
            (c"../x", 0),
            (c"a/../../x", 0),
            (c"../../x", 1),
            (c"a\\b", 0),
            (c"C:x", 0),
            (c".../../x", 1),
            (c"a/.. /x", 1),
        ] {
            assert!(
                check_symlink_target(target, depth).is_err(),
                "{target:?} at depth {depth}"
            );
        }
        for (target, depth) in [
            (c"x", 0),
            (c"./a//b/", 0),
            (c"a/../x", 0),
            (c"..", 1),
            (c"../../x", 2),
        ] {
            assert!(
                check_symlink_target(target, depth).is_ok(),
                "{target:?} at depth {depth}"
            );
        }
    }

    #[test]
    fn a_lookup_stays_within_the_shared_directory() {
        let share = Share::new("lookup");
        let fs = share.served();

        refused(
            fs.lookup(CTX, fuse::ROOT_ID, c"sub\\inside.txt"),
            einval(),
            "a separator in a name reached an entry of another directory",
        );
        refused(
            fs.lookup(CTX, fuse::ROOT_ID, &name_of(&share.outside)),
            einval(),
            "a name spelling a host path reached a file outside the share",
        );
    }

    #[test]
    fn an_unlink_stays_within_the_directory_it_names() {
        let share = Share::new("unlink");
        let fs = share.served();

        refused(
            fs.unlink(CTX, fuse::ROOT_ID, c"sub\\inside.txt"),
            einval(),
            "a separator in a name removed an entry of another directory",
        );
        assert_eq!(
            fs::read(share.root.join("sub").join("inside.txt")).unwrap(),
            b"shared"
        );
    }

    #[test]
    fn a_create_stays_within_the_shared_directory() {
        let share = Share::new("create");
        let fs = share.served();
        let made = share.base.join("made.txt");

        refused(
            fs.create(
                CTX,
                fuse::ROOT_ID,
                &name_of(&made),
                0o644,
                false,
                LINUX_O_CREAT as u32,
                0,
                Extensions::default(),
            ),
            einval(),
            "a name spelling a host path created a file outside the share",
        );
        assert!(!made.exists());
        assert_eq!(fs::read(&share.outside).unwrap(), b"host");
    }

    #[test]
    fn a_symlink_stays_within_the_shared_directory() {
        let share = Share::new("symlink");
        let fs = share.served();

        for (target, name) in [
            (c"..".to_owned(), c"up"),
            (c"..\\outside.txt".to_owned(), c"beside"),
            (name_of(&share.outside), c"host"),
        ] {
            refused(
                fs.symlink(CTX, &target, fuse::ROOT_ID, name, Extensions::default()),
                einval(),
                "a symlink target reached an entry outside the share",
            );
            let made = share.root.join(name.to_str().unwrap());
            assert!(fs::symlink_metadata(&made).is_err(), "{made:?}");
        }
    }

    #[test]
    fn a_symlink_below_the_shared_root_may_name_an_entry_of_the_root() {
        let share = Share::new("symlink-up");
        fs::write(share.root.join("top"), b"top").unwrap();
        let cfg = Config {
            root_dir: share.root.clone(),
            semantics: PermissionSemantics::LinuxSimplified,
            ..Default::default()
        };
        let fs = PassthroughFs::new(cfg, Arc::new(InodeAllocator::new())).unwrap();
        fs.init(FsOptions::empty()).unwrap();
        let sub = fs.lookup(CTX, fuse::ROOT_ID, c"sub").unwrap().inode;

        fs.symlink(CTX, c"../top", sub, c"up", Extensions::default())
            .unwrap();

        let made = fs::symlink_metadata(share.root.join("sub").join("up")).unwrap();
        assert!(made.file_type().is_symlink());
    }

    /// The value `fs` holds for xattr `name` of `inode`.
    fn xattr(fs: &PassthroughFs, inode: Inode, name: &CStr) -> Option<Vec<u8>> {
        let count = match fs.getxattr(CTX, inode, name, 0) {
            Ok(GetxattrReply::Count(count)) => count,
            Ok(GetxattrReply::Value(_)) => unreachable!("a zero size returns the count"),
            Err(e) if e.raw_os_error() == Some(linux_errno_raw(libc::ENODATA)) => return None,
            Err(e) => panic!("getxattr {name:?}: {e}"),
        };
        if count == 0 {
            return Some(Vec::new());
        }
        match fs.getxattr(CTX, inode, name, count) {
            Ok(GetxattrReply::Value(value)) => Some(value),
            Ok(GetxattrReply::Count(_)) => unreachable!("a non-zero size returns the value"),
            Err(e) if e.raw_os_error() == Some(linux_errno_raw(libc::ENODATA)) => None,
            Err(e) => panic!("getxattr {name:?}: {e}"),
        }
    }

    fn listed_xattrs(fs: &PassthroughFs, inode: Inode) -> Vec<Vec<u8>> {
        match fs.listxattr(CTX, inode, 4096).unwrap() {
            ListxattrReply::Names(names) => names
                .split(|b| *b == 0)
                .filter(|name| !name.is_empty())
                .map(<[u8]>::to_vec)
                .collect(),
            ListxattrReply::Count(n) => panic!("asked for the names, got a count of {n}"),
        }
    }

    #[test]
    fn xattr_names_are_case_sensitive() {
        let share = Share::new("xattr-case-sensitive");
        let fs = share.served();
        let file = inside(&fs);

        fs.setxattr(CTX, file, c"user.Foo", b"1", 0).unwrap();
        fs.setxattr(CTX, file, c"user.foo", b"2", 0).unwrap();

        assert_eq!(
            xattr(&fs, file, c"user.Foo").as_deref(),
            Some(b"1".as_slice())
        );
        assert_eq!(
            xattr(&fs, file, c"user.foo").as_deref(),
            Some(b"2".as_slice())
        );
        assert_eq!(
            listed_xattrs(&fs, file),
            [b"user.Foo".to_vec(), b"user.foo".to_vec()]
        );
    }

    #[test]
    fn xattr_names_differing_by_a_trailing_dot_are_separate() {
        let share = Share::new("xattr-end");
        let fs = share.served();
        let file = inside(&fs);

        fs.setxattr(CTX, file, c"user.note", b"plain", 0).unwrap();
        fs.setxattr(CTX, file, c"user.note.", b"dotted", 0).unwrap();

        assert_eq!(
            xattr(&fs, file, c"user.note").as_deref(),
            Some(b"plain".as_slice())
        );
        assert_eq!(
            xattr(&fs, file, c"user.note.").as_deref(),
            Some(b"dotted".as_slice())
        );
        assert_eq!(
            listed_xattrs(&fs, file),
            [b"user.note".to_vec(), b"user.note.".to_vec()]
        );
    }

    #[test]
    fn an_xattr_name_may_hold_a_colon() {
        let share = Share::new("xattr-colon");
        let fs = share.served();
        let file = inside(&fs);

        fs.setxattr(CTX, file, c"user.a:b", b"colon", 0).unwrap();

        assert_eq!(
            xattr(&fs, file, c"user.a:b").as_deref(),
            Some(b"colon".as_slice())
        );
    }

    #[test]
    fn an_xattr_stays_out_of_the_entrys_own_data() {
        let share = Share::new("xattr-data");
        let fs = share.served();
        let file = inside(&fs);
        let path = share.root.join("sub").join("inside.txt");

        fs.setxattr(CTX, file, c":$DATA", b"written as an xattr", 0)
            .unwrap();

        assert_eq!(fs::read(&path).unwrap(), b"shared");
        assert_eq!(
            xattr(&fs, file, c":$DATA").as_deref(),
            Some(b"written as an xattr".as_slice())
        );
        fs.removexattr(CTX, file, c":$DATA").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"shared");
    }

    #[test]
    fn only_the_exact_reserved_xattr_is_refused() {
        let share = Share::new("xattr-reserved");
        let fs = share.served();
        let file = inside(&fs);

        refused(
            fs.setxattr(CTX, file, c"security.capability", b"cap", 0),
            eacces(),
            "the reserved xattr was written by the guest",
        );
        refused(
            fs.removexattr(CTX, file, c"security.capability"),
            eacces(),
            "the reserved xattr was removed by the guest",
        );

        // Linux xattr names are case-sensitive, so another case is an ordinary xattr.
        fs.setxattr(CTX, file, c"Security.Capability", b"cap", 0)
            .unwrap();
        assert_eq!(
            xattr(&fs, file, c"Security.Capability").as_deref(),
            Some(b"cap".as_slice())
        );

        // The host sets the real one, which the guest reads and lists.
        let path = share.root.join("sub").join("inside.txt");
        write_eas(FULL_PATH, &path, &[(KRUN_CAP_EA, b"cap")]).unwrap();
        assert_eq!(
            xattr(&fs, file, c"security.capability").as_deref(),
            Some(b"cap".as_slice())
        );
        assert_eq!(
            listed_xattrs(&fs, file),
            [
                b"Security.Capability".to_vec(),
                b"security.capability".to_vec()
            ]
        );
    }

    #[test]
    fn listxattr_reports_a_capability_without_packed_xattrs() {
        let share = Share::new("xattr-cap-only");
        let fs = share.served();
        let file = inside(&fs);
        let path = share.root.join("sub").join("inside.txt");
        write_eas(FULL_PATH, &path, &[(KRUN_CAP_EA, b"cap")]).unwrap();

        assert_eq!(listed_xattrs(&fs, file), [b"security.capability".to_vec()]);
    }

    /// The entry names the host directory holds, as NTFS stores them.
    fn host_names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_rename_onto_a_trailing_dot_name_keeps_the_sibling() {
        let share = Share::new("rename-to-dot");
        fs::write(share.root.join("a"), b"from a").unwrap();
        fs::write(share.root.join("b"), b"from b").unwrap();
        let fs = share.served();

        fs.rename(CTX, fuse::ROOT_ID, c"a", fuse::ROOT_ID, c"b.", 0)
            .unwrap();

        assert_eq!(fs::read(share.root.join("b")).unwrap(), b"from b");
        assert_eq!(
            fs::read(verbatim(&share.root.join("b."))).unwrap(),
            b"from a"
        );
        assert!(!host_names(&share.root).contains(&"a".to_string()));
    }

    #[test]
    fn a_rename_from_a_trailing_dot_name_moves_the_literal_entry() {
        let share = Share::new("rename-from-dot");
        fs::write(share.root.join("b"), b"from b").unwrap();
        fs::write(verbatim(&share.root.join("b.")), b"from b dot").unwrap();
        let fs = share.served();

        fs.rename(CTX, fuse::ROOT_ID, c"b.", fuse::ROOT_ID, c"c", 0)
            .unwrap();

        assert_eq!(fs::read(share.root.join("b")).unwrap(), b"from b");
        assert_eq!(fs::read(share.root.join("c")).unwrap(), b"from b dot");
        assert!(!host_names(&share.root).contains(&"b.".to_string()));
    }

    #[test]
    fn a_noreplace_rename_through_a_trailing_dot_keeps_the_sibling() {
        let share = Share::new("noreplace-dot");
        fs::write(share.root.join("a"), b"from a").unwrap();
        fs::write(share.root.join("b"), b"from b").unwrap();
        let fs = share.served();

        fs.rename(
            CTX,
            fuse::ROOT_ID,
            c"a",
            fuse::ROOT_ID,
            c"b.",
            LINUX_RENAME_NOREPLACE as u32,
        )
        .unwrap();

        assert_eq!(fs::read(share.root.join("b")).unwrap(), b"from b");
        assert_eq!(
            fs::read(verbatim(&share.root.join("b."))).unwrap(),
            b"from a"
        );
    }

    #[test]
    fn an_exchange_through_a_trailing_dot_swaps_the_literal_entries() {
        let share = Share::new("exchange-dot");
        fs::write(share.root.join("b"), b"victim b").unwrap();
        fs::write(verbatim(&share.root.join("b.")), b"from b dot").unwrap();
        fs::write(share.root.join("c"), b"from c").unwrap();
        let fs = share.served();

        fs.rename(
            CTX,
            fuse::ROOT_ID,
            c"b.",
            fuse::ROOT_ID,
            c"c",
            LINUX_RENAME_EXCHANGE as u32,
        )
        .unwrap();

        assert_eq!(fs::read(share.root.join("b")).unwrap(), b"victim b");
        assert_eq!(
            fs::read(verbatim(&share.root.join("b."))).unwrap(),
            b"from c"
        );
        assert_eq!(fs::read(share.root.join("c")).unwrap(), b"from b dot");
    }

    #[test]
    fn a_rename_moves_the_cached_paths_of_the_entry_and_its_children() {
        let share = Share::new("rename-cached-path");
        let fs = share.served();
        let file = inside(&fs);
        fs.setxattr(CTX, file, c"user.keep", b"kept", 0).unwrap();

        fs.rename(CTX, fuse::ROOT_ID, c"sub", fuse::ROOT_ID, c"moved", 0)
            .unwrap();

        assert_eq!(
            xattr(&fs, file, c"user.keep").as_deref(),
            Some(b"kept".as_slice())
        );

        let mut attr: stat64 = unsafe { mem::zeroed() };
        attr.st_mode = S_IFREG as u32 | 0o600;
        fs.setattr(CTX, file, attr, None, SetattrValid::MODE)
            .unwrap();
        assert_eq!(
            fs.getattr(CTX, file, None).unwrap().0.st_mode & 0o777,
            0o600
        );
    }

    #[test]
    fn an_exchange_moves_both_cached_paths() {
        let share = Share::new("exchange-cached-path");
        fs::write(share.root.join("a"), b"from a").unwrap();
        fs::write(share.root.join("b"), b"from b").unwrap();
        let fs = share.served();
        let a = fs.lookup(CTX, fuse::ROOT_ID, c"a").unwrap().inode;
        let b = fs.lookup(CTX, fuse::ROOT_ID, c"b").unwrap().inode;
        fs.setxattr(CTX, a, c"user.which", b"a", 0).unwrap();
        fs.setxattr(CTX, b, c"user.which", b"b", 0).unwrap();

        fs.rename(
            CTX,
            fuse::ROOT_ID,
            c"a",
            fuse::ROOT_ID,
            c"b",
            LINUX_RENAME_EXCHANGE as u32,
        )
        .unwrap();

        assert_eq!(
            xattr(&fs, a, c"user.which").as_deref(),
            Some(b"a".as_slice())
        );
        assert_eq!(
            xattr(&fs, b, c"user.which").as_deref(),
            Some(b"b".as_slice())
        );
    }

    #[test]
    fn a_link_through_a_trailing_dot_name_keeps_the_sibling() {
        let share = Share::new("link-dot");
        fs::write(share.root.join("a"), b"from a").unwrap();
        fs::write(share.root.join("b"), b"from b").unwrap();
        let fs = share.served();
        let a = fs.lookup(CTX, fuse::ROOT_ID, c"a").unwrap().inode;

        fs.link(CTX, a, fuse::ROOT_ID, c"b.").unwrap();

        assert_eq!(fs::read(share.root.join("b")).unwrap(), b"from b");
        assert_eq!(
            fs::read(verbatim(&share.root.join("b."))).unwrap(),
            b"from a"
        );
    }

    /// Set the mode of `inode` to `mode`, through `handle` when given.
    fn set_mode(fs: &PassthroughFs, inode: Inode, mode: u32, handle: Option<Handle>) {
        let mut attr: stat64 = unsafe { mem::zeroed() };
        attr.st_mode = mode;
        fs.setattr(CTX, inode, attr, handle, SetattrValid::MODE)
            .unwrap();
    }

    #[test]
    fn a_node_made_by_mknod_keeps_its_type_in_simplified_semantics() {
        let share = Share::new("mknod-simplified");
        let fs = share.served_as(PermissionSemantics::LinuxSimplified);
        let kind = |st: &stat64| st.st_mode & libc::S_IFMT as u32;
        let fifo = S_IFIFO as u32;
        let entry = fs
            .mknod(
                CTX,
                fuse::ROOT_ID,
                c"fifo",
                fifo | 0o644,
                0,
                0o022,
                Extensions::default(),
            )
            .unwrap();
        assert_eq!(kind(&entry.attr), fifo);
        assert_eq!(entry.attr.st_mode & 0o7777, 0o644);
        // The guest gives a chmod the node's type, as Linux's FUSE client does.
        set_mode(&fs, entry.inode, fifo | 0o600, None);
        drop(fs);

        let fs = share.served_as(PermissionSemantics::LinuxSimplified);
        let again = fs.lookup(CTX, fuse::ROOT_ID, c"fifo").unwrap();
        assert_eq!(kind(&again.attr), fifo);
        assert_eq!(again.attr.st_mode & 0o7777, 0o600);
    }

    #[test]
    fn a_rename_replaces_a_file_held_open() {
        let share = Share::new("rename-over-open");
        fs::write(share.root.join("new.txt"), b"replaced").unwrap();
        let fs = share.served();
        let sub = fs.lookup(CTX, fuse::ROOT_ID, c"sub").unwrap().inode;
        let file = fs.lookup(CTX, sub, c"inside.txt").unwrap().inode;
        let handle = fs.open(CTX, file, false, 0).unwrap().0.unwrap();

        fs.rename(CTX, fuse::ROOT_ID, c"new.txt", sub, c"inside.txt", 0)
            .unwrap();

        assert_eq!(
            fs::read(share.root.join("sub").join("inside.txt")).unwrap(),
            b"replaced"
        );
        // As on Linux, the open file is still the one that was replaced, and no other
        // entry is left behind.
        let (st, _) = fs.getattr(CTX, file, Some(handle)).unwrap();
        assert_eq!(st.st_size, b"shared".len() as _);
        assert_eq!(host_names(&share.root.join("sub")), ["inside.txt"]);
        fs.release(CTX, file, 0, handle, false, false, None)
            .unwrap();
    }

    #[test]
    fn a_file_replaced_while_open_keeps_its_own_metadata() {
        let share = Share::new("rename-over-open-metadata");
        fs::write(share.root.join("new.txt"), b"replaced").unwrap();
        let fs = share.served();
        let sub = fs.lookup(CTX, fuse::ROOT_ID, c"sub").unwrap().inode;
        let file = fs.lookup(CTX, sub, c"inside.txt").unwrap().inode;
        let new = fs.lookup(CTX, fuse::ROOT_ID, c"new.txt").unwrap().inode;
        set_mode(&fs, file, 0o600, None);
        set_mode(&fs, new, 0o640, None);
        fs.setxattr(CTX, new, c"user.k", b"new", 0).unwrap();
        let handle = fs.open(CTX, file, false, 0).unwrap().0.unwrap();

        fs.rename(CTX, fuse::ROOT_ID, c"new.txt", sub, c"inside.txt", 0)
            .unwrap();

        // The name the open file had now leads to the file that replaced it.
        assert_eq!(permissions(&fs, file), 0o600);
        assert_eq!(xattr(&fs, file, c"user.k"), None);
        set_mode(&fs, file, 0o604, Some(handle));
        fs.setxattr(CTX, file, c"user.k", b"old", 0).unwrap();
        assert_eq!(permissions(&fs, file), 0o604);
        assert_eq!(permissions(&fs, new), 0o640);
        assert_eq!(xattr(&fs, new, c"user.k"), Some(b"new".to_vec()));
        fs.release(CTX, file, 0, handle, false, false, None)
            .unwrap();
    }

    #[test]
    fn a_read_only_file_held_open_is_not_replaced() {
        let share = Share::new("rename-over-open-read-only");
        fs::write(share.root.join("new.txt"), b"replaced").unwrap();
        let host = share.root.join("sub").join("inside.txt");
        let mut perms = fs::metadata(&host).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&host, perms).unwrap();
        let fs = share.served();
        let sub = fs.lookup(CTX, fuse::ROOT_ID, c"sub").unwrap().inode;
        let file = fs.lookup(CTX, sub, c"inside.txt").unwrap().inode;
        let handle = fs.open(CTX, file, false, 0).unwrap().0.unwrap();

        refused(
            fs.rename(CTX, fuse::ROOT_ID, c"new.txt", sub, c"inside.txt", 0),
            eacces(),
            "a READONLY file was replaced",
        );
        assert_eq!(fs::read(&host).unwrap(), b"shared");
        assert_eq!(host_names(&share.root.join("sub")), ["inside.txt"]);
        fs.release(CTX, file, 0, handle, false, false, None)
            .unwrap();
        let mut perms = fs::metadata(&host).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        fs::set_permissions(&host, perms).unwrap();
    }

    #[test]
    fn a_file_only_the_host_holds_open_is_not_replaced() {
        let share = Share::new("rename-over-host-open");
        fs::write(share.root.join("new.txt"), b"replaced").unwrap();
        let fs = share.served();
        let sub = fs.lookup(CTX, fuse::ROOT_ID, c"sub").unwrap().inode;
        let file = fs.lookup(CTX, sub, c"inside.txt").unwrap().inode;
        // A host program's handle, opened by file ID as the guest's are.
        let root_h = fs.root.as_raw();
        let flags = parse_linux_open_flags(0, false);
        let host_handle = HandleGuard(
            open_by_id(
                Root::unaided(root_h),
                fs.inode_data(file).unwrap().file_index,
                &flags,
            )
            .unwrap(),
        );

        refused(
            fs.rename(CTX, fuse::ROOT_ID, c"new.txt", sub, c"inside.txt", 0),
            eacces(),
            "a file only the host holds open was replaced",
        );
        assert_eq!(
            fs::read(share.root.join("sub").join("inside.txt")).unwrap(),
            b"shared"
        );
        drop(host_handle);
    }

    #[test]
    fn a_directory_does_not_replace_a_file_held_open() {
        let share = Share::new("rename-dir-over-open");
        fs::create_dir(share.root.join("dir")).unwrap();
        let fs = share.served();
        let sub = fs.lookup(CTX, fuse::ROOT_ID, c"sub").unwrap().inode;
        let file = fs.lookup(CTX, sub, c"inside.txt").unwrap().inode;
        let handle = fs.open(CTX, file, false, 0).unwrap().0.unwrap();

        assert!(
            fs.rename(CTX, fuse::ROOT_ID, c"dir", sub, c"inside.txt", 0)
                .is_err()
        );
        assert_eq!(
            fs::read(share.root.join("sub").join("inside.txt")).unwrap(),
            b"shared"
        );
        assert!(share.root.join("dir").is_dir());
        fs.release(CTX, file, 0, handle, false, false, None)
            .unwrap();
    }

    #[test]
    fn a_directory_holding_an_open_file_can_be_renamed() {
        let share = Share::new("rename-dir-with-open-file");
        let fs = share.served();
        let file = inside(&fs);
        let handle = fs.open(CTX, file, false, 0).unwrap().0.unwrap();

        // A file opened by its path would keep its directory from being renamed.
        fs.rename(CTX, fuse::ROOT_ID, c"sub", fuse::ROOT_ID, c"moved", 0)
            .unwrap();

        assert!(share.root.join("moved").join("inside.txt").exists());
        fs.release(CTX, file, 0, handle, false, false, None)
            .unwrap();
    }

    #[test]
    fn an_unlinked_file_held_open_leaves_no_name() {
        let share = Share::new("unlink-open");
        let fs = share.served();
        let sub = fs.lookup(CTX, fuse::ROOT_ID, c"sub").unwrap().inode;
        let file = fs.lookup(CTX, sub, c"inside.txt").unwrap().inode;
        let handle = fs.open(CTX, file, false, 0).unwrap().0.unwrap();

        fs.unlink(CTX, sub, c"inside.txt").unwrap();

        assert_eq!(host_names(&share.root.join("sub")), Vec::<String>::new());
        refused(
            fs.lookup(CTX, sub, c"inside.txt"),
            io::Error::from_raw_os_error(linux_errno_raw(libc::ENOENT)),
            "an unlinked name was still found",
        );
        fs.rmdir(CTX, fuse::ROOT_ID, c"sub").unwrap();
        // As on Linux, the open file is still there for its handle.
        let (st, _) = fs.getattr(CTX, file, Some(handle)).unwrap();
        assert_eq!(st.st_size, b"shared".len() as _);
        fs.release(CTX, file, 0, handle, false, false, None)
            .unwrap();
    }

    #[test]
    fn an_unlinked_file_held_open_keeps_its_own_metadata() {
        let share = Share::new("unlink-open-metadata");
        let fs = share.served();
        let sub = fs.lookup(CTX, fuse::ROOT_ID, c"sub").unwrap().inode;
        let file = fs.lookup(CTX, sub, c"inside.txt").unwrap().inode;
        set_mode(&fs, file, 0o600, None);
        let handle = fs.open(CTX, file, false, 0).unwrap().0.unwrap();

        fs.unlink(CTX, sub, c"inside.txt").unwrap();
        // Another file takes the name.
        let (entry, created, _) = fs
            .create(
                CTX,
                sub,
                c"inside.txt",
                0o640,
                false,
                (LINUX_O_CREAT | 1) as u32,
                0,
                Extensions::default(),
            )
            .unwrap();
        fs.release(CTX, entry.inode, 0, created.unwrap(), false, false, None)
            .unwrap();

        assert_eq!(permissions(&fs, file), 0o600);
        set_mode(&fs, file, 0o604, Some(handle));
        assert_eq!(permissions(&fs, file), 0o604);
        assert_eq!(permissions(&fs, entry.inode), 0o640);
        fs.release(CTX, file, 0, handle, false, false, None)
            .unwrap();
    }

    #[test]
    fn an_unlinked_file_held_open_keeps_its_own_mode_in_simplified_semantics() {
        let share = Share::new("unlink-open-simplified-mode");
        let fs = share.served_as(PermissionSemantics::LinuxSimplified);
        let sub = fs.lookup(CTX, fuse::ROOT_ID, c"sub").unwrap().inode;
        let file = fs.lookup(CTX, sub, c"inside.txt").unwrap().inode;
        set_mode(&fs, file, 0o600, None);
        let handle = fs.open(CTX, file, false, 0).unwrap().0.unwrap();

        fs.unlink(CTX, sub, c"inside.txt").unwrap();
        // Another file takes the name.
        let (entry, created, _) = fs
            .create(
                CTX,
                sub,
                c"inside.txt",
                0o640,
                false,
                (LINUX_O_CREAT | 1) as u32,
                0,
                Extensions::default(),
            )
            .unwrap();
        fs.release(CTX, entry.inode, 0, created.unwrap(), false, false, None)
            .unwrap();

        // The owner-write bit stays set, so that only the stored mode changes.
        set_mode(&fs, file, 0o606, Some(handle));
        assert_eq!(permissions(&fs, file), 0o606);
        assert_eq!(permissions(&fs, entry.inode), 0o640);
        fs.release(CTX, file, 0, handle, false, false, None)
            .unwrap();
    }

    /// Set the owner, the times and an xattr of the symlink `link`, then check each landed on
    /// the link and left `target`, the entry the link names, as it was.
    fn a_change_lands_on_the_link(fs: &PassthroughFs, link: Inode, target: &Path) {
        let target_mtime = fs::metadata(target).unwrap().modified().unwrap();

        let mut owner: stat64 = unsafe { mem::zeroed() };
        owner.st_uid = 1000;
        owner.st_gid = 1001;
        let (st, _) = fs
            .setattr(
                CTX,
                link,
                owner,
                None,
                SetattrValid::UID | SetattrValid::GID,
            )
            .unwrap();
        assert_eq!(st.st_mode & libc::S_IFMT as u32, S_IFLNK as u32);
        assert_eq!((st.st_uid, st.st_gid), (1000, 1001));

        let mut times: stat64 = unsafe { mem::zeroed() };
        times.st_mtime = 1_000_000_000;
        let (st, _) = fs
            .setattr(CTX, link, times, None, SetattrValid::MTIME)
            .unwrap();
        assert_eq!(st.st_mtime, 1_000_000_000);

        fs.setxattr(CTX, link, c"trusted.note", b"on the link", 0)
            .unwrap();
        match fs.getxattr(CTX, link, c"trusted.note", 64).unwrap() {
            GetxattrReply::Value(value) => assert_eq!(value, b"on the link"),
            GetxattrReply::Count(n) => panic!("asked for the value, got a count of {n}"),
        }
        match fs.listxattr(CTX, link, 64).unwrap() {
            ListxattrReply::Names(names) => assert_eq!(names, b"trusted.note\0"),
            ListxattrReply::Count(n) => panic!("asked for the names, got a count of {n}"),
        }

        let target_h = open_for_ea(FULL_PATH, target, FILE_READ_EA).unwrap();
        assert!(
            query_ea(target_h.as_raw(), KRUN_XATTR_EA)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            fs::metadata(target).unwrap().modified().unwrap(),
            target_mtime
        );

        fs.removexattr(CTX, link, c"trusted.note").unwrap();
        refused(
            fs.getxattr(CTX, link, c"trusted.note", 64),
            io::Error::from_raw_os_error(linux_errno_raw(libc::ENODATA)),
            "a removed xattr was still there",
        );
    }

    /// Make an NT symlink at `link` naming `target`, the kind of link `symlink` makes for the
    /// guest. Making one needs SeCreateSymbolicLinkPrivilege, so this reports false without it.
    fn nt_symlink(target: &str, link: &Path) -> bool {
        match symlink_file(target, link) {
            Ok(()) => true,
            Err(e) => {
                assert_eq!(e.raw_os_error(), Some(ERROR_PRIVILEGE_NOT_HELD as i32));
                eprintln!("skipped: making an NT symlink needs SeCreateSymbolicLinkPrivilege");
                false
            }
        }
    }

    /// Make an LX symlink at `link` naming `target`, from the bytes one is.
    fn lx_symlink(target: &[u8], link: &Path) {
        fs::write(link, b"").unwrap();
        let mut data = vec![
            0x1d,
            0,
            0,
            0xa0,
            4 + target.len() as u8,
            0,
            0,
            0,
            2,
            0,
            0,
            0,
        ];
        data.extend_from_slice(target);
        let handle = open_attributes(link, FILE_WRITE_ATTRIBUTES);
        // SAFETY: the call reads `data` and writes nothing back.
        let done = unsafe {
            DeviceIoControl(
                handle.as_raw(),
                FSCTL_SET_REPARSE_POINT,
                data.as_ptr() as *const _,
                data.len() as u32,
                ptr::null_mut(),
                0,
                &mut 0,
                ptr::null_mut(),
            )
        };
        assert_ne!(done, 0, "{}", io::Error::last_os_error());
    }

    fn reparse_tag(path: &Path) -> u32 {
        let handle = open_attributes(path, FILE_READ_ATTRIBUTES);
        get_file_info_by_handle(handle.as_raw()).unwrap().ReparseTag
    }

    /// Use the symlink `name` in the root of the share, which names `target`, as a guest does,
    /// and remove it.
    fn use_a_symlink(fs: &PassthroughFs, name: &CStr, target: &str) {
        let top = fuse::ROOT_ID;
        let found = fs.lookup(CTX, top, name).unwrap();
        let link = found.inode;
        for attr in [found.attr, fs.getattr(CTX, link, None).unwrap().0] {
            assert_eq!(
                attr.st_mode & libc::S_IFMT as u32,
                S_IFLNK as u32,
                "{name:?}"
            );
            assert_eq!(attr.st_size, target.len() as i64, "{name:?}");
        }
        assert_eq!(
            fs.readlink(CTX, link).unwrap(),
            target.as_bytes(),
            "{name:?}"
        );

        let listed = |name: &CStr| {
            let (dir, _) = fs.opendir(CTX, top, 0).unwrap();
            let mut kind = None;
            fs.readdir(CTX, top, dir.unwrap(), 65536, 0, |entry| {
                if entry.name == name.to_bytes() {
                    kind = Some(entry.type_);
                }
                Ok(1)
            })
            .unwrap();
            fs.releasedir(CTX, top, 0, dir.unwrap()).unwrap();
            kind
        };
        assert_eq!(listed(name), Some(DT_LNK), "{name:?}");

        // Over another of its kind or not, and into a directory.
        fs.symlink(CTX, c"gone", top, c"over", Extensions::default())
            .unwrap();
        fs.rename(CTX, top, name, top, c"over", 0).unwrap();
        assert_eq!(fs.readlink(CTX, link).unwrap(), target.as_bytes());
        assert_eq!(fs.lookup(CTX, top, c"over").unwrap().inode, link);
        let sub = fs.lookup(CTX, top, c"sub").unwrap().inode;
        fs.rename(CTX, top, c"over", sub, name, 0).unwrap();
        assert_eq!(fs.readlink(CTX, link).unwrap(), target.as_bytes());
        fs.unlink(CTX, sub, name).unwrap();
        let gone = io::Error::from_raw_os_error(linux_errno_raw(libc::ENOENT));
        refused(fs.lookup(CTX, sub, name), gone, "a removed link was found");
        assert_eq!(listed(name), None, "{name:?}");
    }

    #[test]
    fn a_symlink_of_either_kind_is_one_to_the_guest() {
        let share = Share::new("symlink-kinds");
        lx_symlink("sub/ünside.txt".as_bytes(), &share.root.join("lx"));
        let fs = share.served();
        use_a_symlink(&fs, c"lx", "sub/ünside.txt");
        if nt_symlink("sub\\ünside.txt", &share.root.join("nt")) {
            use_a_symlink(&fs, c"nt", "sub/ünside.txt");
        }
    }

    /// A process with the right to make a Windows symlink makes that, and one without an LX one.
    #[test]
    fn a_symlink_is_made_without_the_right_to_make_one() {
        let share = Share::new("symlink-right");
        let may = nt_symlink("sub/inside.txt", &share.base.join("probe"));
        let make = |fs: &PassthroughFs, name: &CStr| {
            let ext = Extensions::default();
            fs.symlink(CTX, c"sub/inside.txt", fuse::ROOT_ID, name, ext)
                .unwrap();
        };
        make(&share.served(), c"by-token");
        let expected = match may {
            true => IO_REPARSE_TAG_SYMLINK,
            false => IO_REPARSE_TAG_LX_SYMLINK as u32,
        };
        assert_eq!(reparse_tag(&share.root.join("by-token")), expected);

        grant_own_sid(&share.root);
        let config = Config {
            root: Some(Arc::new(unaided_root(&share))),
            ..Default::default()
        };
        serve_confined(config, |fs| {
            make(&fs, c"confined");
            let tag = Mutex::new(0);
            from_outside(|| *tag.lock().unwrap() = reparse_tag(&share.root.join("confined")));
            match tag.into_inner().unwrap() {
                IO_REPARSE_TAG_SYMLINK => {
                    eprintln!("skipped: an LX symlink: in developer mode Windows refuses no other")
                }
                tag => assert_eq!(tag, IO_REPARSE_TAG_LX_SYMLINK as u32),
            }
            use_a_symlink(&fs, c"confined", "sub/inside.txt");

            refused(
                fs.symlink(
                    CTX,
                    c"../outside.txt",
                    fuse::ROOT_ID,
                    c"out",
                    Extensions::default(),
                ),
                einval(),
                "a link out of the share was made",
            );
        });
    }

    #[test]
    fn making_a_symlink_leaves_its_target_as_it_was() {
        let share = Share::new("symlink-target");
        let target = share.root.join("sub").join("inside.txt");
        write_lx_metadata(
            &target,
            (Some(1000), Some(1000), Some(S_IFREG as u32 | 0o600)),
        )
        .unwrap();
        let fs = share.served();
        let sub = fs.lookup(CTX, fuse::ROOT_ID, c"sub").unwrap().inode;

        let link = fs
            .symlink(CTX, c"inside.txt", sub, c"in", Extensions::default())
            .unwrap();

        assert_eq!(link.attr.st_mode & libc::S_IFMT as u32, S_IFLNK as u32);
        assert_eq!(
            stored_lx(&target),
            Some((Some(1000), Some(1000), Some(S_IFREG as u32 | 0o600)))
        );
        let (st, _) = fs.getattr(CTX, inside(&fs), None).unwrap();
        assert_eq!((st.st_uid, st.st_gid, st.st_mode), (1000, 1000, 0o100600));
    }

    #[test]
    fn a_symlink_naming_its_parent_directory_is_made() {
        let share = Share::new("symlink-parent");
        let fs = share.served();
        let sub = fs.lookup(CTX, fuse::ROOT_ID, c"sub").unwrap().inode;

        let link = fs
            .symlink(CTX, c"..", sub, c"up", Extensions::default())
            .unwrap();

        assert_eq!(link.attr.st_mode & libc::S_IFMT as u32, S_IFLNK as u32);
        assert_eq!(fs.readlink(CTX, link.inode).unwrap(), b"..");
    }

    #[test]
    fn a_change_to_a_symlink_the_guest_made_lands_on_the_link() {
        let share = Share::new("symlink-change");
        let fs = share.served();
        let link = fs
            .symlink(
                CTX,
                c"sub/inside.txt",
                fuse::ROOT_ID,
                c"link",
                Extensions::default(),
            )
            .unwrap()
            .inode;

        a_change_lands_on_the_link(&fs, link, &share.root.join("sub").join("inside.txt"));
    }

    #[test]
    fn a_change_to_a_symlink_the_host_made_lands_on_the_link() {
        let share = Share::new("host-symlink-change");
        if !nt_symlink("sub\\inside.txt", &share.root.join("link")) {
            return;
        }
        let fs = share.served();
        let link = fs.lookup(CTX, fuse::ROOT_ID, c"link").unwrap().inode;

        a_change_lands_on_the_link(&fs, link, &share.root.join("sub").join("inside.txt"));
    }

    fn open_attributes(path: &Path, access: u32) -> HandleGuard {
        let flags = OpenFlags {
            desired_access: access,
            create_disposition: FILE_OPEN,
            create_options: FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
        };
        HandleGuard(open_handle(FULL_PATH, path, &flags).unwrap())
    }

    fn change_time(path: &Path) -> i64 {
        let h = open_attributes(path, FILE_READ_ATTRIBUTES);
        get_file_info_by_handle(h.as_raw()).unwrap().ChangeTime
    }

    fn set_change_time(path: &Path, change_time: i64) {
        let h = open_attributes(path, FILE_WRITE_ATTRIBUTES);
        // Zero leaves a time or the attributes as they are.
        let info = FILE_BASIC_INFO {
            ChangeTime: change_time,
            ..unsafe { mem::zeroed() }
        };
        let ok = unsafe {
            SetFileInformationByHandle(
                h.as_raw(),
                FileBasicInfo,
                &info as *const FILE_BASIC_INFO as *const _,
                mem::size_of::<FILE_BASIC_INFO>() as u32,
            )
        };
        assert_ne!(ok, 0, "{}", io::Error::last_os_error());
    }

    /// Write the WSL metadata as a host process would, then put ChangeTime back to
    /// `change_time`, as if the write had landed in the same timestamp tick.
    fn rewrite_lx_metadata_keeping(path: &Path, stat: OverrideStat, change_time: i64) {
        write_lx_metadata(path, stat).unwrap();
        set_change_time(path, change_time);
    }

    #[test]
    fn a_host_edit_of_wsl_metadata_is_seen() {
        let share = Share::new("lx-edit-settled");
        let fs = share.served();
        let file = inside(&fs);
        let path = share.root.join("sub").join("inside.txt");
        set_change_time(&path, filetime_now() - 3600 * SETTLED_CHANGE_TIME);
        assert_eq!(permissions(&fs, file), 0o644);

        write_lx_metadata(&path, (Some(0), Some(0), Some(S_IFREG as u32 | 0o4755))).unwrap();
        assert_eq!(permissions(&fs, file), 0o4755);
    }

    #[test]
    fn wsl_metadata_is_read_once_while_change_time_is_settled() {
        let share = Share::new("lx-cached");
        let fs = share.served();
        let file = inside(&fs);
        let path = share.root.join("sub").join("inside.txt");
        let settled = filetime_now() - 3600 * SETTLED_CHANGE_TIME;
        set_change_time(&path, settled);
        let (handle, _) = fs.open(CTX, file, false, 0).unwrap();
        let mode = |fs: &PassthroughFs| fs.getattr(CTX, file, handle).unwrap().0.st_mode & 0o7777;
        assert_eq!(mode(&fs), 0o644);

        // Only a getattr that skips reading the metadata still reports the old mode.
        rewrite_lx_metadata_keeping(
            &path,
            (Some(0), Some(0), Some(S_IFREG as u32 | 0o4755)),
            settled,
        );
        assert_eq!(change_time(&path), settled);
        assert_eq!(mode(&fs), 0o644);

        fs.release(CTX, file, 0, handle.unwrap(), false, false, None)
            .unwrap();
    }

    #[test]
    fn wsl_metadata_is_read_again_while_change_time_is_recent() {
        let share = Share::new("lx-recent");
        let fs = share.served();
        let file = inside(&fs);
        let path = share.root.join("sub").join("inside.txt");
        let recent = filetime_now();
        set_change_time(&path, recent);
        let (handle, _) = fs.open(CTX, file, false, 0).unwrap();
        let mode = |fs: &PassthroughFs| fs.getattr(CTX, file, handle).unwrap().0.st_mode & 0o7777;
        assert_eq!(mode(&fs), 0o644);

        rewrite_lx_metadata_keeping(
            &path,
            (Some(0), Some(0), Some(S_IFREG as u32 | 0o4755)),
            recent,
        );
        assert_eq!(mode(&fs), 0o4755);

        fs.release(CTX, file, 0, handle.unwrap(), false, false, None)
            .unwrap();
    }

    #[test]
    fn a_lookup_by_name_reports_what_an_open_handle_does() {
        let share = Share::new("by-name");
        let fs = share.served();
        let path = share.root.join("sub").join("inside.txt");
        write_lx_metadata(
            &path,
            (Some(1000), Some(1000), Some(S_IFREG as u32 | 0o600)),
        )
        .unwrap();
        let dir = fs.lookup(CTX, fuse::ROOT_ID, c"sub").unwrap();
        let by_name = fs.lookup(CTX, dir.inode, c"inside.txt").unwrap().attr;

        let (handle, _) = fs.open(CTX, by_name.st_ino, false, 0).unwrap();
        let (by_handle, _) = fs.getattr(CTX, by_name.st_ino, handle).unwrap();
        fs.release(CTX, by_name.st_ino, 0, handle.unwrap(), false, false, None)
            .unwrap();

        let fields = |st: &stat64| {
            (
                st.st_ino,
                st.st_mode,
                st.st_uid,
                st.st_gid,
                st.st_nlink,
                st.st_size,
                st.st_mtime,
                st.st_mtime_nsec,
            )
        };
        assert_eq!(fields(&by_name), fields(&by_handle));
        assert_eq!(by_name.st_mode, libc::S_IFREG as u32 | 0o600);
        assert_eq!(
            fields(&dir.attr),
            fields(&fs.getattr(CTX, dir.inode, None).unwrap().0)
        );
    }

    #[test]
    fn a_lookup_of_a_missing_name_is_enoent() {
        let share = Share::new("by-name-missing");
        let fs = share.served();
        refused(
            fs.lookup(CTX, fuse::ROOT_ID, c"missing"),
            io::Error::from_raw_os_error(linux_errno_raw(libc::ENOENT)),
            "a missing name was found",
        );
    }

    #[test]
    fn a_symlink_lookup_reports_the_link_itself() {
        let share = Share::new("by-name-symlink");
        let fs = share.served();
        fs::write(share.root.join("target.txt"), b"0123456789").unwrap();
        let link = fs
            .symlink(
                CTX,
                c"target.txt",
                fuse::ROOT_ID,
                c"link",
                Extensions::default(),
            )
            .unwrap()
            .inode;

        let target = fs.lookup(CTX, fuse::ROOT_ID, c"target.txt").unwrap().attr;
        let by_lookup = fs.lookup(CTX, fuse::ROOT_ID, c"link").unwrap().attr;
        let (by_getattr, _) = fs.getattr(CTX, link, None).unwrap();
        for attr in [by_lookup, by_getattr] {
            assert_eq!(attr.st_ino, link);
            assert_ne!(attr.st_ino, target.st_ino);
            assert_eq!(attr.st_mode & libc::S_IFMT as u32, S_IFLNK as u32);
        }
    }

    const USER: Context = Context {
        uid: 1000,
        gid: 1001,
        pid: 0,
    };

    fn stored_lx(path: &Path) -> Option<OverrideStat> {
        lx_metadata(&get_lx_info_by_name(FULL_PATH, path).unwrap().unwrap())
    }

    #[test]
    fn new_entries_keep_their_metadata_in_wsl_extended_attributes() {
        let share = Share::new("lx-new");
        let fs = share.served();
        fs.create(
            USER,
            fuse::ROOT_ID,
            c"file",
            0o640,
            false,
            LINUX_O_CREAT as u32,
            0,
            Extensions::default(),
        )
        .unwrap();
        fs.mkdir(USER, fuse::ROOT_ID, c"dir", 0o750, 0, Extensions::default())
            .unwrap();

        let file = share.root.join("file");
        let dir = share.root.join("dir");
        assert_eq!(
            stored_lx(&file),
            Some((Some(1000), Some(1001), Some(S_IFREG as u32 | 0o640)))
        );
        assert_eq!(
            stored_lx(&dir),
            Some((Some(1000), Some(1001), Some(libc::S_IFDIR as u32 | 0o750)))
        );
    }

    #[test]
    fn a_read_only_create_stores_wsl_extended_attributes() {
        let share = Share::new("lx-create-rdonly");
        let fs = share.served();

        fs.create(
            USER,
            fuse::ROOT_ID,
            c"file",
            0o640,
            false,
            LINUX_O_CREAT as u32 | LINUX_O_RDONLY,
            0,
            Extensions::default(),
        )
        .unwrap();

        assert_eq!(
            stored_lx(&share.root.join("file")),
            Some((Some(1000), Some(1001), Some(S_IFREG as u32 | 0o640)))
        );
    }

    #[test]
    fn a_host_edit_of_wsl_metadata_is_seen_through_an_open_handle() {
        let share = Share::new("lx-edit");
        let fs = share.served();
        let file = inside(&fs);
        let path = share.root.join("sub").join("inside.txt");
        set_change_time(&path, filetime_now() - 3600 * SETTLED_CHANGE_TIME);
        let (handle, _) = fs.open(CTX, file, false, 0).unwrap();
        let mode = |fs: &PassthroughFs| fs.getattr(CTX, file, handle).unwrap().0.st_mode & 0o7777;
        assert_eq!(mode(&fs), 0o644);

        write_lx_metadata(&path, (None, None, Some(S_IFREG as u32 | 0o600))).unwrap();
        assert_eq!(mode(&fs), 0o600);

        fs.release(CTX, file, 0, handle.unwrap(), false, false, None)
            .unwrap();
    }

    #[test]
    fn a_chmod_writes_wsl_extended_attributes() {
        let share = Share::new("lx-chmod");
        let fs = share.served();
        let file = inside(&fs);
        let path = share.root.join("sub").join("inside.txt");
        write_lx_metadata(
            &path,
            (Some(1000), Some(1001), Some(S_IFREG as u32 | 0o600)),
        )
        .unwrap();

        let mut attr: stat64 = unsafe { mem::zeroed() };
        attr.st_mode = S_IFREG as u32 | 0o640;
        let (reply, _) = fs
            .setattr(CTX, file, attr, None, SetattrValid::MODE)
            .unwrap();

        assert_eq!((reply.st_uid, reply.st_gid), (1000, 1001));
        assert_eq!(
            stored_lx(&path),
            Some((Some(1000), Some(1001), Some(S_IFREG as u32 | 0o640)))
        );
        let (attr, _) = fs.getattr(CTX, file, None).unwrap();
        assert_eq!(
            (attr.st_uid, attr.st_gid, attr.st_mode),
            (1000, 1001, S_IFREG as u32 | 0o640)
        );
    }

    #[test]
    fn a_chmod_of_a_directory_in_simplified_semantics_keeps_its_mode() {
        let share = Share::new("simplified-dir-chmod");
        let fs = share.served_as(PermissionSemantics::LinuxSimplified);
        let entry = fs
            .mkdir(CTX, fuse::ROOT_ID, c"dir", 0o755, 0, Extensions::default())
            .unwrap();

        let mut attr: stat64 = unsafe { mem::zeroed() };
        attr.st_mode = libc::S_IFDIR as u32 | 0o700;
        let (reply, _) = fs
            .setattr(CTX, entry.inode, attr, None, SetattrValid::MODE)
            .unwrap();
        assert_eq!(reply.st_mode, libc::S_IFDIR as u32 | 0o700);

        let (attr, _) = fs.getattr(CTX, entry.inode, None).unwrap();
        assert_eq!(attr.st_mode, libc::S_IFDIR as u32 | 0o700);
    }

    #[test]
    fn a_chmod_in_simplified_semantics_keeps_the_permission_bits() {
        let share = Share::new("simplified-chmod");
        let fs = share.served_as(PermissionSemantics::LinuxSimplified);
        let file = inside(&fs);
        let path = share.root.join("sub").join("inside.txt");

        let mut attr: stat64 = unsafe { mem::zeroed() };
        attr.st_mode = S_IFREG as u32 | 0o755;
        let (reply, _) = fs
            .setattr(CTX, file, attr, None, SetattrValid::MODE)
            .unwrap();
        assert_eq!(reply.st_mode, S_IFREG as u32 | 0o755);
        assert_eq!(
            stored_lx(&path),
            Some((None, None, Some(S_IFREG as u32 | 0o755)))
        );
        let (mut attr, _) = fs.getattr(CTX, file, None).unwrap();
        assert_eq!(attr.st_mode, S_IFREG as u32 | 0o755);

        // A chmod that drops them drops the stored ones too.
        attr.st_mode = S_IFREG as u32 | 0o644;
        fs.setattr(CTX, file, attr, None, SetattrValid::MODE)
            .unwrap();
        let (mut attr, _) = fs.getattr(CTX, file, None).unwrap();
        assert_eq!(attr.st_mode, S_IFREG as u32 | 0o644);

        // Only the owner's write bit gives way to the Read-Only attribute:
        // the group and other ones round-trip as stored.
        attr.st_mode = S_IFREG as u32 | 0o777;
        fs.setattr(CTX, file, attr, None, SetattrValid::MODE)
            .unwrap();
        let (attr, _) = fs.getattr(CTX, file, None).unwrap();
        assert_eq!(attr.st_mode, S_IFREG as u32 | 0o777);
    }

    #[test]
    fn a_chmod_in_simplified_semantics_maps_write_permission_to_the_read_only_attribute() {
        let share = Share::new("simplified-readonly");
        let fs = share.served_as(PermissionSemantics::LinuxSimplified);
        let file = inside(&fs);
        let path = share.root.join("sub").join("inside.txt");

        let mut attr: stat64 = unsafe { mem::zeroed() };
        attr.st_mode = S_IFREG as u32 | 0o555;
        fs.setattr(CTX, file, attr, None, SetattrValid::MODE)
            .unwrap();
        assert!(fs::metadata(&path).unwrap().permissions().readonly());
        let (mut attr, _) = fs.getattr(CTX, file, None).unwrap();
        assert_eq!(attr.st_mode, S_IFREG as u32 | 0o555);

        attr.st_mode = S_IFREG as u32 | 0o755;
        fs.setattr(CTX, file, attr, None, SetattrValid::MODE)
            .unwrap();
        assert!(!fs::metadata(&path).unwrap().permissions().readonly());
        let (attr, _) = fs.getattr(CTX, file, None).unwrap();
        assert_eq!(attr.st_mode, S_IFREG as u32 | 0o755);
    }

    #[test]
    fn a_default_file_mode_is_what_a_file_with_none_stored_reports_less_write_where_read_only() {
        let share = Share::new("simplified-default-mode");
        let cfg = Config {
            root_dir: share.root.clone(),
            semantics: PermissionSemantics::LinuxSimplified,
            default_file_mode: Some(0o755),
            ..Default::default()
        };
        let fs = PassthroughFs::new(cfg, Arc::new(InodeAllocator::new())).unwrap();
        fs.init(FsOptions::empty()).unwrap();
        let file = inside(&fs);
        let path = share.root.join("sub").join("inside.txt");
        let mode = |fs: &PassthroughFs| fs.getattr(CTX, file, None).unwrap().0.st_mode;
        assert_eq!(mode(&fs), S_IFREG as u32 | 0o755);
        let mut p = fs::metadata(&path).unwrap().permissions();
        p.set_readonly(true);
        fs::set_permissions(&path, p.clone()).unwrap();
        assert_eq!(mode(&fs), S_IFREG as u32 | 0o555);
        p.set_readonly(false);
        fs::set_permissions(&path, p).unwrap();
        // A mode stored for the file wins over the default.
        write_lx_metadata(&path, (Some(0), Some(0), Some(S_IFREG as u32 | 0o640))).unwrap();
        assert_eq!(mode(&fs), S_IFREG as u32 | 0o640);
    }

    #[test]
    fn a_mode_the_host_keeps_is_reported_in_simplified_semantics() {
        let share = Share::new("simplified-host-mode");
        let fs = share.served_as(PermissionSemantics::LinuxSimplified);
        let file = inside(&fs);
        let path = share.root.join("sub").join("inside.txt");
        write_lx_metadata(
            &path,
            (Some(1000), Some(1001), Some(S_IFREG as u32 | 0o750)),
        )
        .unwrap();

        let (attr, _) = fs.getattr(CTX, file, None).unwrap();
        assert_eq!(attr.st_mode, S_IFREG as u32 | 0o750);
        // Ownership stays the requester's, not the stored one.
        assert_eq!((attr.st_uid, attr.st_gid), (CTX.uid, CTX.gid));
        let (attr, _) = fs.getattr(USER, file, None).unwrap();
        assert_eq!((attr.st_uid, attr.st_gid), (USER.uid, USER.gid));
    }

    #[test]
    fn a_file_created_in_simplified_semantics_keeps_its_mode() {
        let share = Share::new("simplified-create");
        let fs = share.served_as(PermissionSemantics::LinuxSimplified);
        let (entry, handle, _) = fs
            .create(
                USER,
                fuse::ROOT_ID,
                c"script",
                0o755,
                false,
                LINUX_O_CREAT as u32,
                0,
                Extensions::default(),
            )
            .unwrap();
        assert_eq!(entry.attr.st_mode, S_IFREG as u32 | 0o755);
        assert_eq!(entry.attr.st_uid, USER.uid);
        assert_eq!(
            stored_lx(&share.root.join("script")),
            Some((None, None, Some(S_IFREG as u32 | 0o755)))
        );
        let (attr, _) = fs.getattr(USER, entry.inode, None).unwrap();
        assert_eq!(attr.st_mode, S_IFREG as u32 | 0o755);
        fs.release(USER, entry.inode, 0, handle.unwrap(), false, false, None)
            .unwrap();
    }

    #[test]
    fn a_directory_created_in_simplified_semantics_keeps_its_mode() {
        let share = Share::new("simplified-mkdir");
        let fs = share.served_as(PermissionSemantics::LinuxSimplified);
        let entry = fs
            .mkdir(USER, fuse::ROOT_ID, c"dir", 0o700, 0, Extensions::default())
            .unwrap();
        assert_eq!(entry.attr.st_mode, libc::S_IFDIR as u32 | 0o700);
        let (attr, _) = fs.getattr(USER, entry.inode, None).unwrap();
        assert_eq!(attr.st_mode, libc::S_IFDIR as u32 | 0o700);
    }

    #[test]
    fn access_in_simplified_semantics_checks_the_execute_bits() {
        let share = Share::new("simplified-access");
        let fs = share.served_as(PermissionSemantics::LinuxSimplified);
        let file = inside(&fs);

        refused(
            fs.access(CTX, file, 1),
            eacces(),
            "a file no chmod made executable passed an X_OK check",
        );

        let mut attr: stat64 = unsafe { mem::zeroed() };
        attr.st_mode = S_IFREG as u32 | 0o755;
        fs.setattr(CTX, file, attr, None, SetattrValid::MODE)
            .unwrap();
        fs.access(CTX, file, 1).unwrap();
    }

    #[test]
    fn a_symlinks_metadata_stays_on_the_link() {
        let share = Share::new("lx-symlink");
        let fs = share.served();
        fs::write(share.root.join("target.txt"), b"0123456789").unwrap();
        fs.symlink(
            USER,
            c"target.txt",
            fuse::ROOT_ID,
            c"link",
            Extensions::default(),
        )
        .unwrap();

        assert_eq!(
            stored_lx(&share.root.join("link")),
            Some((Some(1000), Some(1001), Some(S_IFLNK as u32 | 0o777)))
        );
        assert_eq!(stored_lx(&share.root.join("target.txt")), None);
    }

    #[test]
    fn a_symlink_to_a_nested_target_is_created() {
        let share = Share::new("symlink-nested");
        let fs = share.served();
        let entry = fs
            .symlink(
                USER,
                c"sub/inside.txt",
                fuse::ROOT_ID,
                c"link",
                Extensions::default(),
            )
            .unwrap();

        assert_eq!(entry.attr.st_mode & libc::S_IFMT as u32, S_IFLNK as u32);
        assert_eq!(fs.readlink(CTX, entry.inode).unwrap(), b"sub/inside.txt");
    }

    const LINUX_O_RDONLY: u32 = 0;
    const LINUX_O_RDWR: u32 = 2;

    /// The payload of a guest write.
    struct Payload<'a>(&'a [u8]);

    impl io::Read for Payload<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl ZeroCopyReader for Payload<'_> {
        fn read_to(&mut self, f: &File, count: usize, off: u64) -> io::Result<usize> {
            let n = f.seek_write(&self.0[..count.min(self.0.len())], off)?;
            self.0 = &self.0[n..];
            Ok(n)
        }
    }

    /// A setuid file created by the guest, with the handle the create opened.
    fn create_setuid(fs: &PassthroughFs) -> (Inode, Handle) {
        let (entry, handle, _) = fs
            .create(
                CTX,
                fuse::ROOT_ID,
                c"setuid",
                0o4755,
                false,
                LINUX_O_CREAT as u32 | LINUX_O_RDWR,
                0,
                Extensions::default(),
            )
            .unwrap();
        (entry.inode, handle.unwrap())
    }

    fn write_as_unprivileged(fs: &PassthroughFs, inode: Inode, handle: Handle) {
        fs.write(
            CTX,
            inode,
            handle,
            Payload(b"data"),
            4,
            0,
            None,
            false,
            true,
            0,
        )
        .unwrap();
    }

    fn permissions(fs: &PassthroughFs, inode: Inode) -> u32 {
        fs.getattr(CTX, inode, None).unwrap().0.st_mode & 0o7777
    }

    #[test]
    fn a_fixed_owner_owns_every_file_whoever_asks() {
        let share = Share::new("fixed-owner");
        let cfg = Config {
            root_dir: share.root.clone(),
            semantics: PermissionSemantics::LinuxSimplifiedFixedOwner,
            fixed_owner: Some((1234, 5678)),
            ..Default::default()
        };
        let fs = PassthroughFs::new(cfg, Arc::new(InodeAllocator::new())).unwrap();
        fs.init(FsOptions::empty()).unwrap();
        let other = Context {
            uid: 1000,
            gid: 1000,
            pid: 0,
        };
        let sub = fs.lookup(CTX, fuse::ROOT_ID, c"sub").unwrap().inode;
        let file = fs.lookup(CTX, sub, c"inside.txt").unwrap().inode;
        let (made, handle, _) = fs
            .create(
                other,
                sub,
                c"made.txt",
                0o644,
                false,
                (LINUX_O_CREAT | 1) as u32,
                0,
                Extensions::default(),
            )
            .unwrap();
        fs.release(other, made.inode, 0, handle.unwrap(), false, false, None)
            .unwrap();
        for inode in [fuse::ROOT_ID, sub, file, made.inode] {
            for ctx in [CTX, other] {
                let st = fs.getattr(ctx, inode, None).unwrap().0;
                assert_eq!((st.st_uid, st.st_gid), (1234, 5678), "inode {inode}");
            }
        }
    }

    #[test]
    fn a_truncating_create_drops_suid() {
        let share = Share::new("create-trunc-kill-priv");
        let fs = share.served();
        let (file, handle) = create_setuid(&fs);
        fs.setxattr(CTX, file, c"user.keep", b"1", 0).unwrap();
        fs.release(CTX, file, 0, handle, false, false, None)
            .unwrap();
        assert_eq!(permissions(&fs, file), 0o4755);

        let (entry, handle, _) = fs
            .create(
                CTX,
                fuse::ROOT_ID,
                c"setuid",
                0o755,
                true,
                LINUX_O_CREAT as u32 | LINUX_O_TRUNC as u32 | LINUX_O_RDWR,
                0,
                Extensions::default(),
            )
            .unwrap();

        assert_eq!(entry.attr.st_mode & 0o7777, 0o755);
        assert_eq!(permissions(&fs, entry.inode), 0o755);
        assert_eq!(
            xattr(&fs, entry.inode, c"user.keep").as_deref(),
            Some(b"1".as_slice())
        );
        fs.release(CTX, entry.inode, 0, handle.unwrap(), false, false, None)
            .unwrap();
    }

    #[test]
    fn a_truncating_open_keeps_the_stored_metadata() {
        let share = Share::new("open-trunc-metadata");
        let fs = share.served();
        let (file, handle) = create_setuid(&fs);
        fs.setxattr(CTX, file, c"user.keep", b"1", 0).unwrap();
        fs.release(CTX, file, 0, handle, false, false, None)
            .unwrap();

        let (handle, _) = fs
            .open(CTX, file, true, LINUX_O_RDWR | LINUX_O_TRUNC as u32)
            .unwrap();

        assert_eq!(permissions(&fs, file), 0o755);
        assert_eq!(
            xattr(&fs, file, c"user.keep").as_deref(),
            Some(b"1".as_slice())
        );
        fs.release(CTX, file, 0, handle.unwrap(), false, false, None)
            .unwrap();
    }

    #[test]
    fn a_read_only_open_with_truncate_empties_the_file() {
        let share = Share::new("open-read-only-trunc");
        let fs = share.served();
        let file = inside(&fs);
        let path = share.root.join("sub").join("inside.txt");
        assert_ne!(fs::metadata(&path).unwrap().len(), 0);

        let (handle, _) = fs
            .open(CTX, file, false, LINUX_O_RDONLY | LINUX_O_TRUNC as u32)
            .unwrap();

        assert_eq!(fs::metadata(&path).unwrap().len(), 0);
        fs.release(CTX, file, 0, handle.unwrap(), false, false, None)
            .unwrap();
    }

    #[test]
    fn a_write_drops_suid_again_after_a_chmod_restores_it() {
        let share = Share::new("kill-priv-chmod");
        let fs = share.served();
        let (file, handle) = create_setuid(&fs);
        assert_eq!(permissions(&fs, file), 0o4755);

        write_as_unprivileged(&fs, file, handle);
        assert_eq!(permissions(&fs, file), 0o755);

        let mut attr: stat64 = unsafe { mem::zeroed() };
        attr.st_mode = 0o4755;
        fs.setattr(CTX, file, attr, None, SetattrValid::MODE)
            .unwrap();
        assert_eq!(permissions(&fs, file), 0o4755);

        write_as_unprivileged(&fs, file, handle);
        assert_eq!(permissions(&fs, file), 0o755);

        fs.release(CTX, file, 0, handle, false, false, None)
            .unwrap();
    }

    #[test]
    fn a_write_after_privileges_were_dropped_does_no_metadata_io() {
        let share = Share::new("kill-priv-once");
        let fs = share.served();
        let (file, handle) = create_setuid(&fs);
        write_as_unprivileged(&fs, file, handle);

        // Privileges only a host process could have restored since: a later write
        // leaving them in place shows it touched no metadata.
        let path = share.root.join("setuid");
        write_eas(FULL_PATH, &path, &[(KRUN_CAP_EA, b"cap")]).unwrap();
        write_lx_metadata(&path, (None, None, Some(S_IFREG as u32 | 0o4755))).unwrap();

        write_as_unprivileged(&fs, file, handle);
        let h = open_for_ea(FULL_PATH, &path, FILE_READ_EA).unwrap();
        assert_eq!(query_ea(h.as_raw(), KRUN_CAP_EA).unwrap(), b"cap");
        assert_eq!(permissions(&fs, file), 0o4755);

        fs.release(CTX, file, 0, handle, false, false, None)
            .unwrap();
    }

    #[test]
    fn a_write_drops_the_stored_capability() {
        let share = Share::new("kill-priv-capability");
        let fs = share.served();
        let (file, handle) = create_setuid(&fs);
        let path = share.root.join("setuid");
        write_eas(FULL_PATH, &path, &[(KRUN_CAP_EA, b"cap")]).unwrap();

        write_as_unprivileged(&fs, file, handle);

        let h = open_for_ea(FULL_PATH, &path, FILE_READ_EA).unwrap();
        assert!(query_ea(h.as_raw(), KRUN_CAP_EA).unwrap().is_empty());
        assert_eq!(permissions(&fs, file), 0o755);

        fs.release(CTX, file, 0, handle, false, false, None)
            .unwrap();
    }

    #[test]
    fn dropping_the_capability_of_an_entry_without_eas_succeeds() {
        let share = Share::new("cap-no-eas");
        let fs = share.served();
        let file = inside(&fs);

        let data = fs.inode_data(file).unwrap();
        fs.write_inode_eas(&data, &[(KRUN_CAP_EA, &[] as &[u8])])
            .unwrap();
    }

    #[test]
    fn a_security_context_passed_at_create_is_read_back() {
        let share = Share::new("secctx-create");
        let fs = share.served();
        let extensions = Extensions {
            secctx: Some(SecContext {
                name: CString::new("security.selinux").unwrap(),
                secctx: b"system_u:object_r:usr_t:s0".to_vec(),
            }),
            ..Default::default()
        };

        let (entry, handle, _) = fs
            .create(
                CTX,
                fuse::ROOT_ID,
                c"file",
                0o600,
                false,
                LINUX_O_CREAT as u32,
                0,
                extensions,
            )
            .unwrap();

        assert_eq!(
            xattr(&fs, entry.inode, c"security.selinux").as_deref(),
            Some(b"system_u:object_r:usr_t:s0".as_slice())
        );
        assert_eq!(
            listed_xattrs(&fs, entry.inode),
            [b"security.selinux".to_vec()]
        );

        fs.release(CTX, entry.inode, 0, handle.unwrap(), false, false, None)
            .unwrap();
    }

    #[test]
    fn a_security_context_that_cannot_be_packed_is_refused() {
        let share = Share::new("secctx-pack");
        let fs = share.served();

        for (name, secctx) in [
            (
                c"long-name",
                SecContext {
                    name: CString::new(vec![b'x'; 256]).unwrap(),
                    secctx: b"ctx".to_vec(),
                },
            ),
            (
                c"long-value",
                SecContext {
                    name: CString::new("security.selinux").unwrap(),
                    // The value alone fits the field, but the packed entry around it does not.
                    secctx: vec![0u8; MAX_EA_VALUE_LEN],
                },
            ),
        ] {
            refused(
                fs.create(
                    CTX,
                    fuse::ROOT_ID,
                    name,
                    0o600,
                    false,
                    LINUX_O_CREAT as u32,
                    0,
                    Extensions {
                        secctx: Some(secctx),
                        ..Default::default()
                    },
                ),
                io::Error::from_raw_os_error(linux_errno_raw(libc::E2BIG)),
                "a security context too long to pack was accepted",
            );
            assert!(!share.root.join(name.to_str().unwrap()).exists());
        }
    }

    #[test]
    fn a_create_that_cannot_store_its_metadata_leaves_no_entry() {
        let share = Share::new("create-metadata-enospc");
        let fs = share.served();
        let name = CString::new("security.selinux").unwrap();
        let extensions = Extensions {
            secctx: Some(SecContext {
                // The packed entry fills the value field, so the metadata of the new file
                // no longer fits the host's extended attributes.
                secctx: vec![
                    0u8;
                    MAX_EA_VALUE_LEN - PACKED_XATTR_HEADER_LEN - name.as_bytes().len()
                ],
                name,
            }),
            ..Default::default()
        };

        refused(
            fs.create(
                CTX,
                fuse::ROOT_ID,
                c"file",
                0o600,
                false,
                LINUX_O_CREAT as u32,
                0,
                extensions,
            ),
            io::Error::from_raw_os_error(linux_errno_raw(libc::ENOSPC)),
            "a create whose metadata did not fit succeeded",
        );
        assert!(!share.root.join("file").exists());
    }

    #[test]
    fn an_out_of_range_chown_keeps_the_stored_metadata() {
        let share = Share::new("setattr-uid-max");
        let fs = share.served();
        let file = inside(&fs);
        let path = share.root.join("sub").join("inside.txt");

        let mut attr: stat64 = unsafe { mem::zeroed() };
        attr.st_uid = UID_MAX;
        fs.setattr(CTX, file, attr, None, SetattrValid::UID)
            .unwrap();

        // The entry had no stored owner, and an out-of-range id does not add one.
        assert_eq!(stored_lx(&path), None);
    }

    #[test]
    fn an_existing_read_only_file_can_be_created_and_opened_read_only() {
        let share = Share::new("create-readonly-host");
        let fs = share.served();
        let path = share.root.join("host.txt");
        fs::write(&path, b"host").unwrap();
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&path, perms.clone()).unwrap();

        let (entry, handle, _) = fs
            .create(
                CTX,
                fuse::ROOT_ID,
                c"host.txt",
                0o644,
                false,
                LINUX_O_CREAT as u32 | LINUX_O_RDONLY,
                0,
                Extensions::default(),
            )
            .unwrap();
        assert_eq!(entry.attr.st_size, 4);
        fs.release(CTX, entry.inode, 0, handle.unwrap(), false, false, None)
            .unwrap();

        perms.set_readonly(false);
        fs::set_permissions(&path, perms).unwrap();
    }

    #[test]
    fn a_security_context_naming_a_reserved_xattr_is_refused() {
        let share = Share::new("secctx-reserved");
        let fs = share.served();
        let extensions = Extensions {
            secctx: Some(SecContext {
                name: CString::new("security.capability").unwrap(),
                secctx: b"cap".to_vec(),
            }),
            ..Default::default()
        };

        refused(
            fs.create(
                CTX,
                fuse::ROOT_ID,
                c"file",
                0o600,
                false,
                LINUX_O_CREAT as u32,
                0,
                extensions,
            ),
            io::Error::from_raw_os_error(linux_errno_raw(libc::EACCES)),
            "a security context naming a reserved xattr was accepted",
        );
        assert!(!share.root.join("file").exists());
    }

    #[test]
    fn an_xattr_name_that_cannot_be_packed_is_refused() {
        let share = Share::new("xattr-name");
        let fs = share.served();
        let file = inside(&fs);
        let long = CString::new(vec![b'x'; 256]).unwrap();

        for (name, expected) in [
            (c"", einval()),
            (
                long.as_c_str(),
                io::Error::from_raw_os_error(linux_errno_raw(libc::ERANGE)),
            ),
        ] {
            refused(
                fs.setxattr(CTX, file, name, b"1", 0),
                expected,
                "an xattr name that cannot be packed was accepted",
            );
        }
        assert!(listed_xattrs(&fs, file).is_empty());
    }

    #[test]
    fn xattr_create_and_replace_flags_match_linux() {
        let share = Share::new("xattr-flags");
        let fs = share.served();
        let file = inside(&fs);

        fs.setxattr(CTX, file, c"user.a", b"1", XATTR_CREATE)
            .unwrap();
        fs.setxattr(CTX, file, c"user.a", b"2", XATTR_REPLACE)
            .unwrap();
        assert_eq!(
            xattr(&fs, file, c"user.a").as_deref(),
            Some(b"2".as_slice())
        );

        for (flags, name, expected) in [
            (
                XATTR_CREATE,
                c"user.a",
                io::Error::from_raw_os_error(linux_errno_raw(libc::EEXIST)),
            ),
            (
                XATTR_REPLACE,
                c"user.b",
                io::Error::from_raw_os_error(linux_errno_raw(libc::ENODATA)),
            ),
        ] {
            refused(
                fs.setxattr(CTX, file, name, b"3", flags),
                expected,
                "an xattr flag did not match Linux",
            );
        }
        assert_eq!(
            xattr(&fs, file, c"user.a").as_deref(),
            Some(b"2".as_slice())
        );
        assert!(xattr(&fs, file, c"user.b").is_none());
    }

    #[test]
    fn an_xattr_that_exceeds_the_ea_limit_is_refused() {
        let share = Share::new("xattr-limit");
        let fs = share.served();
        let file = inside(&fs);
        let path = share.root.join("sub").join("inside.txt");
        // The file already carries $LXUID, $LXGID and $LXMOD, so the packed blob must
        // share NTFS's 64 KiB budget for all extended attributes. Attributes the server
        // does not own leave the budget a few kilobytes short, so the overflow does not
        // depend on how exactly the file system rounds a set that barely passes the limit.
        write_lx_metadata(
            &path,
            (Some(1000), Some(1001), Some(S_IFREG as u32 | 0o644)),
        )
        .unwrap();
        let filler = vec![0u8; 31_000];
        write_eas(
            FULL_PATH,
            &path,
            &[(b"$FILLER0", &filler), (b"$FILLER1", &filler)],
        )
        .unwrap();

        refused(
            fs.setxattr(CTX, file, c"user.big", &vec![0u8; 8_000], 0),
            io::Error::from_raw_os_error(linux_errno_raw(libc::ENOSPC)),
            "an xattr that overflows the EA set was stored",
        );
        assert!(xattr(&fs, file, c"user.big").is_none());
    }

    #[test]
    fn a_large_xattr_is_read_back() {
        let share = Share::new("xattr-large");
        let fs = share.served();
        let file = inside(&fs);
        let value = vec![0x5a; 60_000];

        fs.setxattr(CTX, file, c"user.large", &value, 0).unwrap();

        assert_eq!(
            xattr(&fs, file, c"user.large").as_deref(),
            Some(value.as_slice())
        );
    }

    #[test]
    fn a_getxattr_buffer_that_is_too_small_is_erange() {
        use crate::virtio::linux_errno::LINUX_ERANGE;

        let share = Share::new("getxattr-erange");
        let fs = share.served();
        let file = inside(&fs);
        fs.setxattr(CTX, file, c"user.x", &[b'x'; 1000], 0).unwrap();

        match fs.getxattr(CTX, file, c"user.x", 128) {
            Err(e) => assert_eq!(e.raw_os_error(), Some(LINUX_ERANGE)),
            Ok(_) => panic!("a buffer smaller than the value was accepted"),
        }
    }

    #[test]
    fn xattrs_round_trip_through_the_packed_blob() {
        let xattrs = vec![
            (b"user.a".to_vec(), b"1".to_vec()),
            (b"a:b.".to_vec(), Vec::new()),
            (b"security.selinux".to_vec(), b"ctx".to_vec()),
        ];

        assert_eq!(parse_xattrs(&pack_xattrs(&xattrs)), xattrs);
        assert_eq!(pack_xattrs(&[]), Vec::<u8>::new());
        assert!(parse_xattrs(&[]).is_empty());

        let blob = pack_xattrs(&xattrs);
        assert_eq!(
            parse_xattrs(&blob[..blob.len() - 1]).len(),
            xattrs.len() - 1
        );
    }

    /// The 8.3 short name NTFS gives a file, if this volume makes them.
    fn short_name_of(path: &Path) -> Option<String> {
        use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        wide.push(0);
        let mut buf = vec![0u16; 1024];
        // SAFETY: `wide` is NUL-terminated, and the call writes at most `buf.len()` units.
        let n = unsafe { GetShortPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if n == 0 || n as usize >= buf.len() {
            return None;
        }
        let short = PathBuf::from(OsString::from_wide(&buf[..n as usize]));
        let name = short.file_name()?.to_str()?.to_string();
        (Some(name.as_str()) != path.file_name().and_then(|n| n.to_str())).then_some(name)
    }

    #[test]
    fn a_short_name_never_reaches_a_file_with_a_long_one() {
        let share = Share::new("short-names");
        let long = share.root.join("a-long-secret-name.txt");
        fs::write(&long, b"secret").unwrap();
        let Some(short) = short_name_of(&long) else {
            eprintln!("skipped: short names: this volume makes no 8.3 names");
            return;
        };
        let short = CString::new(short).unwrap();
        let fs = share.served();
        let enoent = |r: io::Result<()>| matches!(r, Err(e) if e.raw_os_error() == Some(linux_errno_raw(libc::ENOENT)));

        assert!(
            enoent(fs.lookup(CTX, fuse::ROOT_ID, &short).map(drop)),
            "lookup"
        );
        assert!(enoent(fs.unlink(CTX, fuse::ROOT_ID, &short)), "unlink");
        assert!(
            enoent(fs.rename(CTX, fuse::ROOT_ID, &short, fuse::ROOT_ID, c"moved", 0)),
            "rename from"
        );
        let create = fs.create(
            CTX,
            fuse::ROOT_ID,
            &short,
            0o644,
            false,
            (LINUX_O_CREAT | 1) as u32 | LINUX_O_TRUNC as u32,
            0,
            Extensions::default(),
        );
        assert!(enoent(create.map(drop)), "create over");
        fs::write(share.root.join("other"), b"other").unwrap();
        assert!(
            enoent(fs.rename(CTX, fuse::ROOT_ID, c"other", fuse::ROOT_ID, &short, 0)),
            "rename over"
        );
        let other = fs.lookup(CTX, fuse::ROOT_ID, c"other").unwrap().inode;
        assert!(
            enoent(fs.link(CTX, other, fuse::ROOT_ID, &short).map(drop)),
            "link over"
        );
        assert_eq!(fs::read(&long).unwrap(), b"secret");

        // The file stays reachable by its own name, and a file whose own name has the shape
        // of a short name is too.
        fs.lookup(CTX, fuse::ROOT_ID, c"a-long-secret-name.txt")
            .unwrap();
        fs::write(share.root.join("PLAIN~1.TXT"), b"plain").unwrap();
        fs.lookup(CTX, fuse::ROOT_ID, c"PLAIN~1.TXT").unwrap();
    }

    #[test]
    fn a_symlink_is_never_gone_through() {
        let share = Share::new("through");
        lx_symlink(b"../outside.txt", &share.root.join("lx-to-file"));
        lx_symlink(b"..", &share.root.join("lx-to-dir"));
        let mut links = vec![c"lx-to-file", c"lx-to-dir", c"moved"];
        if nt_symlink(share.outside.to_str().unwrap(), &share.root.join("to-file")) {
            std::os::windows::fs::symlink_dir(&share.base, share.root.join("to-dir")).unwrap();
            links.extend([c"to-file", c"to-dir"]);
        }
        let fs = share.served();
        let ext = Extensions::default;
        // The guest's own link: inside the share where it's made, leading out once moved.
        let sub = fs.lookup(CTX, fuse::ROOT_ID, c"sub").unwrap().inode;
        fs.symlink(CTX, c"..", sub, c"moved", ext()).unwrap();
        fs.rename(CTX, sub, c"moved", fuse::ROOT_ID, c"moved", 0)
            .unwrap();

        let enotdir = || io::Error::from_raw_os_error(linux_errno_raw(libc::ENOTDIR));
        let eloop = || io::Error::from_raw_os_error(linux_errno_raw(libc::ELOOP));
        let rw = libc::O_RDWR as u32;
        for link in links {
            let inode = fs.lookup(CTX, fuse::ROOT_ID, link).unwrap().inode;
            refused(
                fs.lookup(CTX, inode, c"outside.txt"),
                enotdir(),
                &format!("lookup through {link:?}"),
            );
            refused(
                fs.create(CTX, inode, c"made", 0o644, false, rw, 0, ext()),
                enotdir(),
                &format!("create through {link:?}"),
            );
            refused(
                fs.mkdir(CTX, inode, c"made", 0o755, 0, ext()),
                enotdir(),
                &format!("mkdir through {link:?}"),
            );
            refused(
                fs.open(CTX, inode, false, rw),
                eloop(),
                &format!("open {link:?}"),
            );
            refused(
                fs.opendir(CTX, inode, 0),
                eloop(),
                &format!("opendir {link:?}"),
            );
            refused(
                fs.create(CTX, fuse::ROOT_ID, link, 0o644, false, rw, 0, ext()),
                eloop(),
                &format!("create over {link:?}"),
            );
        }
        assert!(!share.base.join("made").exists());
        assert_eq!(fs::read(&share.outside).unwrap(), b"host");
    }

    /// A guest that names an inode it removed, after putting something else at its path: a link
    /// that leads out of the share from where it was moved to, or another file.
    #[test]
    fn a_removed_file_is_not_what_took_its_path() {
        let share = Share::new("path-taken");
        fs::create_dir(share.root.join("dir")).unwrap();
        fs::write(share.root.join("file"), b"mine").unwrap();
        let fs = share.served();
        let top = fuse::ROOT_ID;
        let sub = fs.lookup(CTX, top, c"sub").unwrap().inode;
        let dir = fs.lookup(CTX, top, c"dir").unwrap().inode;
        let file = fs.lookup(CTX, top, c"file").unwrap().inode;
        fs.symlink(CTX, c"..", sub, c"link", Extensions::default())
            .unwrap();
        fs.rmdir(CTX, top, c"dir").unwrap();
        fs.unlink(CTX, top, c"file").unwrap();
        fs.rename(CTX, sub, c"link", top, c"dir", 0).unwrap();
        fs::write(share.root.join("file"), b"other").unwrap();

        let gone = || io::Error::from_raw_os_error(linux_errno_raw(libc::ENOENT));
        let listing = fs.opendir(CTX, dir, 0).unwrap().0.unwrap();
        let mut names = Vec::new();
        let listed = fs.readdir(CTX, dir, listing, 4096, 0, |entry| {
            names.push(String::from_utf8_lossy(entry.name).into_owned());
            Ok(1)
        });
        refused(listed, gone(), &format!("{names:?} was listed"));
        for flags in [
            0,
            libc::O_RDWR as u32,
            (LINUX_O_CREAT | LINUX_O_TRUNC) as u32,
        ] {
            refused(fs.open(CTX, file, false, flags), gone(), "it was opened");
        }
        assert_eq!(fs::read(share.root.join("file")).unwrap(), b"other");
    }

    #[test]
    fn a_name_is_not_taken_for_a_pattern() {
        let share = Share::new("pattern");
        let fs = share.served();
        let top = fs.inode_data(fuse::ROOT_ID).unwrap();
        let root = fs.open_inode_for_ea(&top, FILE_LIST_DIRECTORY).unwrap();
        assert_eq!(own_entry(root.as_raw(), "SUB").unwrap(), Some("sub".into()));
        for name in ["*", "su?", "<", "sub>", "\""] {
            assert!(own_entry(root.as_raw(), name).is_err(), "{name}");
        }
    }

    /// The one SID a `Confined` thread is let through by, which no one else has.
    const OWN_SID: &str = "S-1-0-1111-2222-3333-4444";

    /// Has the calling thread, while it lives, go by a token without SeChangeNotifyPrivilege,
    /// the right to traverse any directory, and restricted to `OWN_SID`: it reaches a file only
    /// from a handle, and only where that SID was granted access.
    struct Confined;

    impl Confined {
        fn new() -> Self {
            let sid = own_sid();
            let restricting = [SID_AND_ATTRIBUTES {
                Sid: sid,
                Attributes: 0,
            }];
            let mut own: HANDLE = ptr::null_mut();
            let mut token: HANDLE = ptr::null_mut();
            let mut thread_token: HANDLE = ptr::null_mut();
            let name: Vec<u16> = "SeChangeNotifyPrivilege\0".encode_utf16().collect();
            // SAFETY: every pointer is to a live value of the type the call takes.
            unsafe {
                win(OpenProcessToken(
                    GetCurrentProcess(),
                    TOKEN_ALL_ACCESS,
                    &mut own,
                ));
                let own = HandleGuard(own);
                win(CreateRestrictedToken(
                    own.as_raw(),
                    DISABLE_MAX_PRIVILEGE,
                    0,
                    ptr::null(),
                    0,
                    ptr::null(),
                    1,
                    restricting.as_ptr(),
                    &mut token,
                ));
                let token = HandleGuard(token);
                let mut traverse = mem::zeroed();
                win(LookupPrivilegeValueW(
                    ptr::null(),
                    name.as_ptr(),
                    &mut traverse,
                ));
                let removed = TOKEN_PRIVILEGES {
                    PrivilegeCount: 1,
                    Privileges: [LUID_AND_ATTRIBUTES {
                        Luid: traverse,
                        Attributes: SE_PRIVILEGE_REMOVED,
                    }],
                };
                win(AdjustTokenPrivileges(
                    token.as_raw(),
                    0,
                    &removed,
                    0,
                    ptr::null_mut(),
                    ptr::null_mut(),
                ));
                win(DuplicateTokenEx(
                    token.as_raw(),
                    TOKEN_ALL_ACCESS,
                    ptr::null(),
                    SecurityImpersonation,
                    TokenImpersonation,
                    &mut thread_token,
                ));
                let thread_token = HandleGuard(thread_token);
                win(SetThreadToken(ptr::null(), thread_token.as_raw()));
                LocalFree(sid);
            }
            Self
        }
    }

    impl Drop for Confined {
        fn drop(&mut self) {
            // SAFETY: the call takes nothing.
            win(unsafe { RevertToSelf() });
        }
    }

    fn win(result: i32) {
        assert_ne!(result, 0, "{}", io::Error::last_os_error());
    }

    fn own_sid() -> PSID {
        let wide: Vec<u16> = OWN_SID.encode_utf16().chain([0]).collect();
        let mut sid = ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated, and `sid` receives an allocation of the call's.
        win(unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut sid) });
        sid
    }

    /// Let `OWN_SID` read, change and delete the directory `path` and what is in it.
    fn grant_own_sid(path: &Path) {
        const MODIFY: u32 = 0x0013_01bf;
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        wide.push(0);
        let sid = own_sid();
        let (mut old, mut new) = (ptr::null_mut(), ptr::null_mut());
        let mut descriptor = ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated, and the calls allocate what they return.
        unsafe {
            let done = GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut old,
                ptr::null_mut(),
                &mut descriptor,
            );
            assert_eq!(done, 0);
            let mut entry: EXPLICIT_ACCESS_W = mem::zeroed();
            entry.grfAccessPermissions = MODIFY;
            entry.grfAccessMode = GRANT_ACCESS;
            entry.grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
            entry.Trustee.TrusteeForm = TRUSTEE_IS_SID;
            entry.Trustee.ptstrName = sid.cast();
            assert_eq!(SetEntriesInAclW(1, &entry, old, &mut new), 0);
            let done = SetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                new,
                ptr::null_mut(),
            );
            assert_eq!(done, 0);
            LocalFree(new.cast());
            LocalFree(descriptor);
            LocalFree(sid);
        }
    }

    /// Every operation, by a thread that can open nothing by its full path. Only the path of a
    /// file isn't told it.
    #[test]
    fn a_share_is_served_without_the_right_to_traverse() {
        serve_a_share_confined("confined", |share| {
            grant_own_sid(&share.root);
            unaided_root(share)
        });
    }

    /// Every operation, by a thread with no rights on the share at all: what isn't asked of the
    /// opener fails.
    #[test]
    fn a_share_is_served_without_rights_through_an_opener() {
        serve_a_share_confined("opened", |share| Elsewhere::of(share).1);
    }

    /// The root of `share` with no opener, whatever the run: for what this process's own rights
    /// let it do.
    fn unaided_root(share: &Share) -> SharedRoot {
        SharedRoot {
            opener: None,
            ..SharedRoot::open(&share.root).unwrap()
        }
    }

    fn serve_a_share_confined(tag: &str, open: impl FnOnce(&Share) -> SharedRoot) {
        let share = Share::new(tag);
        fs::write(share.root.join("a-long-host-name.txt"), b"host").unwrap();
        fs::write(share.root.join("moved.txt"), b"moved").unwrap();
        fs::create_dir(share.base.join("beside")).unwrap();
        fs::write(share.base.join("beside").join("f"), b"beside").unwrap();
        let junction = process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .args([share.root.join("junction"), share.base.join("beside")])
            .output()
            .unwrap();
        assert!(junction.status.success(), "{junction:?}");
        let short = short_name_of(&share.root.join("a-long-host-name.txt"));
        let root = open(&share);

        std::thread::scope(|scope| {
            let served = scope.spawn(|| {
                let _confined = Confined::new();
                assert_eq!(
                    fs::read(&share.outside).unwrap_err().raw_os_error(),
                    Some(ERROR_ACCESS_DENIED as i32),
                    "a full path can be opened"
                );
                let config = Config {
                    root_dir: share.root.clone(),
                    root: Some(Arc::new(root)),
                    ..Default::default()
                };
                let fs = PassthroughFs::new(config, Arc::new(InodeAllocator::new())).unwrap();
                fs.init(FsOptions::empty()).unwrap();
                // Unmounted and mounted again.
                fs.destroy();
                fs.init(FsOptions::empty()).unwrap();
                use_a_share(&share, &fs, short.as_deref());
            });
            if let Err(panic) = served.join() {
                std::panic::resume_unwind(panic);
            }
        });

        // From outside, the files are where the guest left them.
        assert_eq!(
            host_names(&share.root),
            [
                "a-long-host-name.txt",
                "dir",
                "junction",
                "replaced",
                "sub",
                "swapped"
            ]
        );
        assert_eq!(host_names(&share.root.join("dir")), ["linked"]);
        assert_eq!(fs::read(share.root.join("replaced")).unwrap(), b"guest");
        assert_eq!(fs::read(share.root.join("swapped")).unwrap(), b"replaced");
    }

    fn use_a_share(share: &Share, fs: &PassthroughFs, short: Option<&str>) {
        let top = fuse::ROOT_ID;
        let rw = libc::O_RDWR as u32;
        let ext = Extensions::default;
        let create = |parent, name: &CStr, data: &[u8]| {
            let (entry, handle, _) = fs
                .create(CTX, parent, name, 0o640, false, rw, 0, ext())
                .unwrap();
            let handle = handle.unwrap();
            fs.write(
                CTX,
                entry.inode,
                handle,
                WriteData(data),
                data.len() as u32,
                0,
                None,
                false,
                false,
                0,
            )
            .unwrap();
            (entry.inode, handle)
        };
        let release = |inode, handle| {
            fs.release(CTX, inode, 0, handle, false, false, None)
                .unwrap()
        };
        // The host tells only a process that may traverse where a file is.
        let is_at = |inode, path: &str| match fs.host_path(inode) {
            Ok(told) => assert_eq!(told, Some(PathBuf::from(path))),
            Err(e) if fs.root.opener.is_some() => panic!("{path}: {e}"),
            Err(e) => refused(Err::<(), _>(e), eacces(), "a path was told"),
        };

        // Made, written, described and listed.
        let (file, handle) = create(top, c"new", b"guest");
        release(file, handle);
        let dir = fs.mkdir(CTX, top, c"dir", 0o750, 0, ext()).unwrap().inode;
        fs.mknod(CTX, dir, c"node", 0o600 | S_IFREG as u32, 0, 0, ext())
            .unwrap();
        let st = fs.getattr(CTX, file, None).unwrap().0;
        assert_eq!((st.st_mode & 0o777, st.st_size), (0o640, 5));
        let mut attr = st;
        attr.st_mode = 0o600;
        fs.setattr(CTX, file, attr, None, SetattrValid::MODE)
            .unwrap();
        assert_eq!(
            fs.getattr(CTX, file, None).unwrap().0.st_mode & 0o777,
            0o600
        );
        fs.setxattr(CTX, file, c"user.k", b"v", 0).unwrap();
        assert_eq!(xattr(fs, file, c"user.k"), Some(b"v".to_vec()));
        assert!(fs.statfs(CTX, file).unwrap().f_blocks > 0);
        let listing = fs.opendir(CTX, dir, 0).unwrap().0.unwrap();
        let mut names = Vec::new();
        fs.readdir(CTX, dir, listing, 4096, 0, |entry| {
            names.push(entry.name.to_vec());
            Ok(1)
        })
        .unwrap();
        assert!(names.contains(&b"node".to_vec()), "{names:?}");
        fs.releasedir(CTX, dir, 0, listing).unwrap();

        // What a policy asks, in the host's case, of a name in the guest's.
        let sub = fs.lookup(CTX, top, c"SUB").unwrap().inode;
        let inside = fs.lookup(CTX, sub, c"Inside.TXT").unwrap().inode;
        is_at(inside, "sub/inside.txt");
        is_at(top, "");
        assert_eq!(fs.host_node(inside).unwrap().nlink, 1);
        assert!(fs.host_child(sub, c"inside.txt").unwrap().is_some());
        assert!(fs.host_child(sub, c"gone").unwrap().is_none());

        // Linked and renamed.
        fs.link(CTX, file, dir, c"linked").unwrap();
        refused(
            fs.link(CTX, file, dir, c"node"),
            io::Error::from_raw_os_error(linux_errno_raw(libc::EEXIST)),
            "a link replaced a file",
        );
        fs.unlink(CTX, top, c"new").unwrap();
        fs.rename(CTX, dir, c"linked", top, c"new", 0).unwrap();
        is_at(file, "new");
        refused(
            fs.rename(
                CTX,
                top,
                c"new",
                dir,
                c"node",
                LINUX_RENAME_NOREPLACE as u32,
            ),
            io::Error::from_raw_os_error(linux_errno_raw(libc::EEXIST)),
            "RENAME_NOREPLACE replaced a file",
        );
        fs.rename(
            CTX,
            top,
            c"new",
            dir,
            c"free",
            LINUX_RENAME_NOREPLACE as u32,
        )
        .unwrap();
        fs.link(CTX, file, dir, c"linked").unwrap();
        // Over a file the guest holds open.
        let (open, handle) = create(top, c"replaced", b"replaced");
        fs.rename(CTX, dir, c"free", top, c"replaced", 0).unwrap();
        release(open, handle);
        let (other, handle) = create(top, c"swapped", b"replaced");
        release(other, handle);
        for _ in 0..2 {
            fs.rename(
                CTX,
                top,
                c"swapped",
                top,
                c"moved.txt",
                LINUX_RENAME_EXCHANGE as u32,
            )
            .unwrap();
        }
        is_at(other, "swapped");

        let link = fs
            .symlink(CTX, c"sub/inside.txt", top, c"link", ext())
            .unwrap();
        let target = fs.readlink(CTX, link.inode).unwrap();
        assert_eq!(target, b"sub/inside.txt");
        fs.unlink(CTX, top, c"link").unwrap();

        // Removed, and refused.
        fs.unlink(CTX, dir, c"node").unwrap();
        fs.unlink(CTX, top, c"moved.txt").unwrap();
        fs.mkdir(CTX, dir, c"empty", 0o755, 0, ext()).unwrap();
        fs.rmdir(CTX, dir, c"empty").unwrap();
        if let Some(short) = short {
            let short = CString::new(short).unwrap();
            assert!(
                fs.lookup(CTX, top, &short).is_err(),
                "a short name was found"
            );
            assert!(
                fs.unlink(CTX, top, &short).is_err(),
                "a short name was removed"
            );
        }
        let junction = fs.lookup(CTX, top, c"junction").unwrap().inode;
        assert!(
            fs.lookup(CTX, junction, c"f").is_err(),
            "a junction led out of the share"
        );
        assert!(share.outside.is_absolute() && fs::metadata(&share.outside).is_err());
    }

    /// Move entries of `share.base` into the directory "dir" of the share: they keep the access
    /// control list of where they were, which names no `OWN_SID`.
    fn move_into_dir(share: &Share, names: &[&str]) {
        for name in names {
            fs::rename(share.base.join(name), share.root.join("dir").join(name)).unwrap();
        }
    }

    /// Serve `config` on a thread that is `Confined`.
    fn serve_confined(config: Config, serve: impl FnOnce(PassthroughFs) + Send) {
        confined(|| {
            let fs = PassthroughFs::new(config, Arc::new(InodeAllocator::new())).unwrap();
            fs.init(FsOptions::empty()).unwrap();
            serve(fs);
        });
    }

    /// Do `act` on a thread that is `Confined`.
    fn confined(act: impl FnOnce() + Send) {
        std::thread::scope(|scope| {
            let served = scope.spawn(|| {
                let _confined = Confined::new();
                act();
            });
            if let Err(panic) = served.join() {
                std::panic::resume_unwind(panic);
            }
        });
    }

    /// Do `act` by the process's own token, from a `Confined` thread too.
    fn from_outside(act: impl FnOnce() + Send) {
        std::thread::scope(|scope| scope.spawn(act).join().unwrap());
    }

    /// A file the process may see, as its directory may be listed, and not open: what a policy
    /// is told of it is what it is.
    #[test]
    fn a_file_that_refuses_the_process_is_identified_as_it_is() {
        let share = Share::new("identified");
        let dir_path = share.root.join("dir");
        fs::create_dir(&dir_path).unwrap();
        grant_own_sid(&share.root);
        fs::write(share.base.join("file"), b"secret").unwrap();
        fs::write(share.base.join("stray"), b"secret").unwrap();
        fs::create_dir(share.base.join("folder")).unwrap();
        move_into_dir(&share, &["file", "stray", "folder"]);
        fs::hard_link(dir_path.join("file"), dir_path.join("other")).unwrap();
        let ids = ["file", "folder"].map(|name| identity_at(&dir_path.join(name)));
        let config = Config {
            root: Some(Arc::new(unaided_root(&share))),
            ..Default::default()
        };

        serve_confined(config, |fs| {
            let dir = fs.lookup(CTX, fuse::ROOT_ID, c"dir").unwrap().inode;
            let kinds = [
                (c"file", S_IFREG as u32, 2),
                (c"folder", libc::S_IFDIR as u32, 1),
            ];
            for ((name, kind, nlink), id) in kinds.into_iter().zip(ids) {
                let inode = fs.lookup(CTX, dir, name).unwrap().inode;
                if kind == S_IFREG as u32 {
                    refused(fs.open(CTX, inode, false, 0), eacces(), "it was opened");
                }
                let by_name = fs.host_child(dir, name).unwrap().unwrap();
                for node in [fs.host_node(inode).unwrap(), by_name] {
                    assert_eq!((node.dev, node.ino), id, "{name:?}");
                    assert_eq!(node.mode & libc::S_IFMT as u32, kind, "{name:?}");
                    assert_ne!(node.mode & 0o777, 0, "{name:?}");
                    assert_eq!(node.nlink, nlink, "{name:?}");
                }
            }

            // Moved by the host, only its ID leads to it, which it refuses: that isn't a file
            // that was removed. One that was has no links.
            let stray = fs.lookup(CTX, dir, c"stray").unwrap().inode;
            from_outside(|| fs::rename(dir_path.join("stray"), dir_path.join("moved")).unwrap());
            refused(
                fs.host_node(stray),
                eacces(),
                "a file elsewhere was identified",
            );
            from_outside(|| fs::remove_file(dir_path.join("moved")).unwrap());
            assert_eq!(fs.host_node(stray).unwrap().nlink, 0);
        });
    }
}
