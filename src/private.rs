//! Login files that only this user can read. Shared by both Google modes.

use crate::worker::random_hex;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

pub const MAX_FILE_BYTES: u64 = 32 * 1024;

/// Refuses files that other users could read or replace.
pub fn read(path: &Path) -> Result<Vec<u8>, String> {
    read_optional(path)?.ok_or_else(|| format!("cannot open {}: file not found", path.display()))
}

pub fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, String> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot open {}: {e}", path.display())),
    };
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.uid() != crate::current_uid()? || meta.mode() & 0o077 != 0 {
        return Err(format!(
            "{} must be a file owned by this user with mode 0600",
            path.display()
        ));
    }
    read_bounded(file).map(Some)
}

pub fn read_bounded(file: File) -> Result<Vec<u8>, String> {
    let mut data = Vec::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut data)
        .map_err(|e| e.to_string())?;
    if data.len() as u64 > MAX_FILE_BYTES {
        return Err("file is too large".into());
    }
    Ok(data)
}

pub fn write(path: &Path, content: &impl serde::Serialize) -> io::Result<()> {
    write_bytes(path, &serde_json::to_vec_pretty(content)?)
}

/// Replace the file in one step, so nothing ever reads half of it.
pub fn write_bytes(path: &Path, content: &[u8]) -> io::Result<()> {
    let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    if !dir.exists() {
        DirBuilder::new().mode(0o700).create(dir)?;
    }
    let mut name = path
        .file_name()
        .ok_or(io::ErrorKind::InvalidInput)?
        .to_owned();
    name.push(format!(".{}", random_hex(8)?));
    let new = dir.join(name);
    let written = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&new)
        .and_then(|mut file| {
            file.write_all(content)?;
            file.sync_all()
        })
        .and_then(|()| fs::rename(&new, path));
    if written.is_err() {
        let _ = fs::remove_file(&new);
    }
    written
}

pub fn open_lock(path: &Path) -> Result<File, String> {
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("cannot open {}: {e}", path.display()))
}

/// Open and lock `path`, failing if it was unlinked or replaced while waiting.
pub fn lock(path: &Path) -> Result<File, String> {
    let file = open_lock(path)?;
    file.lock().map_err(|e| e.to_string())?;
    let held = file.metadata().map_err(|e| e.to_string())?;
    let current = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if (held.dev(), held.ino()) != (current.dev(), current.ino()) {
        return Err("lock file was replaced".into());
    }
    Ok(file)
}
