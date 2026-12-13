use std::{
    ffi::OsString,
    fs::{self, File},
    io::{self, BufWriter, ErrorKind, Write},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    ptr, slice, thread,
};

use crate::{
    runs::{self, RunFile},
    script::ScriptKey,
};

pub const KEY_SIZE: usize = size_of::<ScriptKey>();
// The merge threads split the keys by their first two bytes.
const PREFIXES: usize = 1 << 16;

/// The file next to the db holding the keys revealed up to the bootstrap
/// height.
pub fn path(db: &Path) -> PathBuf {
    let mut name = OsString::from(db.as_os_str());
    name.push("-revealed.bin");
    PathBuf::from(name)
}

/// Merges the runs into one sorted file of distinct keys at `path`, on
/// `threads` threads each merging a slice of the key space, and returns how
/// many keys it holds.
pub fn write(runs: &[RunFile<KEY_SIZE>], path: &Path, threads: usize) -> io::Result<u64> {
    let starts: Vec<ScriptKey> = (0..threads)
        .map(|thread| {
            let prefix = (thread * PREFIXES / threads) as u16;
            let mut start = [0; KEY_SIZE];
            start[..2].copy_from_slice(&prefix.to_be_bytes());
            start
        })
        .collect();
    let parts: Vec<PathBuf> = (0..threads)
        .map(|thread| with_suffix(path, &format!(".part{thread}")))
        .collect();
    let counts = thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|thread| {
                let (from, to, part) = (&starts[thread], starts.get(thread + 1), &parts[thread]);
                scope.spawn(move || -> io::Result<u64> {
                    let mut out = BufWriter::new(File::create(part)?);
                    let count = runs::merge(runs, from, to, |key| out.write_all(key))?;
                    out.flush()?;
                    Ok(count)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("merge thread panicked"))
            .collect::<io::Result<Vec<u64>>>()
    })?;

    let partial = with_suffix(path, ".tmp");
    let mut out = File::create(&partial)?;
    for part in &parts {
        io::copy(&mut File::open(part)?, &mut out)?;
        fs::remove_file(part)?;
    }
    out.sync_all()?;
    fs::rename(&partial, path)?;
    Ok(counts.iter().sum())
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = OsString::from(path.as_os_str());
    name.push(suffix);
    PathBuf::from(name)
}

/// A sorted key file mapped in memory and searched in place.
pub struct RevealedFile {
    map: *const u8,
    len: usize,
}

// SAFETY: the mapping is read only and lives until drop.
unsafe impl Send for RevealedFile {}
unsafe impl Sync for RevealedFile {}

impl RevealedFile {
    /// Maps the file at `path`, if there is one.
    pub fn open(path: &Path) -> io::Result<Option<Self>> {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let len = file.metadata()?.len() as usize;
        if len % KEY_SIZE != 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("{} is not a key file", path.display()),
            ));
        }
        if len == 0 {
            return Ok(Some(Self {
                map: ptr::null(),
                len,
            }));
        }
        // SAFETY: a fresh read-only shared mapping of the whole file. The
        // file is only replaced by rename, which leaves this mapping intact.
        let map = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if map == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `map` is the mapping just made. Lookups are binary
        // searches, so reading ahead only wastes memory.
        unsafe { libc::madvise(map, len, libc::MADV_RANDOM) };
        Ok(Some(Self {
            map: map as *const u8,
            len,
        }))
    }

    pub fn contains(&self, key: &ScriptKey) -> bool {
        self.keys().binary_search(key).is_ok()
    }

    fn keys(&self) -> &[ScriptKey] {
        if self.len == 0 {
            return &[];
        }
        // SAFETY: the mapping holds `len` bytes, a whole number of keys, and
        // a key has no alignment.
        unsafe { slice::from_raw_parts(self.map as *const ScriptKey, self.len / KEY_SIZE) }
    }
}

impl Drop for RevealedFile {
    fn drop(&mut self) {
        if self.len > 0 {
            // SAFETY: the mapping made in `open`, unmapped once.
            unsafe { libc::munmap(self.map as *mut libc::c_void, self.len) };
        }
    }
}
