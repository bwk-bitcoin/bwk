use std::{
    cmp::Reverse,
    collections::BinaryHeap,
    fs::{self, File, OpenOptions},
    io::{self, BufWriter, Write},
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
};

// Records a merge cursor reads from disk at once.
const CURSOR_RECORDS: usize = 1024;

/// One sorted run of a run file, in records.
#[derive(Debug, Clone, Copy)]
struct Run {
    start: u64,
    len: u64,
}

/// Writes fixed-size records to a file as sorted runs without duplicates, of
/// at most `capacity` records each, so sorting all of them only needs a merge.
pub struct RunWriter<const N: usize> {
    path: PathBuf,
    file: BufWriter<File>,
    buffer: Vec<[u8; N]>,
    capacity: usize,
    runs: Vec<Run>,
    written: u64,
}

impl<const N: usize> RunWriter<N> {
    pub fn create(path: &Path, capacity: usize) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            file: BufWriter::new(file),
            buffer: Vec::with_capacity(capacity),
            capacity,
            runs: Vec::new(),
            written: 0,
        })
    }

    pub fn push(&mut self, record: [u8; N]) -> io::Result<()> {
        self.buffer.push(record);
        if self.buffer.len() >= self.capacity {
            self.spill()?;
        }
        Ok(())
    }

    pub fn finish(mut self) -> io::Result<RunFile<N>> {
        self.spill()?;
        let file = self.file.into_inner().map_err(|e| e.into_error())?;
        Ok(RunFile {
            path: self.path,
            file,
            runs: self.runs,
        })
    }

    fn spill(&mut self) -> io::Result<()> {
        if self.buffer.is_empty() {
            return Ok(());
        }
        self.buffer.sort_unstable();
        self.buffer.dedup();
        for record in &self.buffer {
            self.file.write_all(record)?;
        }
        let len = self.buffer.len() as u64;
        self.runs.push(Run {
            start: self.written,
            len,
        });
        self.written += len;
        self.buffer.clear();
        Ok(())
    }
}

/// The sorted runs a `RunWriter` wrote. The file is deleted when dropped.
pub struct RunFile<const N: usize> {
    path: PathBuf,
    file: File,
    runs: Vec<Run>,
}

impl<const N: usize> Drop for RunFile<N> {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_file(&self.path) {
            log::warn!("cannot remove {}: {e}", self.path.display());
        }
    }
}

/// Hands every distinct record of `files` from `from` up to `to` (excluded,
/// or to the end) to `sink` in order, and returns how many there were.
pub fn merge<const N: usize, E: From<io::Error>>(
    files: &[RunFile<N>],
    from: &[u8; N],
    to: Option<&[u8; N]>,
    mut sink: impl FnMut(&[u8; N]) -> Result<(), E>,
) -> Result<u64, E> {
    let mut cursors = Vec::new();
    for file in files {
        for run in &file.runs {
            cursors.push(Cursor::new(&file.file, *run, from)?);
        }
    }
    let mut heap = BinaryHeap::new();
    for (index, cursor) in cursors.iter_mut().enumerate() {
        if let Some(record) = cursor.next()? {
            heap.push(Reverse((record, index)));
        }
    }
    let mut last = None;
    let mut count = 0;
    while let Some(Reverse((record, index))) = heap.pop() {
        if to.is_some_and(|to| &record >= to) {
            break;
        }
        if last != Some(record) {
            sink(&record)?;
            count += 1;
            last = Some(record);
        }
        if let Some(next) = cursors[index].next()? {
            heap.push(Reverse((next, index)));
        }
    }
    Ok(count)
}

/// Reads one run in order, a block of records at a time.
struct Cursor<'a, const N: usize> {
    file: &'a File,
    next: u64,
    end: u64,
    block: Vec<u8>,
    at: usize,
}

impl<'a, const N: usize> Cursor<'a, N> {
    /// Starts at the first record of `run` not below `from`.
    fn new(file: &'a File, run: Run, from: &[u8; N]) -> io::Result<Self> {
        let (mut low, mut high) = (run.start, run.start + run.len);
        let mut record = [0; N];
        while low < high {
            let middle = low + (high - low) / 2;
            file.read_exact_at(&mut record, middle * N as u64)?;
            if &record < from {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        Ok(Self {
            file,
            next: low,
            end: run.start + run.len,
            block: Vec::new(),
            at: 0,
        })
    }

    fn next(&mut self) -> io::Result<Option<[u8; N]>> {
        if self.at == self.block.len() {
            if self.next == self.end {
                return Ok(None);
            }
            let records = (self.end - self.next).min(CURSOR_RECORDS as u64);
            self.block.resize(records as usize * N, 0);
            self.file
                .read_exact_at(&mut self.block, self.next * N as u64)?;
            self.next += records;
            self.at = 0;
        }
        let record = self.block[self.at..self.at + N]
            .try_into()
            .expect("blocks hold whole records");
        self.at += N;
        Ok(Some(record))
    }
}
