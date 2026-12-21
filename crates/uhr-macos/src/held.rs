//! A process's memory as uhr reads it while one of its threads is held
//! still: in chunks, each read once a walk, as the stack and the frames a
//! runtime keeps are read many words at a time, and each read is a call
//! into the kernel that keeps the thread held longer.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io;

use uhr_core::runtimes::Memory;

use crate::mach::Task;

/// Chunks are 4 KiB and aligned to 4 KiB so a read never crosses into unmapped
/// memory while keeping stack copies small (4 KiB vs 16 KiB on Apple Silicon).
const CHUNK: u64 = 4096;

/// Walks touching at most this many chunks scan `keys` linearly in L1 cache
/// without touching `HashMap`.
const LINEAR_LIMIT: usize = 8;

/// The chunks one walk read.
#[derive(Default)]
pub(crate) struct Chunks {
    last: Option<(u64, usize)>,
    len: usize,
    keys: Vec<u64>,
    /// Populated only when a walk exceeds `LINEAR_LIMIT` chunks.
    index: HashMap<u64, usize>,
    /// Kept from walk to walk, so that a walk allocates none.
    data: Vec<Box<[u8; CHUNK as usize]>>,
}

impl Chunks {
    /// Forgets what a walk read, as the process changes it once the thread
    /// runs again.
    pub(crate) fn clear(&mut self) {
        self.last = None;
        self.len = 0;
        if !self.index.is_empty() {
            self.index.clear();
        }
    }

    /// The chunk that starts at `start`, read from `task` unless this walk
    /// read it already. `Ok(None)` if that would read more than `limit`.
    fn chunk(
        &mut self,
        task: &Task,
        start: u64,
        limit: usize,
    ) -> io::Result<Option<&[u8; CHUNK as usize]>> {
        if let Some((last_start, last_at)) = self.last
            && last_start == start
        {
            return Ok(Some(&self.data[last_at]));
        }
        let existing = if self.index.is_empty() {
            self.keys[..self.len].iter().position(|&k| k == start)
        } else {
            self.index.get(&start).copied()
        };
        if let Some(at) = existing {
            self.last = Some((start, at));
            return Ok(Some(&self.data[at]));
        }
        let at = self.len;
        if at >= limit {
            return Ok(None);
        }
        if at == self.data.len() {
            self.data.push(Box::new([0; CHUNK as usize]));
            self.keys.push(0);
        }
        task.read(start, &mut self.data[at][..])
            .map_err(io::Error::other)?;
        self.keys[at] = start;
        self.len = at + 1;
        if !self.index.is_empty() {
            self.index.insert(start, at);
        } else if self.len > LINEAR_LIMIT {
            for (i, &k) in self.keys[..self.len].iter().enumerate() {
                self.index.insert(k, i);
            }
        }
        self.last = Some((start, at));
        Ok(Some(&self.data[at]))
    }

    /// The word at `address`, reading no more than `limit` chunks.
    pub(crate) fn word(&mut self, task: &Task, address: u64, limit: usize) -> Option<u64> {
        let start = address & !(CHUNK - 1);
        let at = (address & (CHUNK - 1)) as usize;
        let chunk = self.chunk(task, start, limit).ok()??;
        let word = chunk.get(at..at + 8)?;
        Some(u64::from_ne_bytes(word.try_into().expect("eight bytes")))
    }
}

/// A process's memory read through the chunks of a walk, up to `limit` of
/// them; past that, each read as asked.
pub(crate) struct Held<'a> {
    pub task: &'a Task,
    pub chunks: RefCell<&'a mut Chunks>,
    pub limit: usize,
}

impl Memory for Held<'_> {
    fn read(&self, address: u64, into: &mut [u8]) -> io::Result<()> {
        let mut chunks = self.chunks.borrow_mut();
        let mut done = 0;
        while done < into.len() {
            let at = address
                .checked_add(done as u64)
                .ok_or(io::ErrorKind::InvalidInput)?;
            let start = at & !(CHUNK - 1);
            let offset = (at & (CHUNK - 1)) as usize;
            let len = (CHUNK as usize - offset).min(into.len() - done);
            let to = &mut into[done..done + len];
            match chunks.chunk(self.task, start, self.limit)? {
                Some(chunk) => to.copy_from_slice(&chunk[offset..offset + len]),
                None => self.task.read(at, to).map_err(io::Error::other)?,
            }
            done += len;
        }
        Ok(())
    }
}
