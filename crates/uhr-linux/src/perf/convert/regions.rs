//! The regions of each process's memory, from perf's records of the
//! processes mapping it and the names they gave it.

use std::collections::{BTreeMap, HashMap};

use uhr_core::recording::{MemoryRegion, RegionKind};

use super::Mmap;
use crate::memory::Naming;
use crate::procfs;

/// The regions the target's processes mapped, those unmapped since too.
#[derive(Default)]
pub(super) struct Regions {
    rows: Vec<MemoryRegion>,
    /// Each process's regions as mapped now, which don't overlap, by start.
    spaces: HashMap<u32, BTreeMap<u64, usize>>,
    /// The end and name of each region each process had named at the last
    /// reading of its `smaps`, by start.
    named: HashMap<u32, BTreeMap<u64, (u64, String)>>,
}

impl Regions {
    pub(super) fn into_rows(self) -> Vec<MemoryRegion> {
        self.rows
    }

    /// A region a process mapped. Each process's regions are kept as the
    /// kernel reports them: one that grows in place is reported again, and
    /// stays one, and what a region maps over was unmapped by then, so the
    /// regions there end.
    pub(super) fn map(&mut self, pid: u32, m: &Mmap, permissions: &str) {
        let (start, end) = (m.start, m.start.saturating_add(m.len));
        // The kernel names memory that maps no file `//anon` here. perf
        // lists what was mapped before it started as `maps` does, with the
        // names processes gave their memory.
        let path = match m.path.as_str() {
            "//anon" => None,
            path => Some(procfs::memory_name(Some(path)).unwrap_or_else(|| path.to_owned())),
        };
        if self.grow(pid, m, permissions, path.as_deref()) {
            return;
        }
        self.unmap(pid, start, end, m.time, None);
        let row = self.rows.len();
        self.rows.push(MemoryRegion {
            pid,
            start,
            end,
            permissions: permissions.to_owned(),
            file_offset: m.file_offset,
            kind: procfs::region_kind(permissions, path.as_deref()),
            path,
            time_ns: m.time,
            unmapped_ns: None,
        });
        self.spaces.entry(pid).or_default().insert(start, row);
    }

    /// Grows the region of `pid` that the mapping `m` extends: up, as a
    /// heap or an arena grows, or down, as a stack does. Returns whether one
    /// grew. The kernel reports a heap's first `brk` unnamed, as it names
    /// the heap only once it has grown, so a heap that grows from there
    /// names it. It reports none of the names processes give their memory,
    /// so a region keeps its name as it grows while the last reading of its
    /// process's `smaps` had it.
    fn grow(&mut self, pid: u32, m: &Mmap, permissions: &str, path: Option<&str>) -> bool {
        let (start, end, file_offset) = (m.start, m.start.saturating_add(m.len), m.file_offset);
        let Some(space) = self.spaces.get(&pid) else {
            return false;
        };
        let up = space.get(&start).copied();
        let down = space
            .range(..end)
            .next_back()
            .map(|(_, &row)| row)
            .filter(|&row| self.rows[row].end == end && start < self.rows[row].start);
        // A file's region grows only up, from where in the file it starts.
        let anonymous = path.is_none_or(|path| path.starts_with('['));
        let grows = |row: usize, up: bool| {
            let region = &self.rows[row];
            let named = region.path.as_deref() == path
                || up && region.path.is_none() && path == Some("[heap]")
                || path.is_none()
                    && region.path.as_deref().is_some_and(|name| {
                        self.named_at_last_reading(pid, region.start, region.end, name)
                    });
            region.permissions == permissions
                && named
                && (anonymous || up && region.file_offset == file_offset)
        };
        let (row, extension) = match (up, down) {
            (Some(row), _) if grows(row, true) && self.rows[row].end <= end => {
                (row, self.rows[row].end..end)
            }
            (_, Some(row)) if grows(row, false) => (row, start..self.rows[row].start),
            _ => return false,
        };
        // It keeps when it was mapped, so it grows only where nothing was
        // mapped since: every address mapped is in a region until another
        // maps over it, so where none is, none was. Or over memory that
        // could not be touched, which a thread's arena grows over as it
        // makes its reserved memory usable.
        let over = overlapping(space, &self.rows, extension.start, extension.end);
        if over
            .into_iter()
            .any(|row| !self.rows[row].permissions.starts_with("---"))
        {
            return false;
        }
        if !extension.is_empty() {
            self.unmap(pid, extension.start, extension.end, m.time, Some(row));
        }
        let region = &mut self.rows[row];
        if path == Some("[heap]") && region.path.is_none() {
            region.path = Some("[heap]".into());
            region.kind = RegionKind::Heap;
        }
        if start < region.start {
            let space = self.spaces.entry(pid).or_default();
            space.remove(&region.start);
            space.insert(start, row);
            region.file_offset = file_offset;
            region.start = start;
        }
        region.end = region.end.max(end);
        true
    }

    /// Ends the regions of `pid` in `start..end` at `time`, but `except`,
    /// as a region mapped there took their place. The parts of them outside
    /// it are still mapped, and become regions of their own.
    fn unmap(&mut self, pid: u32, start: u64, end: u64, time: Option<u64>, except: Option<usize>) {
        let Some(space) = self.spaces.get(&pid) else {
            return;
        };
        let over = overlapping(space, &self.rows, start, end);
        for row in over.into_iter().filter(|&row| Some(row) != except) {
            self.cut(pid, row, start, end);
            let region = &mut self.rows[row];
            region.unmapped_ns = Some(time.unwrap_or(0));
            if let Some(space) = self.spaces.get_mut(&pid) {
                space.remove(&region.start);
            }
        }
    }

    /// Cuts the region of `pid` at `row` down to its part in `start..end`.
    /// Its parts outside become regions of their own, mapped as it was.
    fn cut(&mut self, pid: u32, row: usize, start: u64, end: u64) {
        let region = self.rows[row].clone();
        let space = self.spaces.entry(pid).or_default();
        space.remove(&region.start);
        let piece = |from: u64, to: u64| MemoryRegion {
            start: from,
            end: to,
            file_offset: region.file_offset + (from - region.start),
            ..region.clone()
        };
        for (from, to) in [(region.start, start), (end, region.end)] {
            if from < to {
                space.insert(from, self.rows.len());
                self.rows.push(piece(from, to));
            }
        }
        let (from, to) = (region.start.max(start), region.end.min(end));
        space.insert(from, row);
        self.rows[row] = piece(from, to);
    }

    /// What a process had named of its memory at a reading of its `smaps`,
    /// which the kernel's reports of mapping it don't say: its regions there
    /// take the names. A process names memory right after mapping it, so a
    /// region has its name from when it was mapped, but one whose name it
    /// changed or took away is a new region from the reading.
    pub(super) fn name(&mut self, reading: &Naming) {
        let pid = reading.pid;
        let mut named = self.named.remove(&pid).unwrap_or_default();
        for start in &reading.gone {
            named.remove(start);
        }
        for region in &reading.named {
            named.insert(region.start, (region.end, region.name.clone()));
        }
        // All of them, as a region mapped where one named alike was before
        // reads the same in `smaps`.
        for (&start, (end, name)) in &named {
            let Some(space) = self.spaces.get(&pid) else {
                break;
            };
            for row in overlapping(space, &self.rows, start, *end) {
                match self.rows[row].path.as_deref() {
                    None => {
                        self.cut(pid, row, start, *end);
                        self.rows[row].path = Some(name.clone());
                    }
                    Some(path) if path != name && procfs::memory_name(Some(path)).is_some() => {
                        self.rename(pid, row, start, *end, reading.time_ns, Some(name.clone()));
                    }
                    // A file, the heap or a stack, which the reports said
                    // was mapped there, or memory named so already.
                    _ => {}
                }
            }
        }
        for &(start, end) in &reading.unnamed {
            let Some(space) = self.spaces.get(&pid) else {
                break;
            };
            for row in overlapping(space, &self.rows, start, end) {
                let path = self.rows[row].path.as_deref();
                if procfs::memory_name(path).is_some() {
                    self.rename(pid, row, start, end, reading.time_ns, None);
                }
            }
        }
        self.named.insert(pid, named);
    }

    /// Ends the part in `start..end` of the region of `pid` at `row` at
    /// `time`, and maps it again from then with the name `path`.
    fn rename(
        &mut self,
        pid: u32,
        row: usize,
        start: u64,
        end: u64,
        time: u64,
        path: Option<String>,
    ) {
        self.cut(pid, row, start, end);
        let region = &mut self.rows[row];
        region.unmapped_ns = Some(time);
        let renamed = MemoryRegion {
            path,
            time_ns: Some(time),
            unmapped_ns: None,
            ..region.clone()
        };
        let space = self.spaces.entry(pid).or_default();
        space.insert(renamed.start, self.rows.len());
        self.rows.push(renamed);
    }

    /// Whether the last reading of the `smaps` of `pid` had memory in
    /// `start..end` named `name`.
    fn named_at_last_reading(&self, pid: u32, start: u64, end: u64, name: &str) -> bool {
        let Some(named) = self.named.get(&pid) else {
            return false;
        };
        named
            .range(..end)
            .rev()
            .take_while(|(_, (to, _))| *to > start)
            .any(|(_, (_, is))| is == name)
    }

    /// A process's exec gave it new memory, so its regions end.
    pub(super) fn exec(&mut self, pid: u32, time: Option<u64>) {
        self.named.remove(&pid);
        for (_, row) in self.spaces.remove(&pid).unwrap_or_default() {
            self.rows[row].unmapped_ns = Some(time.unwrap_or(0));
        }
    }

    /// A forked process starts with its parent's memory, so with copies of
    /// its regions.
    pub(super) fn fork(&mut self, pid: u32, parent: u32, time: Option<u64>) {
        // End any leftover regions or names from an earlier process with this pid.
        self.exec(pid, time);
        let Some(regions) = self.spaces.get(&parent).cloned() else {
            return;
        };
        let space = self.spaces.entry(pid).or_default();
        for (start, row) in regions {
            space.insert(start, self.rows.len());
            self.rows.push(MemoryRegion {
                pid,
                time_ns: time,
                ..self.rows[row].clone()
            });
        }
    }
}

/// The rows of the regions in a process's `space` that hold any of
/// `start..end`.
fn overlapping(
    space: &BTreeMap<u64, usize>,
    regions: &[MemoryRegion],
    start: u64,
    end: u64,
) -> Vec<usize> {
    let before = space
        .range(..start)
        .next_back()
        .map(|(_, &row)| row)
        .filter(|&row| regions[row].end > start);
    before
        .into_iter()
        .chain(space.range(start..end).map(|(_, &row)| row))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::super::{State, ids};
    use super::*;
    use crate::memory::NamedRegion;

    /// A mapping by process `pid` of `start..end`, with these permissions,
    /// at `time`.
    fn mapped(
        pid: i32,
        (start, end): (u64, u64),
        path: &str,
        permissions: &str,
        time: u64,
    ) -> Mmap {
        Mmap {
            pid,
            start,
            len: end - start,
            file_offset: start,
            kernel: false,
            executable: permissions.contains('x'),
            path: path.into(),
            build_id: None,
            permissions: Some(permissions.into()),
            time: Some(time),
        }
    }

    /// A region's pid, start, end and kind, and when it was mapped and
    /// unmapped.
    type Region = (u32, u64, u64, RegionKind, Option<u64>, Option<u64>);

    fn regions(state: &State) -> Vec<Region> {
        state
            .regions
            .rows
            .iter()
            .map(|r| (r.pid, r.start, r.end, r.kind, r.time_ns, r.unmapped_ns))
            .collect()
    }

    #[test]
    fn keeps_a_region_that_grows_in_place_as_one() {
        let mut state = State::new(127);
        // The kernel reports a heap's first brk unnamed.
        for (end, path, time) in [(0x6000, "//anon", 10), (0x8000, "[heap]", 20)] {
            state
                .mmap(mapped(1, (0x5000, end), path, "rw-p", time))
                .unwrap();
        }
        // A stack grows down.
        for (start, time) in [(0xf000, 30), (0xd000, 40)] {
            state
                .mmap(mapped(1, (start, 0x10000), "[stack]", "rw-p", time))
                .unwrap();
        }
        assert_eq!(
            regions(&state),
            [
                (1, 0x5000, 0x8000, RegionKind::Heap, Some(10), None),
                (1, 0xd000, 0x10000, RegionKind::Stack, Some(30), None),
            ]
        );
        // Neither maps code.
        assert!(state.mappings.is_empty());
    }

    #[test]
    fn grows_no_region_over_one_below_it() {
        let mut state = State::new(127);
        state
            .mmap(mapped(1, (0x1000, 0x3000), "//anon", "rw-p", 10))
            .unwrap();
        state
            .mmap(mapped(1, (0x4000, 0x5000), "[stack]", "rw-p", 20))
            .unwrap();
        state
            .mmap(mapped(1, (0x2000, 0x5000), "[stack]", "rw-p", 30))
            .unwrap();
        let mut current: Vec<_> = regions(&state)
            .into_iter()
            .filter(|&(_, _, _, _, _, unmapped)| unmapped.is_none())
            .collect();
        current.sort();
        assert_eq!(
            current,
            [
                (1, 0x1000, 0x2000, RegionKind::Anonymous, Some(10), None),
                (1, 0x2000, 0x5000, RegionKind::Stack, Some(30), None),
            ]
        );
    }

    #[test]
    fn grows_a_threads_arena_over_the_memory_it_reserved() {
        let mut state = State::new(127);
        state
            .mmap(mapped(1, (0x100000, 0x500000), "//anon", "---p", 10))
            .unwrap();
        for (end, time) in [(0x101000, 20), (0x102000, 30), (0x103000, 40)] {
            state
                .mmap(mapped(1, (0x100000, end), "//anon", "rw-p", time))
                .unwrap();
        }
        let mut usable: Vec<_> = regions(&state)
            .into_iter()
            .filter(|&(_, _, _, _, _, unmapped)| unmapped.is_none())
            .collect();
        usable.sort();
        assert_eq!(
            usable,
            [
                (1, 0x100000, 0x103000, RegionKind::Anonymous, Some(20), None),
                (1, 0x103000, 0x500000, RegionKind::Anonymous, Some(10), None),
            ]
        );
    }

    #[test]
    fn names_the_regions_where_a_process_named_its_memory() {
        let mut state = State::new(127);
        let reading = |time_ns, named: &[(u64, u64, &str)], gone: &[u64]| Naming {
            time_ns,
            pid: 1,
            named: named
                .iter()
                .map(|&(start, end, name)| NamedRegion {
                    start,
                    end,
                    name: name.to_owned(),
                })
                .collect(),
            gone: gone.to_vec(),
            unnamed: Vec::new(),
        };
        state
            .mmap(mapped(1, (0x10000, 0x50000), "//anon", "rw-p", 10))
            .unwrap();
        state
            .mmap(mapped(1, (0x60000, 0x70000), "/data/table", "r--p", 10))
            .unwrap();
        state.regions.name(&reading(
            20,
            &[
                (0x20000, 0x30000, "[anon:a]"),
                (0x60000, 0x70000, "[anon:a]"),
            ],
            &[],
        ));
        // Made read-only where it was named, which reads no differently.
        state
            .mmap(mapped(1, (0x20000, 0x30000), "//anon", "r--p", 30))
            .unwrap();
        state.regions.name(&reading(40, &[], &[]));
        state
            .regions
            .name(&reading(50, &[(0x20000, 0x30000, "[anon:b]")], &[0x20000]));
        let mut named: Vec<_> = state
            .regions
            .rows
            .iter()
            .map(|r| (r.start, r.end, r.path.as_deref(), r.time_ns, r.unmapped_ns))
            .collect();
        named.sort();
        assert_eq!(
            named,
            [
                (0x10000, 0x20000, None, Some(10), None),
                (0x20000, 0x30000, Some("[anon:a]"), Some(10), Some(30)),
                (0x20000, 0x30000, Some("[anon:a]"), Some(30), Some(50)),
                (0x20000, 0x30000, Some("[anon:b]"), Some(50), None),
                (0x30000, 0x50000, None, Some(10), None),
                (0x60000, 0x70000, Some("/data/table"), Some(10), None),
            ]
        );
    }

    #[test]
    fn names_no_region_as_an_earlier_process_with_its_pid_named_it() {
        let mut state = State::new(127);
        let reading = |time_ns, start, name: &str| Naming {
            time_ns,
            pid: 1,
            named: vec![NamedRegion {
                start,
                end: start + 0x10000,
                name: name.to_owned(),
            }],
            gone: Vec::new(),
            unnamed: Vec::new(),
        };
        let anonymous = |time| mapped(1, (0x10000, 0x20000), "//anon", "rw-p", time);
        state.mmap(anonymous(10)).unwrap();
        state.regions.name(&reading(20, 0x10000, "[anon:a]"));
        state.fork(ids(1, 1), Some(ids(2, 2)), Some(30));
        state.mmap(anonymous(40)).unwrap();
        state.regions.name(&reading(50, 0x30000, "[anon:b]"));
        let current: Vec<_> = state
            .regions
            .rows
            .iter()
            .filter(|r| r.unmapped_ns.is_none())
            .map(|r| (r.start, r.path.as_deref(), r.time_ns))
            .collect();
        assert_eq!(current, [(0x10000, None, Some(40))]);
    }

    #[test]
    fn takes_the_name_of_a_region_away_as_its_process_did() {
        let mut state = State::new(127);
        let reading =
            |time_ns, pid, named: &[(u64, u64, &str)], gone: &[u64], unnamed: &[(u64, u64)]| {
                Naming {
                    time_ns,
                    pid,
                    named: named
                        .iter()
                        .map(|&(start, end, name)| NamedRegion {
                            start,
                            end,
                            name: name.to_owned(),
                        })
                        .collect(),
                    gone: gone.to_vec(),
                    unnamed: unnamed.to_vec(),
                }
            };
        state
            .mmap(mapped(1, (0x10000, 0x30000), "//anon", "rw-p", 10))
            .unwrap();
        state
            .regions
            .name(&reading(20, 1, &[(0x10000, 0x30000, "[anon:a]")], &[], &[]));
        // With its parent's names, which it took away before it was read.
        state.fork(ids(2, 2), Some(ids(1, 1)), Some(30));
        state
            .regions
            .name(&reading(40, 2, &[], &[], &[(0x10000, 0x30000)]));
        state.regions.name(&reading(
            50,
            1,
            &[(0x10000, 0x20000, "[anon:a]")],
            &[0x10000],
            &[(0x20000, 0x30000)],
        ));
        let mut named: Vec<_> = state
            .regions
            .rows
            .iter()
            .map(|r| {
                (
                    r.pid,
                    r.start,
                    r.end,
                    r.path.as_deref(),
                    r.time_ns,
                    r.unmapped_ns,
                )
            })
            .collect();
        named.sort();
        assert_eq!(
            named,
            [
                (1, 0x10000, 0x20000, Some("[anon:a]"), Some(10), None),
                (1, 0x20000, 0x30000, None, Some(50), None),
                (1, 0x20000, 0x30000, Some("[anon:a]"), Some(10), Some(50)),
                (2, 0x10000, 0x30000, None, Some(40), None),
                (2, 0x10000, 0x30000, Some("[anon:a]"), Some(30), Some(40)),
            ]
        );
    }

    #[test]
    fn keeps_the_name_of_a_region_as_it_grows_while_the_last_reading_had_it() {
        let mut state = State::new(127);
        let reading = |time_ns, named: &[(u64, u64, &str)], gone: &[u64]| Naming {
            time_ns,
            pid: 1,
            named: named
                .iter()
                .map(|&(start, end, name)| NamedRegion {
                    start,
                    end,
                    name: name.to_owned(),
                })
                .collect(),
            gone: gone.to_vec(),
            unnamed: Vec::new(),
        };
        let anonymous = |range, permissions, time| mapped(1, range, "//anon", permissions, time);
        // Reserved, and made usable in part, as a thread's malloc arena is.
        state
            .mmap(anonymous((0x100000, 0x500000), "---p", 10))
            .unwrap();
        state
            .mmap(anonymous((0x100000, 0x200000), "rw-p", 20))
            .unwrap();
        state
            .mmap(anonymous((0x600000, 0x700000), "rw-p", 10))
            .unwrap();
        state.regions.name(&reading(
            30,
            &[
                (0x100000, 0x200000, "[anon:arena]"),
                (0x200000, 0x500000, "[anon:arena]"),
                (0x600000, 0x700000, "[anon:b]"),
            ],
            &[],
        ));
        state
            .mmap(anonymous((0x100000, 0x300000), "rw-p", 40))
            .unwrap();
        // The other unmapped, and what is mapped where it was then reported
        // as if it grew.
        state.regions.name(&reading(
            50,
            &[
                (0x100000, 0x300000, "[anon:arena]"),
                (0x300000, 0x500000, "[anon:arena]"),
            ],
            &[0x100000, 0x200000, 0x600000],
        ));
        state
            .mmap(anonymous((0x600000, 0x800000), "rw-p", 60))
            .unwrap();
        let mut named: Vec<_> = state
            .regions
            .rows
            .iter()
            .map(|r| (r.start, r.end, r.path.as_deref(), r.time_ns, r.unmapped_ns))
            .collect();
        named.sort();
        assert_eq!(
            named,
            [
                (0x100000, 0x200000, None, Some(10), Some(20)),
                (0x100000, 0x300000, Some("[anon:arena]"), Some(20), None),
                (0x200000, 0x300000, Some("[anon:arena]"), Some(10), Some(40)),
                (0x300000, 0x500000, Some("[anon:arena]"), Some(10), None),
                (0x600000, 0x700000, Some("[anon:b]"), Some(10), Some(60)),
                (0x600000, 0x800000, None, Some(60), None),
            ]
        );
    }

    #[test]
    fn ends_the_regions_that_a_later_one_maps_over() {
        let mut state = State::new(127);
        let anonymous = |time| mapped(1, (0x10000, 0x50000), "//anon", "rw-p", time);
        state.mmap(anonymous(10)).unwrap();
        // Over the upper half, after the first was unmapped.
        let file = Mmap {
            file_offset: 0,
            ..mapped(1, (0x30000, 0x50000), "/data.bin", "r--p", 20)
        };
        state.mmap(file).unwrap();
        state.mmap(anonymous(30)).unwrap();
        assert_eq!(
            regions(&state),
            [
                (
                    1,
                    0x30000,
                    0x50000,
                    RegionKind::Anonymous,
                    Some(10),
                    Some(20)
                ),
                (
                    1,
                    0x10000,
                    0x30000,
                    RegionKind::Anonymous,
                    Some(10),
                    Some(30)
                ),
                (1, 0x30000, 0x50000, RegionKind::File, Some(20), Some(30)),
                (1, 0x10000, 0x50000, RegionKind::Anonymous, Some(30), None),
            ]
        );
    }

    #[test]
    fn gives_a_forked_process_its_parents_regions_until_it_execs() {
        let mut state = State::new(127);
        state
            .mmap(mapped(1, (0x5000, 0x6000), "[heap]", "rw-p", 10))
            .unwrap();
        state.fork(ids(2, 2), Some(ids(1, 1)), Some(20));
        state.comm(ids(2, 2), "child".into(), true, Some(30));
        assert_eq!(
            regions(&state),
            [
                (1, 0x5000, 0x6000, RegionKind::Heap, Some(10), None),
                (2, 0x5000, 0x6000, RegionKind::Heap, Some(20), Some(30)),
            ]
        );
    }
}
