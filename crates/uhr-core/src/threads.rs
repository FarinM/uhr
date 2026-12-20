use std::collections::HashMap;

use crate::recording::{Recording, Thread};

/// The lifetimes of each thread id, and of the main threads of each pid, in
/// the order they started: the kernel reuses ids. A lifetime is a row of
/// `threads`.
pub(crate) struct Lifetimes {
    pub(crate) threads: Vec<Thread>,
    /// Ones that started before the recording come first.
    by_id: HashMap<(u32, u32), Vec<usize>>,
    /// One for each process that had the pid, and each exec on macOS.
    mains: HashMap<u32, Vec<usize>>,
}

impl Lifetimes {
    pub(crate) fn new(threads: Vec<Thread>) -> Self {
        let mut by_id: HashMap<(u32, u32), Vec<usize>> = HashMap::new();
        let mut mains: HashMap<u32, Vec<usize>> = HashMap::new();
        for (row, thread) in threads.iter().enumerate() {
            by_id.entry((thread.pid, thread.tid)).or_default().push(row);
            if thread.main {
                mains.entry(thread.pid).or_default().push(row);
            }
        }
        for rows in by_id.values_mut().chain(mains.values_mut()) {
            rows.sort_by_key(|&row| threads[row].start_ns);
        }
        Self {
            threads,
            by_id,
            mains,
        }
    }

    /// The lifetimes of a thread id, by start.
    pub(crate) fn of(&self, pid: u32, tid: u32) -> &[usize] {
        self.by_id.get(&(pid, tid)).map_or(&[], Vec::as_slice)
    }

    /// The lifetimes of the main threads of a pid, by start.
    pub(crate) fn mains(&self, pid: u32) -> &[usize] {
        self.mains.get(&pid).map_or(&[], Vec::as_slice)
    }

    /// How many of `rows`, lifetimes by start, had started by `time`, where
    /// `None` is before the recording. The last of those is the one that
    /// held the id then, if it had not ended.
    pub(crate) fn started(&self, rows: &[usize], time: Option<u64>) -> usize {
        rows.partition_point(|&row| match (self.threads[row].start_ns, time) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(start), Some(time)) => start <= time,
        })
    }
}

/// Oldest first. Names set before the recording have no time and come first.
type History<'a> = Vec<(Option<u64>, &'a str)>;

/// The name history of every thread id, for looking up the name a thread
/// had at a given time.
pub(crate) struct ThreadNames<'a> {
    names: HashMap<(u32, u32), History<'a>>,
}

impl<'a> ThreadNames<'a> {
    pub(crate) fn new(recording: &'a Recording) -> Self {
        let mut names: HashMap<_, Vec<_>> = HashMap::new();
        for name in &recording.thread_names {
            names
                .entry((name.pid, name.tid))
                .or_default()
                .push((name.time_ns, name.name.as_str()));
        }
        for history in names.values_mut() {
            history.sort_by_key(|&(time, _)| time);
        }
        Self { names }
    }

    /// A name set at exactly `time_ns` counts. `None` if the thread had no
    /// known name yet.
    pub(crate) fn at(&self, pid: u32, tid: u32, time_ns: u64) -> Option<&'a str> {
        self.at_since(pid, tid, None, time_ns)
    }

    /// Name at `time_ns`, ignoring names recorded before `start_ns` so a
    /// reused thread id never inherits an earlier lifetime's name.
    pub(crate) fn at_since(
        &self,
        pid: u32,
        tid: u32,
        start_ns: Option<u64>,
        time_ns: u64,
    ) -> Option<&'a str> {
        let history = self.names.get(&(pid, tid))?;
        let set = history.partition_point(|&(time, _)| time.is_none_or(|t| t <= time_ns));
        let (time, name) = history[set.checked_sub(1)?];
        match start_ns {
            None => Some(name),
            Some(start) => time.is_some_and(|t| t >= start).then_some(name),
        }
    }

    /// The names the thread had at some point in `from_ns..to_ns`, oldest
    /// first.
    pub(crate) fn during(&self, pid: u32, tid: u32, from_ns: u64, to_ns: u64) -> Vec<&'a str> {
        let Some(history) = self.names.get(&(pid, tid)).filter(|_| from_ns < to_ns) else {
            return Vec::new();
        };
        let mut names: Vec<&str> = self.at(pid, tid, from_ns).into_iter().collect();
        let later = history
            .iter()
            .filter(|&&(time, _)| time.is_some_and(|t| from_ns < t && t < to_ns));
        for &(_, name) in later {
            if names.last() != Some(&name) {
                names.push(name);
            }
        }
        names
    }

    /// Names a thread lifetime had in `[from_ns, to_ns)`, excluding names set
    /// before `start_ns` so a reused thread id never inherits an earlier one's.
    pub(crate) fn during_lifetime(
        &self,
        pid: u32,
        tid: u32,
        start_ns: Option<u64>,
        from_ns: u64,
        to_ns: u64,
    ) -> Vec<&'a str> {
        let Some(history) = self.names.get(&(pid, tid)).filter(|_| from_ns < to_ns) else {
            return Vec::new();
        };
        let mut names = Vec::new();
        let initial = history
            .partition_point(|&(time, _)| time.is_none_or(|t| t <= from_ns))
            .checked_sub(1)
            .map(|i| history[i])
            .filter(|&(time, _)| match start_ns {
                None => true,
                Some(start) => time.is_some_and(|t| t >= start),
            });
        if let Some((_, name)) = initial {
            names.push(name);
        }
        let later = history.iter().filter(|&&(time, _)| {
            time.is_some_and(|t| from_ns < t && t < to_ns && start_ns.is_none_or(|s| t >= s))
        });
        for &(_, name) in later {
            if names.last() != Some(&name) {
                names.push(name);
            }
        }
        names
    }

    /// Names of one lifetime. A reused ID must not inherit a name recorded
    /// before this thread started.
    pub(crate) fn of_lifetime(
        &self,
        pid: u32,
        tid: u32,
        start_ns: Option<u64>,
        end_ns: u64,
    ) -> Vec<&'a str> {
        let Some(start_ns) = start_ns else {
            return self.during(pid, tid, 0, end_ns);
        };
        let Some(history) = self.names.get(&(pid, tid)) else {
            return Vec::new();
        };
        let mut names: Vec<_> = history
            .iter()
            .filter(|(time, _)| time.is_some_and(|t| start_ns <= t && t < end_ns))
            .map(|&(_, name)| name)
            .collect();
        names.dedup();
        names
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recording::{KernelSymbols, Manifest, Platform, Target, ThreadName};

    fn recording(names: Vec<ThreadName>) -> Recording {
        let manifest = Manifest::new(
            Platform {
                os: "linux".into(),
                arch: "x86_64".into(),
            },
            Target {
                command: vec!["app".into()],
                launched: true,
                runtime_support: Some(Vec::new()),
                exit: None,
            },
            KernelSymbols::Saved,
        );
        Recording {
            thread_names: names,
            ..Recording::new(manifest)
        }
    }

    fn name(tid: u32, time_ns: Option<u64>, name: &str) -> ThreadName {
        ThreadName {
            pid: 1,
            tid,
            time_ns,
            name: name.into(),
        }
    }

    #[test]
    fn finds_the_name_in_effect() {
        let recording = recording(vec![
            name(1, Some(20), "worker"),
            name(1, None, "perf-exec"),
            name(1, Some(10), "app"),
            name(2, Some(15), "other"),
        ]);
        let names = ThreadNames::new(&recording);
        assert_eq!(names.at(1, 1, 5), Some("perf-exec"));
        assert_eq!(names.at(1, 1, 10), Some("app"));
        assert_eq!(names.at(1, 1, 19), Some("app"));
        assert_eq!(names.at(1, 1, 25), Some("worker"));
        assert_eq!(names.at(1, 2, 14), None);
        assert_eq!(names.at(1, 3, 25), None);

        assert_eq!(names.during(1, 1, 0, 100), ["perf-exec", "app", "worker"]);
        assert_eq!(names.during(1, 1, 10, 20), ["app"], "the end is exclusive");
        assert_eq!(names.during(1, 1, 12, 21), ["app", "worker"]);
        assert_eq!(names.during(1, 1, 20, 20), Vec::<&str>::new());
        assert_eq!(names.during(1, 2, 0, 15), Vec::<&str>::new());
        assert_eq!(names.during(1, 2, 0, 16), ["other"]);
    }

    #[test]
    fn skips_a_repeated_name() {
        let recording = recording(vec![
            name(1, Some(10), "app"),
            name(1, Some(20), "app"),
            name(1, Some(30), "worker"),
        ]);
        let names = ThreadNames::new(&recording);
        assert_eq!(names.during(1, 1, 0, 40), ["app", "worker"]);
    }
}
