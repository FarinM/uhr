//! The threads of a recording, and the names they had.

use super::Result;
use super::table::{Column, Rows, Table};

/// One lifetime of a thread. The kernel reuses ids, so `(pid, tid)` can
/// repeat; `start_ns` tells the lifetimes apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Thread {
    pub pid: u32,
    pub tid: u32,
    /// The thread that created this one. `None` if it started before the
    /// recording.
    pub parent_pid: Option<u32>,
    pub parent_tid: Option<u32>,
    /// `None` if the thread started before the recording.
    pub start_ns: Option<u64>,
    /// `None` if the thread outlived the recording, or its exit was not seen.
    pub end_ns: Option<u64>,
    /// The thread its process started with, which on Linux has the pid as
    /// its tid.
    pub main: bool,
}

impl Rows for Thread {
    const FILE: &'static str = "threads.parquet";

    fn columns(rows: &[Self]) -> Vec<Column> {
        vec![
            Column::u32("pid", rows.iter().map(|t| t.pid)),
            Column::u32("tid", rows.iter().map(|t| t.tid)),
            Column::optional_u32("parent_pid", rows.iter().map(|t| t.parent_pid)),
            Column::optional_u32("parent_tid", rows.iter().map(|t| t.parent_tid)),
            Column::optional_u64("start_ns", rows.iter().map(|t| t.start_ns)),
            Column::optional_u64("end_ns", rows.iter().map(|t| t.end_ns)),
            Column::bool("main", rows.iter().map(|t| t.main)),
        ]
    }

    fn read(table: &Table) -> Result<Vec<Self>> {
        let pid = table.u32("pid")?;
        let tid = table.u32("tid")?;
        let parent_pid = table.optional_u32("parent_pid")?;
        let parent_tid = table.optional_u32("parent_tid")?;
        let start_ns = table.optional_u64("start_ns")?;
        let end_ns = table.optional_u64("end_ns")?;
        let main = table.added_bool("main")?;
        Ok((0..table.len())
            .map(|i| Thread {
                pid: pid[i],
                tid: tid[i],
                parent_pid: parent_pid[i],
                parent_tid: parent_tid[i],
                start_ns: start_ns[i],
                end_ns: end_ns[i],
                // Recordings from before the column are of Linux.
                main: main[i].unwrap_or(pid[i] == tid[i]),
            })
            .collect())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadName {
    pub pid: u32,
    pub tid: u32,
    /// `None` if the name was set before the recording.
    pub time_ns: Option<u64>,
    pub name: String,
}

impl Rows for ThreadName {
    const FILE: &'static str = "thread_names.parquet";

    fn columns(rows: &[Self]) -> Vec<Column> {
        vec![
            Column::u32("pid", rows.iter().map(|n| n.pid)),
            Column::u32("tid", rows.iter().map(|n| n.tid)),
            Column::optional_u64("time_ns", rows.iter().map(|n| n.time_ns)),
            Column::string("name", rows.iter().map(|n| n.name.as_str())),
        ]
    }

    fn read(table: &Table) -> Result<Vec<Self>> {
        let pid = table.u32("pid")?;
        let tid = table.u32("tid")?;
        let time_ns = table.optional_u64("time_ns")?;
        let mut name = table.string("name")?;
        Ok((0..table.len())
            .map(|i| ThreadName {
                pid: pid[i],
                tid: tid[i],
                time_ns: time_ns[i],
                name: std::mem::take(&mut name[i]),
            })
            .collect())
    }
}
