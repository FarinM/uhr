//! The maps of uhr's eBPF programs, each by its name with what it holds.

use std::collections::BTreeMap;
use std::ops::{Deref, DerefMut};

use aya::Ebpf;
use aya::maps::{Array, HashMap, Map, MapData, MapError, PerCpuArray, ProgramArray, RingBuf};
use uhr_ebpf::{CallKey, Calls, Start, Target};

use super::Error;
use crate::interpreters::Maps;

/// The total of a per-CPU counter.
pub(super) fn sum(ebpf: &mut Ebpf, name: &'static str) -> Result<u64, Error> {
    let counter: Named<PerCpuArray<MapData, u64>> = take(ebpf, name)?;
    let values = counter.get(&0, 0).map_err(|e| counter.error(e))?;
    Ok(values.iter().sum())
}

/// One of the programs' maps, by its name.
pub(super) struct Named<M> {
    name: &'static str,
    pub(super) map: M,
}

impl<M> Named<M> {
    pub(super) fn error(&self, error: MapError) -> Error {
        Error::Map(self.name, error)
    }
}

impl<M> Deref for Named<M> {
    type Target = M;

    fn deref(&self) -> &M {
        &self.map
    }
}

impl<M> DerefMut for Named<M> {
    fn deref_mut(&mut self) -> &mut M {
        &mut self.map
    }
}

/// The map `name`, which stays the programs'.
fn map<'a, M>(ebpf: &'a mut Ebpf, name: &'static str) -> Result<Named<M>, Error>
where
    M: TryFrom<&'a mut Map, Error = MapError>,
{
    let map = ebpf.map_mut(name).ok_or(Error::Missing(name))?;
    let map = M::try_from(map).map_err(|e| Error::Map(name, e))?;
    Ok(Named { name, map })
}

/// The map `name`, which uhr takes from the programs: to hold it while
/// they run, or to read it once they stopped.
fn take<M>(ebpf: &mut Ebpf, name: &'static str) -> Result<Named<M>, Error>
where
    M: TryFrom<Map, Error = MapError>,
{
    let map = ebpf.take_map(name).ok_or(Error::Missing(name))?;
    let map = M::try_from(map).map_err(|e| Error::Map(name, e))?;
    Ok(Named { name, map })
}

/// A hash map the programs keep.
pub(super) type Kept<'a, K, V> = Named<HashMap<&'a mut MapData, K, V>>;

/// The processes the programs follow, each held before its exec or active.
pub(super) fn targets(ebpf: &mut Ebpf) -> Result<Kept<'_, u32, Target>, Error> {
    map(ebpf, "TARGETS")
}

/// Whether the capture runs.
pub(super) fn running_flag(ebpf: &mut Ebpf) -> Result<Named<Array<&mut MapData, u32>>, Error> {
    map(ebpf, "RUNNING")
}

/// By syscall number, whether its calls go uncounted.
pub(super) fn skipped_syscalls(ebpf: &mut Ebpf) -> Result<Named<Array<&mut MapData, u8>>, Error> {
    map(ebpf, "SKIPPED")
}

pub(super) fn calls(ebpf: &mut Ebpf) -> Result<Kept<'_, CallKey, Calls>, Error> {
    map(ebpf, "CALLS")
}

/// By thread, the call it is in.
pub(super) fn call_starts(ebpf: &mut Ebpf) -> Result<Kept<'_, u32, Start>, Error> {
    map(ebpf, "STARTS")
}

/// The names threads had, by the keys the calls have for them.
pub(super) fn thread_names(ebpf: &mut Ebpf) -> Result<Kept<'_, u64, [u8; 16]>, Error> {
    map(ebpf, "NAMES")
}

pub(super) fn samples_ring(ebpf: &mut Ebpf) -> Result<RingBuf<MapData>, Error> {
    Ok(take(ebpf, "SAMPLES")?.map)
}

pub(super) fn wakeups_ring(ebpf: &mut Ebpf) -> Result<RingBuf<MapData>, Error> {
    Ok(take(ebpf, "WAKEUPS")?.map)
}

/// The programs the sampler goes on in, by their places.
pub(super) fn tail_calls(ebpf: &mut Ebpf) -> Result<Named<ProgramArray<MapData>>, Error> {
    take(ebpf, "PROGRAMS")
}

/// What tells the programs how to walk each process's interpreter frames.
pub(super) fn finder_maps(ebpf: &mut Ebpf) -> Result<Maps, Error> {
    Ok(Maps {
        walks: take(ebpf, "WALKS")?.map,
        has_walks: take(ebpf, "HAS_WALKS")?.map,
        awaits: take(ebpf, "AWAITS")?.map,
        threads: take(ebpf, "THREADS")?.map,
    })
}

/// When each CPU last took a step one way, by `name`'s map.
pub(super) fn cpu_steps(ebpf: &Ebpf, name: &str) -> BTreeMap<u32, u64> {
    let map = ebpf.map(name);
    let steps = map.and_then(|map| HashMap::<_, u32, u64>::try_from(map).ok());
    steps.map_or_else(BTreeMap::new, |steps| steps.iter().flatten().collect())
}
