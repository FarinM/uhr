//! Puts the frames of a runtime's program, as a walk of its interpreter
//! found them at a sample, into the sample's native stack, on every
//! platform: in place of the native frames that ran them, or just above the
//! calls into the interpreter. Keeps the code those frames ran, and how the
//! walks went.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use tracing::debug;

use super::walker::Status;
use super::{Code, Frames, Interpreter, Memory, Records, WalkedFrame};
use crate::recording::{
    Frame, Interner, Interpreted, InterpretedCode, InterpreterCoverage, Origin,
};

/// A program a process ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Program {
    pub pid: u32,
    /// How many times the process had exec'd by then.
    pub exec: u32,
}

/// A walk of an interpreter's frames at one sample.
pub struct Walk<'a> {
    pub program: Program,
    /// The interpreter that walked the frames, found in the program by
    /// then. `None` for a sample from before uhr found it.
    pub walked: Option<&'a dyn Interpreter>,
    /// The interpreter the program ran, by whose runtime and version the
    /// walk counts: the one that walked, or the one found later.
    pub of: &'a dyn Interpreter,
    /// How the walk went. `None` where there was none, as before uhr found
    /// the interpreter.
    pub status: Option<Status>,
    /// The frames it found.
    pub records: Records<'a>,
    /// The code at an address, read from the process's memory. `None` where
    /// it could not be read.
    pub code: &'a dyn Fn(u64) -> Option<&'a Code>,
    /// Whether the native stack lost its outer end.
    pub cut_short: bool,
    /// Whether the native stack's ends come from walking frame pointers.
    pub frame_pointers: bool,
}

/// The interpreted code frames ran, and how the walks of each runtime and
/// version went.
#[derive(Debug, Default)]
pub struct Interpreters {
    /// The recording's `interpreted_code`.
    pub code: Vec<InterpretedCode>,
    /// Rows of `code`, by program and address: one for each code read
    /// there, as a process can free code and put other code at its address.
    rows: HashMap<(Program, u64), Vec<u32>>,
    walks: Walks,
}

/// How the walks of each runtime and version went, and the processes that
/// ran it, which the coverage only counts.
type Walks = BTreeMap<(&'static str, String), (BTreeSet<u32>, InterpreterCoverage)>;

impl Interpreters {
    /// Puts the frames `walk` found into `stack`, leaf first, whose native
    /// frames end on the stack as `ends` says, where known. `frames` are
    /// the recording's, which this adds to.
    pub fn add(
        &mut self,
        frames: &mut Interner<Frame>,
        stack: &mut Vec<u32>,
        ends: &[Option<u64>],
        walk: &Walk,
    ) {
        let counts = counts(&mut self.walks, walk.program, walk.of);
        counts.samples += 1;
        match walk.status {
            None => counts.before_found += 1,
            Some(Status::NoThread) => counts.no_thread += 1,
            Some(Status::Unsearched) => counts.unsearched += 1,
            Some(Status::Failed) => counts.failed += 1,
            Some(Status::Cut) => counts.cut += 1,
            Some(Status::Done) => {}
        }
        let Some(interpreter) = walk.walked.filter(|_| !walk.records.is_empty()) else {
            return;
        };
        let mut placing = Placing {
            code: &mut self.code,
            rows: &mut self.rows,
            counts,
            frames,
            walk,
            interpreter,
        };
        *stack = match interpreter.walk().frames {
            Frames::Native => placing.on_the_native_stack(stack, ends),
            Frames::Memory { .. } => placing.in_memory(stack, ends),
        };
    }

    /// Counts `samples` of `program` taken before uhr found its interpreter,
    /// `of`, which have none of its frames.
    pub fn add_before_found(&mut self, program: Program, of: &dyn Interpreter, samples: u64) {
        if samples == 0 {
            return;
        }
        let counts = counts(&mut self.walks, program, of);
        counts.samples += samples;
        counts.before_found += samples;
    }

    /// How the walks of each runtime and version went, for a stream's
    /// coverage.
    pub fn coverage(&self) -> Vec<InterpreterCoverage> {
        self.walks
            .values()
            .map(|(processes, counts)| InterpreterCoverage {
                processes: processes.len() as u64,
                ..counts.clone()
            })
            .collect()
    }
}

/// The counts of the runtime and version of `of`, which `program` ran.
fn counts<'a>(
    walks: &'a mut Walks,
    program: Program,
    of: &dyn Interpreter,
) -> &'a mut InterpreterCoverage {
    let (processes, counts) = walks
        .entry((of.runtime(), of.version().to_owned()))
        .or_insert_with(|| {
            let counts = InterpreterCoverage {
                runtime: of.runtime().to_owned(),
                version: of.version().to_owned(),
                ..InterpreterCoverage::default()
            };
            (BTreeSet::new(), counts)
        });
    processes.insert(program.pid);
    counts
}

/// The frames of one walk on their way into its sample's stack.
struct Placing<'a, 'w> {
    /// The recording's `interpreted_code`, and its rows by program and
    /// address.
    code: &'a mut Vec<InterpretedCode>,
    rows: &'a mut HashMap<(Program, u64), Vec<u32>>,
    counts: &'a mut InterpreterCoverage,
    frames: &'a mut Interner<Frame>,
    walk: &'a Walk<'w>,
    interpreter: &'w dyn Interpreter,
}

impl Placing<'_, '_> {
    /// For a runtime that keeps its frames on the native stack: each takes
    /// the place of the native frame it is.
    fn on_the_native_stack(&mut self, stack: &[u32], ends: &[Option<u64>]) -> Vec<u32> {
        // The innermost frame of the program may hold only where it last
        // called, and other code above it may have been called without it
        // saving where it is.
        let mut innermost = self.interpreter.saves_instruction_on_calls();
        let mut placed = HashMap::new();
        let mut awaiting = Vec::new();
        for record in self.walk.records.iter() {
            let WalkedFrame::Code {
                code, instruction, ..
            } = record.frame(self.interpreter)
            else {
                continue;
            };
            let instruction = if innermost { 0 } else { instruction };
            let (id, read) = self.interpreted(code, instruction);
            // A frame whose code can't be read may be no frame of the
            // runtime's at all.
            if read {
                innermost = false;
            }
            if read && !record.awaited {
                placed.insert(record.address, id);
            } else if read {
                awaiting.push(id);
            }
        }
        // Code the runtime compiled is in no file.
        let native: Vec<Native> = stack
            .iter()
            .zip(ends)
            .map(|(id, end)| {
                let frame = &self.frames[*id as usize];
                Native {
                    id: *id,
                    eval: frame.origin == Origin::Unresolved || self.runs(frame),
                    end: *end,
                }
            })
            .collect();
        place_native(&native, &placed, &awaiting)
    }

    /// For a runtime that keeps its frames in its memory: those of each
    /// call native code made into the interpreter go just above that call.
    fn in_memory(&mut self, stack: &[u32], ends: &[Option<u64>]) -> Vec<u32> {
        // Where the innermost frame of the program holds only where it
        // last called, its instruction is not known.
        let mut innermost = self.interpreter.saves_instruction_on_calls();
        let mut groups = vec![Group::default()];
        for record in self.walk.records.iter() {
            // A call the runtime made from a frame saved where it was.
            let saved = !std::mem::take(&mut innermost);
            let entry = match record.frame(self.interpreter) {
                WalkedFrame::Code {
                    code,
                    instruction,
                    entered,
                } => {
                    let instruction = if saved { instruction } else { 0 };
                    let (id, _) = self.interpreted(code, instruction);
                    groups.last_mut().expect("never empty").frames.push(id);
                    entered.then_some(None)
                }
                WalkedFrame::Entry { native } => Some(native.then_some(record.address)),
                WalkedFrame::Native => None,
            };
            if let Some(entry) = entry {
                groups.last_mut().expect("never empty").entry = entry;
                groups.push(Group::default());
            }
        }
        let native: Vec<Native> = stack
            .iter()
            .zip(ends)
            .map(|(id, end)| Native {
                id: *id,
                eval: self.runs(&self.frames[*id as usize]),
                end: *end,
            })
            .collect();
        let user = stack
            .iter()
            .position(|id| self.frames[*id as usize].origin != Origin::Kernel)
            .unwrap_or(stack.len());
        // A frame-pointer walk that runs into code without frames ends at
        // an address in no mapping.
        let lost_outer = self.walk.cut_short
            || stack.last().is_some_and(|id| {
                let frame = &self.frames[*id as usize];
                frame.origin == Origin::Unresolved && frame.mapping.is_none()
            });
        let matching = Matching {
            from_inner: lost_outer || self.walk.status == Some(Status::Cut),
            frame_pointers: self.walk.frame_pointers,
        };
        let placed = place(&native, user, groups, matching);
        self.counts.unmatched += u64::from(placed.unmatched);
        placed.stack
    }

    /// Whether a native frame runs the interpreter's eval loop.
    fn runs(&self, frame: &Frame) -> bool {
        let address = frame
            .address
            .saturating_sub(u64::from(frame.return_address));
        let ranges = self.interpreter.eval_loop();
        let after = ranges.partition_point(|range| range.start <= address);
        frame.origin == Origin::Binary
            && after
                .checked_sub(1)
                .is_some_and(|i| ranges[i].contains(&address))
    }

    /// The frame of the program's code at `code` that runs `instruction`,
    /// and whether uhr read that code.
    fn interpreted(&mut self, code: u64, instruction: u64) -> (u32, bool) {
        let read = (self.walk.code)(code);
        let frame = Frame {
            origin: Origin::Interpreted,
            address: instruction,
            mapping: None,
            file_offset: None,
            return_address: false,
            interpreted: Some(Interpreted {
                code: self.row(code, read),
                line: read.and_then(|code| code.line(instruction)),
            }),
        };
        self.counts.frames += 1;
        self.counts.unread_frames += u64::from(read.is_none());
        (self.frames.intern(frame), read.is_some())
    }

    /// The row of `interpreted_code` for the code `read` at `address`, or
    /// for code that could not be read there.
    fn row(&mut self, address: u64, read: Option<&Code>) -> u32 {
        let program = self.walk.program;
        let table = &mut *self.code;
        let rows = self.rows.entry((program, address)).or_default();
        let is_read = |row: &InterpretedCode| match read {
            Some(code) => {
                row.name.as_deref() == Some(code.name.as_str())
                    && row.file.as_deref() == Some(code.file.as_str())
                    && row.first_line == Some(code.first_line)
                    && row.first_column == code.first_column
            }
            None => row.name.is_none(),
        };
        if let Some(row) = rows.iter().find(|row| is_read(&table[**row as usize])) {
            return *row;
        }
        table.push(InterpretedCode {
            pid: program.pid,
            runtime: self.interpreter.runtime().to_owned(),
            address,
            name: read.map(|code| code.name.clone()),
            file: read.map(|code| code.file.clone()),
            first_line: read.map(|code| code.first_line),
            first_column: read.and_then(|code| code.first_column),
        });
        let row = table.len() as u32 - 1;
        rows.push(row);
        row
    }
}

/// The code the frames a walk found run, each once, of `interpreter`: what
/// to read while the process still has it.
pub fn code_addresses(interpreter: &dyn Interpreter, records: Records) -> Vec<u64> {
    let mut addresses: Vec<u64> = records
        .iter()
        .filter_map(|record| match record.frame(interpreter) {
            WalkedFrame::Code { code, .. } => Some(code),
            _ => None,
        })
        .collect();
    // A function that calls itself has its code in many frames.
    addresses.sort_unstable();
    addresses.dedup();
    addresses
}

/// What uhr read of the code at an address.
#[derive(Debug)]
pub struct ReadCode {
    /// What told it from other code the runtime keeps there later. `None`
    /// where the runtime does not say, or it could not be read.
    identity: Option<u64>,
    /// `None` for code that could not be read.
    pub code: Option<Code>,
}

impl ReadCode {
    /// Reads the code at `address` in the process `pid`, unless it is
    /// still what uhr read there `before`: a runtime frees code and puts
    /// other code at its address. `None` if it is.
    pub fn again(
        interpreter: &dyn Interpreter,
        memory: &dyn Memory,
        pid: u32,
        address: u64,
        before: Option<&ReadCode>,
    ) -> Option<Self> {
        let identity = match interpreter.identity(memory, address) {
            Ok(identity) => identity,
            Err(error) => {
                debug!(pid, address, %error, "reading interpreted code");
                let gone =
                    before.is_some_and(|read| read.identity.is_none() && read.code.is_none());
                return (!gone).then_some(Self {
                    identity: None,
                    code: None,
                });
            }
        };
        let unchanged = match identity {
            Some(id) => before.is_some_and(|read| read.identity == Some(id) && read.code.is_some()),
            None => before.is_some_and(|read| read.code.is_some()),
        };
        if unchanged {
            return None;
        }
        let code = interpreter.code(memory, address);
        if let Err(error) = &code {
            debug!(pid, address, %error, "reading interpreted code");
        }
        let code = code.ok();
        Some(Self { identity, code })
    }
}

/// A native frame of a sample, as `place` and `place_native` see it.
struct Native {
    id: u32,
    /// Whether it runs the program's frames: the interpreter's eval loop,
    /// or for frames on the native stack, code the runtime compiled too.
    eval: bool,
    /// Where it ends on the stack, if known.
    end: Option<u64>,
}

/// The interpreter frames that one call native code made into the
/// interpreter ran, leaf first, and where the frame is that started the
/// call, if the interpreter keeps it in the call's native frame.
#[derive(Debug, Default)]
struct Group {
    frames: Vec<u32>,
    entry: Option<u64>,
}

/// What `place` knows of the native stack it puts groups into.
#[derive(Debug, Clone, Copy)]
struct Matching {
    /// The stack or the walk lost its outer end, so groups are matched to
    /// the runs of eval-loop frames from the inner end.
    from_inner: bool,
    /// The stack's ends come from walking frame pointers.
    frame_pointers: bool,
}

/// A native stack with groups of interpreter frames put into it.
#[derive(Debug, PartialEq, Eq)]
struct Placed {
    stack: Vec<u32>,
    /// Whether a group had no run of eval-loop frames to go above, so that
    /// where it went is a guess.
    unmatched: bool,
}

/// Puts groups of interpreter frames into a native stack, both leaf first,
/// each just above its call's eval-loop frame, as the code that ran there.
///
/// Where groups say where they started, each goes just above the native
/// frame that holds where, whose function ran the call, the eval loop or
/// one it was inlined into. Where the stack's ends come from walking
/// `frame_pointers`, a user leaf outside the eval loop that holds it set up
/// no frame, so that the walk lost its caller, the eval loop, and the group
/// goes just above the leaf. One that started past the native stack's end
/// goes at its outer end, and one whose start the walk did not reach goes
/// above the next run of eval-loop frames outward of the group before it.
///
/// Otherwise groups are matched to the runs of eval-loop frames from the
/// outer end, which a whole frame-pointer stack keeps: the ones without a
/// run go just above the user leaf, at `user`. A stack or walk that lost
/// its outer end is matched `from_inner` instead.
fn place(native: &[Native], user: usize, mut groups: Vec<Group>, matching: Matching) -> Placed {
    let Matching {
        from_inner,
        frame_pointers,
    } = matching;
    // What follows the outermost call's start is no call.
    while groups.last().is_some_and(|group| group.frames.is_empty()) {
        groups.pop();
    }
    let mut unmatched = false;
    let mut at: Vec<(usize, Vec<u32>)> = Vec::with_capacity(groups.len());
    let mut runs = Vec::new();
    for (i, frame) in native.iter().enumerate() {
        if frame.eval && !(i > 0 && native[i - 1].eval) {
            runs.push(i);
        }
    }
    let by_entries = groups.iter().any(|group| group.entry.is_some())
        && native.iter().skip(user).any(|frame| frame.end.is_some());
    if by_entries {
        // Where the group before went, which the next is outward of.
        let mut outward = user;
        for group in groups {
            let holds = |entry: u64| {
                native
                    .iter()
                    .enumerate()
                    .skip(user)
                    .find(|(_, frame)| frame.end.is_some_and(|end| end > entry))
            };
            let position = match group.entry {
                Some(entry) => match holds(entry) {
                    Some((i, frame)) if i == user && !frame.eval && frame_pointers => i + 1,
                    Some((i, _)) => i,
                    None => native.len(),
                },
                None => match runs.iter().find(|&&run| run >= outward) {
                    Some(&run) => run,
                    None => {
                        unmatched |= !group.frames.is_empty();
                        native.len()
                    }
                },
            };
            outward = outward.max(position + 1);
            at.push((position, group.frames));
        }
    } else {
        let shift = if from_inner {
            0
        } else {
            runs.len() as isize - groups.len() as isize
        };
        let lost = (user + 1).min(runs.first().copied().unwrap_or(native.len()));
        for (k, group) in groups.into_iter().enumerate() {
            let run = usize::try_from(k as isize + shift)
                .ok()
                .and_then(|run| runs.get(run));
            let position = match run {
                Some(&position) => position,
                None => {
                    unmatched |= !group.frames.is_empty();
                    if from_inner { native.len() } else { lost }
                }
            };
            at.push((position.min(native.len()), group.frames));
        }
    }
    at.sort_by_key(|(position, _)| *position);
    let frames: usize = at.iter().map(|(_, frames)| frames.len()).sum();
    let mut merged = Vec::with_capacity(native.len() + frames);
    let mut at = at.into_iter().peekable();
    for (i, frame) in native.iter().enumerate() {
        while let Some((_, frames)) = at.next_if(|(position, _)| *position == i) {
            merged.extend(frames);
        }
        merged.push(frame.id);
    }
    merged.extend(at.flat_map(|(_, frames)| frames));
    Placed {
        stack: merged,
        unmatched,
    }
}

/// Puts the frames of a runtime that keeps them on the native stack into
/// it, leaf first. `walked` has them by their frame pointer, which is
/// where the native frame that ran each ends, less 16. Each takes the
/// place of that native frame where it runs the program's frames, and
/// else goes just above it: a function that sets up no frame keeps its
/// caller's frame pointer, so that the walk of frame pointers lost the
/// caller, whose frame it is. `awaiting` are the functions that waited
/// for the outermost of those frames, nearest first, and go just above it,
/// as its callers.
fn place_native(native: &[Native], walked: &HashMap<u64, u32>, awaiting: &[u32]) -> Vec<u32> {
    let mut merged = Vec::with_capacity(native.len() + 1 + awaiting.len());
    let mut above_outermost = None;
    for frame in native {
        let found = frame.end.and_then(|end| walked.get(&end.wrapping_sub(16)));
        match found {
            Some(&walked) if frame.eval => merged.push(walked),
            Some(&walked) => merged.extend([frame.id, walked]),
            None => {
                merged.push(frame.id);
                continue;
            }
        }
        above_outermost = Some(merged.len());
    }
    if let Some(at) = above_outermost {
        merged.splice(at..at, awaiting.iter().copied());
    }
    merged
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stack that kept its outer end, with ends from unwind tables.
    const WHOLE: Matching = Matching {
        from_inner: false,
        frame_pointers: false,
    };

    #[test]
    fn puts_interpreter_frames_above_the_calls_into_the_interpreter() {
        // Native frames 0..10, interpreter frames 100 and up.
        let (leaf, c1, c2, eval0, c3, eval1, main) = (0, 1, 2, 3, 4, 5, 6);
        let frames = |ids: &[(u32, bool)]| -> Vec<Native> {
            let native = |&(id, eval): &(u32, bool)| Native {
                id,
                eval,
                end: None,
            };
            ids.iter().map(native).collect()
        };
        let groups = || {
            vec![
                Group {
                    frames: vec![100],
                    entry: None,
                },
                Group {
                    frames: vec![101, 102],
                    entry: None,
                },
                Group::default(),
            ]
        };
        // Every call shows, the leaf in the eval loop.
        let whole = frames(&[(eval0, true), (c3, false), (eval1, true), (main, false)]);
        assert_eq!(
            place(&whole, 0, groups(), WHOLE),
            Placed {
                stack: vec![100, eval0, c3, 101, 102, eval1, main],
                unmatched: false
            }
        );
        // The leaf set up no frame, so its caller, the inner eval loop,
        // does not show.
        let lost = frames(&[
            (leaf, false),
            (c1, false),
            (c2, false),
            (eval1, true),
            (main, false),
        ]);
        assert_eq!(
            place(&lost, 0, groups(), WHOLE),
            Placed {
                stack: vec![leaf, 100, c1, c2, 101, 102, eval1, main],
                unmatched: true
            }
        );
        // Under kernel frames.
        let kernel = frames(&[
            (7, false),
            (8, false),
            (leaf, false),
            (c1, false),
            (eval1, true),
            (main, false),
        ]);
        assert_eq!(
            place(&kernel, 2, groups(), WHOLE).stack,
            [7, 8, leaf, 100, c1, 101, 102, eval1, main]
        );
        // A walk cut short, or a native stack that lost its outer end.
        let cut = vec![
            Group {
                frames: vec![100],
                entry: None,
            },
            Group {
                frames: vec![101],
                entry: None,
            },
            Group {
                frames: vec![102],
                entry: None,
            },
        ];
        assert_eq!(
            place(
                &whole,
                0,
                cut,
                Matching {
                    from_inner: true,
                    ..WHOLE
                }
            ),
            Placed {
                stack: vec![100, eval0, c3, 101, eval1, main, 102],
                unmatched: true
            }
        );
        let truncated = frames(&[(eval0, true), (c1, false), (c2, false)]);
        assert_eq!(
            place(
                &truncated,
                0,
                groups(),
                Matching {
                    from_inner: true,
                    ..WHOLE
                }
            ),
            Placed {
                stack: vec![100, eval0, c1, c2, 101, 102],
                unmatched: true
            }
        );
        // An inner call that has run none of its frames yet.
        let empty = vec![
            Group::default(),
            Group {
                frames: vec![101],
                entry: None,
            },
            Group::default(),
        ];
        assert_eq!(
            place(&whole, 0, empty, WHOLE),
            Placed {
                stack: vec![eval0, c3, 101, eval1, main],
                unmatched: false
            }
        );
    }

    #[test]
    fn puts_frames_on_the_native_stack_in_place_of_the_code_that_ran_them() {
        // Native frames 0..10, each ending 0x100 apart, the runtime's
        // frames 100 and up.
        let frame = |id: u32, eval: bool| Native {
            id,
            eval,
            end: Some(0x1000 + 0x100 * u64::from(id)),
        };
        let at = |id: u32| 0x1000 + 0x100 * u64::from(id) - 16;
        let (jit, builtin, native, outer_jit, main) = (0, 1, 2, 3, 4);
        let stack = [
            frame(jit, true),
            frame(builtin, false),
            frame(native, false),
            frame(outer_jit, true),
            Native {
                id: main,
                eval: false,
                end: None,
            },
        ];
        // The builtin set up no frame, so the frame at its frame pointer is
        // its caller's, which the walk lost.
        let walked = HashMap::from([(at(jit), 100), (at(builtin), 101), (at(outer_jit), 102)]);
        assert_eq!(
            place_native(&stack, &walked, &[]),
            vec![100, builtin, 101, native, 102, main]
        );
        assert_eq!(
            place_native(&stack, &HashMap::new(), &[]),
            vec![jit, builtin, native, outer_jit, main]
        );
        // The functions that waited for the outermost frame of the program
        // are its callers, inside the native code that resumed it.
        assert_eq!(
            place_native(&stack, &walked, &[200, 201]),
            vec![100, builtin, 101, native, 102, 200, 201, main]
        );
        assert_eq!(
            place_native(&stack, &HashMap::new(), &[200]),
            vec![jit, builtin, native, outer_jit, main]
        );
    }

    #[test]
    fn puts_interpreter_frames_where_their_calls_started() {
        let native = |id, eval, end| Native { id, eval, end };
        let group = |frames: &[u32], entry| Group {
            frames: frames.to_vec(),
            entry: Some(entry),
        };
        // Each call started in its eval loop's frame.
        let whole = [
            native(0, false, Some(0x1000)),
            native(1, true, Some(0x1100)),
            native(2, false, Some(0x1200)),
            native(3, true, Some(0x1300)),
            native(4, false, None),
        ];
        let groups = vec![
            group(&[100], 0x10f0),
            group(&[101, 102], 0x12f0),
            Group::default(),
        ];
        assert_eq!(
            place(
                &whole,
                0,
                groups,
                Matching {
                    frame_pointers: true,
                    ..WHOLE
                }
            ),
            Placed {
                stack: vec![0, 100, 1, 2, 101, 102, 3, 4],
                unmatched: false
            }
        );
        // The eval loop inlined into the function that called it, as 3.14
        // has it in gen_iternext: the call started in that one's frame.
        let (op, gen_iternext, sum, call, main) = (0, 1, 2, 3, 4);
        let inlined = [
            native(op, true, Some(0x1000)),
            native(gen_iternext, false, Some(0x1100)),
            native(sum, false, Some(0x1200)),
            native(call, true, Some(0x1300)),
            native(main, false, None),
        ];
        let groups = vec![
            group(&[100, 101], 0x10f0),
            group(&[102], 0x12f0),
            Group::default(),
        ];
        assert_eq!(
            place(&inlined, 0, groups, WHOLE),
            Placed {
                stack: vec![op, 100, 101, gen_iternext, sum, 102, call, main],
                unmatched: false
            }
        );
        // Python called qsort, which called Python. The leaf set up no
        // frame, so the inner eval loop's frame is lost, and code without
        // frame pointers ended the walk before the outer one.
        let (leaf, msort, qsort, ffi) = (0, 1, 2, 3);
        let lost = [
            native(leaf, false, Some(0x1000)),
            native(msort, false, Some(0x1080)),
            native(qsort, false, Some(0x1100)),
            native(ffi, false, None),
        ];
        let groups = vec![
            group(&[100], 0x0ff0),
            group(&[101, 102], 0x2000),
            Group::default(),
        ];
        assert_eq!(
            place(
                &lost,
                0,
                groups,
                Matching {
                    frame_pointers: true,
                    ..WHOLE
                }
            ),
            Placed {
                stack: vec![leaf, 100, msort, qsort, ffi, 101, 102],
                unmatched: false
            }
        );
        // The walk stopped before the outer call's start: it goes above the
        // next eval loop's frames out, not past the stack's end.
        let (eval0, qsort, eval1, start) = (0, 1, 2, 3);
        let cut = [
            native(eval0, true, Some(0x1000)),
            native(qsort, false, Some(0x1100)),
            native(eval1, true, Some(0x1200)),
            native(start, false, None),
        ];
        let groups = vec![
            group(&[100], 0x0ff0),
            Group {
                frames: vec![101, 102],
                entry: None,
            },
        ];
        assert_eq!(
            place(
                &cut,
                0,
                groups,
                Matching {
                    from_inner: true,
                    frame_pointers: true
                }
            ),
            Placed {
                stack: vec![100, eval0, qsort, 101, 102, eval1, start],
                unmatched: false
            }
        );
    }
}
