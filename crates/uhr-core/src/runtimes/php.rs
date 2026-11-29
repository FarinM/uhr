//! PHP, built without thread safety as its command line is, whose frames
//! are a list from `executor_globals.current_execute_data`, each frame with
//! the one that called it.
//!
//! The offsets are those of PHP 8.3's headers, which it does not publish.

use samply_symbols::object::Architecture;

use super::process::{
    Binary, binaries, bytes_at, file_name, missing, string_bytes, u32_at, u64_at,
};
use super::text;
use super::{
    Code, Copy, Error, Found, Frames, Interpreter, Memory, Process, Read, Record, Runtime, Step,
    Thread, Walk, WalkedFrame,
};

pub(super) struct Php;

impl Runtime for Php {
    fn name(&self) -> &'static str {
        "php"
    }

    /// `php8.3`, `php`, or a `libphp.so` another program embeds it with.
    fn is_binary(&self, file: &str) -> bool {
        file == "php" || file.starts_with("php8") || file.starts_with("libphp")
    }

    fn interpreter(&self, process: &dyn Process) -> Result<Option<Box<dyn Interpreter>>, Error> {
        find(self, process)
    }
}

/// The most instructions read of one function.
const MAX_OPS: u64 = 1 << 20;

/// In `zend_executor_globals`, the innermost frame.
const GLOBALS_FRAME: u32 = 488;

/// In `zend_execute_data`: the next instruction, the function, the call's
/// flags, in its `This`, and the frame that called it.
const FRAME_OPLINE: usize = 0;
const FRAME_FUNCTION: u32 = 24;
const FRAME_CALL_INFO: usize = 40;
const FRAME_PREVIOUS: u32 = 48;
const FRAME_COPY: u32 = 56;

/// The call's flag of a frame native code called into.
const CALL_TOP: u32 = 1 << 17;

/// What `zend_function` starts with, its type, of which a function of C.
const INTERNAL_FUNCTION: u64 = 1;

/// In `zend_op_array`, and `zend_class_entry`'s name.
const FUNCTION_NAME: u64 = 8;
const FUNCTION_SCOPE: u64 = 16;
const FUNCTION_OPS: u64 = 76;
const FUNCTION_OPCODES: u64 = 80;
const FUNCTION_FILE: u64 = 144;
const FUNCTION_FIRST_LINE: u64 = 152;
const CLASS_NAME: u64 = 8;

/// `zend_op`, which keeps its line 24 bytes in.
const OP_SIZE: u64 = 32;
const OP_LINE: usize = 24;

/// In `zend_string`.
const STRING_LENGTH: u64 = 16;
const STRING_CHARS: u64 = 24;

struct ZendEngine {
    found: Found,
}

fn find(php: &dyn Runtime, process: &dyn Process) -> Result<Option<Box<dyn Interpreter>>, Error> {
    let files = binaries(php, process, |_| false);
    for mapping in &files {
        let binary = Binary::read(process, mapping)?;
        let symbols = binary
            .symbols(|name| matches!(name, "executor_globals" | "execute_ex" | "php_version_id"))?;
        let Some(globals) = symbols.get("executor_globals") else {
            continue;
        };
        let architecture = binary.architecture()?;
        let version = symbols
            .get("php_version_id")
            .and_then(|id| version(process.memory(), architecture, id.start))
            .or_else(|| named_version(file_name(mapping)).map(str::to_owned))
            .ok_or_else(|| {
                Error::Unreadable(format!(
                    "uhr can't tell which version of PHP {} is",
                    mapping.path
                ))
            })?;
        if !version.starts_with("8.3") {
            return Err(Error::Unsupported {
                runtime: php.name(),
                build: version,
            });
        }
        let walk = Walk {
            frames: Frames::Memory {
                thread: Thread::Global {
                    state: globals.start,
                    frame: vec![GLOBALS_FRAME],
                },
                step: Step::Pointer(FRAME_PREVIOUS),
            },
            copy: Copy {
                from: 0,
                bytes: FRAME_COPY,
                // The function's type, in its first byte.
                reads: vec![Read {
                    word: FRAME_FUNCTION,
                    offset: 0,
                }],
            },
            frame_pointers: false,
            awaits: None,
        };
        return Ok(Some(Box::new(ZendEngine {
            found: Found {
                runtime: php.name(),
                version,
                walk,
                eval_loop: symbols.get("execute_ex").cloned().into_iter().collect(),
            },
        })));
    }
    missing(php, &files, "executor_globals")
}

/// The version a file of PHP has in its name, as `8.3` in `php8.3`: all
/// that says it where the code of `php_version_id` is not as uhr reads it.
fn named_version(file: &str) -> Option<&str> {
    let version = file.strip_prefix("php")?;
    version
        .starts_with(|c: char| c.is_ascii_digit())
        .then_some(version)
}

/// The version `php_version_id` returns, from its code, which only returns
/// the id, as in 80306 for 8.3.6. PHP keeps the number nowhere else.
fn version(memory: &dyn Memory, architecture: Architecture, function: u64) -> Option<String> {
    let code = bytes_at(memory, "php_version_id", function, 24).ok()?;
    let id = match architecture {
        // An optional `endbr64`, then `mov eax, <id>` and `ret`, in a frame
        // of its own where built without optimization: after `push rbp`
        // and `mov rbp, rsp`, and with `pop rbp` before the `ret`.
        Architecture::X86_64 => {
            let code = code
                .strip_prefix(&[0xf3, 0x0f, 0x1e, 0xfa])
                .unwrap_or(&code);
            let code = code.strip_prefix(&[0x55, 0x48, 0x89, 0xe5]).unwrap_or(code);
            let (id, rest) = code.strip_prefix(&[0xb8])?.split_first_chunk()?;
            let rest = rest.strip_prefix(&[0x5d]).unwrap_or(rest);
            (rest.first() == Some(&0xc3)).then_some(u32::from_le_bytes(*id))?
        }
        // An optional `bti c`, then `mov w0, <low half>`, `movk w0,
        // <high half>, lsl 16` for an id of more than 16 bits, and `ret`.
        // Where even a function that calls none signs its return address,
        // `paciasp` or `pacibsp` comes first, and it returns with `autiasp`
        // or `autibsp` and `ret`, or with `retaa` or `retab`.
        Architecture::Aarch64 => {
            let mut words = code
                .as_chunks()
                .0
                .iter()
                .map(|&word| u32::from_le_bytes(word))
                .peekable();
            words.next_if(|word| matches!(word, 0xd503_245f | 0xd503_233f | 0xd503_237f));
            let half = |word: u32, to_w0: u32| {
                (word & 0xffe0_001f == to_w0).then_some((word >> 5) & 0xffff)
            };
            let low = half(words.next()?, 0x5280_0000)?;
            let high = words.next_if(|&word| half(word, 0x72a0_0000).is_some());
            let high = high.and_then(|word| half(word, 0x72a0_0000)).unwrap_or(0);
            words.next_if(|word| matches!(word, 0xd503_23bf | 0xd503_23ff));
            let returns = matches!(words.next()?, 0xd65f_03c0 | 0xd65f_0bff | 0xd65f_0fff);
            returns.then_some(high << 16 | low)?
        }
        _ => return None,
    };
    Some(format!("{}.{}.{}", id / 10000, id / 100 % 100, id % 100))
}

impl ZendEngine {
    fn string(&self, memory: &dyn Memory, string: u64) -> Result<String, Error> {
        let length = u64_at(
            memory,
            "a PHP string's length",
            string.wrapping_add(STRING_LENGTH),
        )?;
        let bytes = string_bytes(
            memory,
            "a PHP string",
            string.wrapping_add(STRING_CHARS),
            length,
        )?;
        Ok(text::utf8(&bytes))
    }
}

impl Interpreter for ZendEngine {
    fn found(&self) -> &Found {
        &self.found
    }

    fn saves_instruction_on_calls(&self) -> bool {
        true
    }

    fn frame(&self, record: &Record) -> WalkedFrame {
        let (opline, function) = (
            record.word(FRAME_OPLINE),
            record.word(FRAME_FUNCTION as usize),
        );
        let call_info = record.word(FRAME_CALL_INFO) as u32;
        let kind = record.word(FRAME_COPY as usize) & 0xff;
        // A function of C runs as the native code it is.
        if function == 0 || kind == INTERNAL_FUNCTION {
            return WalkedFrame::Native;
        }
        WalkedFrame::Code {
            code: function,
            instruction: opline,
            entered: call_info & CALL_TOP != 0,
        }
    }

    fn code(&self, memory: &dyn Memory, function: u64) -> Result<Code, Error> {
        let field = |offset: u64| u64_at(memory, "a PHP function", function.wrapping_add(offset));
        let name = match field(FUNCTION_NAME)? {
            // A file's own code.
            0 => "{main}".to_owned(),
            name => self.string(memory, name)?,
        };
        let name = match field(FUNCTION_SCOPE)? {
            0 => name,
            class => {
                let class = u64_at(memory, "a PHP class", class.wrapping_add(CLASS_NAME))?;
                format!("{}::{name}", self.string(memory, class)?)
            }
        };
        let file = self.string(memory, field(FUNCTION_FILE)?)?;
        let first_line = u32_at(
            memory,
            "a PHP function",
            function.wrapping_add(FUNCTION_FIRST_LINE),
        )?;
        let ops = u64::from(u32_at(
            memory,
            "a PHP function",
            function.wrapping_add(FUNCTION_OPS),
        )?);
        let mut lines = Vec::new();
        if ops <= MAX_OPS {
            let opcodes = field(FUNCTION_OPCODES)?;
            let code = bytes_at(
                memory,
                "a PHP function's code",
                opcodes,
                (ops * OP_SIZE) as usize,
            )?;
            let ops = code.as_chunks::<{ OP_SIZE as usize }>().0;
            for (i, op) in ops.iter().enumerate() {
                let line = u32::from_ne_bytes(op[OP_LINE..OP_LINE + 4].try_into().unwrap());
                let at = opcodes.wrapping_add(OP_SIZE * i as u64);
                lines.push((at..at.wrapping_add(OP_SIZE), line));
            }
        }
        Ok(Code {
            name,
            file,
            first_line,
            first_column: None,
            lines,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

    struct Bytes(Vec<u8>);

    impl Memory for Bytes {
        fn read(&self, address: u64, into: &mut [u8]) -> io::Result<()> {
            let bytes = self.0.get(address as usize..address as usize + into.len());
            into.copy_from_slice(bytes.ok_or(io::ErrorKind::InvalidInput)?);
            Ok(())
        }
    }

    #[test]
    fn reads_the_version_its_function_returns() {
        let padded = |code: &[u8]| {
            let mut code = code.to_vec();
            code.resize(24, 0x90);
            Bytes(code)
        };
        let x86 = |code: &[u8]| version(&padded(code), Architecture::X86_64, 0);
        let with_branch_target = [0xf3, 0x0f, 0x1e, 0xfa, 0xb8, 0xb2, 0x39, 0x01, 0x00, 0xc3];
        assert_eq!(x86(&with_branch_target).as_deref(), Some("8.3.6"));
        let in_a_frame = [
            0x55, 0x48, 0x89, 0xe5, 0xb8, 0xb2, 0x39, 0x01, 0x00, 0x5d, 0xc3,
        ];
        assert_eq!(x86(&in_a_frame).as_deref(), Some("8.3.6"));
        // Code that does more than return a number.
        assert_eq!(x86(&[0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10]), None);

        let arm = |words: &[u32]| {
            let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            version(&padded(&code), Architecture::Aarch64, 0)
        };
        let (low, high, ret) = (0x5287_3640, 0x72a0_0020, 0xd65f_03c0);
        assert_eq!(arm(&[low, high, ret]).as_deref(), Some("8.3.6"));
        assert_eq!(
            arm(&[0xd503_245f, low, high, ret]).as_deref(),
            Some("8.3.6")
        );
        // Each way a function that signs its return address returns.
        let (sign, check, ret_checked) = (0xd503_233f, 0xd503_23bf, 0xd65f_0bff);
        assert_eq!(
            arm(&[sign, low, high, check, ret]).as_deref(),
            Some("8.3.6")
        );
        assert_eq!(
            arm(&[sign, low, high, ret_checked]).as_deref(),
            Some("8.3.6")
        );
        // The low half alone is 14770.
        assert_eq!(arm(&[low, ret]).as_deref(), Some("1.47.70"));
        assert_eq!(arm(&[low, high, 0x9100_0000]), None);
        // The same bytes are no such code for another kind of machine.
        let riscv = version(&padded(&with_branch_target), Architecture::Riscv64, 0);
        assert_eq!(riscv, None);
    }

    #[test]
    fn takes_the_version_a_file_is_named_with() {
        assert_eq!(named_version("php8.3"), Some("8.3"));
        assert_eq!(named_version("php"), None);
        assert_eq!(named_version("php-cgi"), None);
        assert_eq!(named_version("libphp8.3.so"), None);
    }
}
