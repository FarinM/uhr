//! PHP, built without thread safety as its command line is, whose frames
//! are a list from `executor_globals.current_execute_data`, each frame with
//! the one that called it.
//!
//! The offsets are those of PHP 8.3's headers, which it does not publish.

use samply_symbols::object::Architecture;

use super::process::{
    Binary, binaries, bytes_at, file_name, identity_of, missing, string_bytes, u32_at, u64_at,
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

/// What `zend_function` starts with, its type: C, PHP, or `eval`.
const INTERNAL_FUNCTION: u64 = 1;
const USER_FUNCTION: u8 = 2;
const EVAL_CODE: u8 = 4;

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
        let kind = bytes_at(memory, "a PHP function", function, 1)?[0];
        if kind != USER_FUNCTION && kind != EVAL_CODE {
            return Err(Error::Torn(format!("no PHP function at {function:#x}")));
        }
        let field = |offset: u64| u64_at(memory, "a PHP function", function.wrapping_add(offset));
        let name = match field(FUNCTION_NAME)? {
            // A file's own code.
            0 => "{main}".to_owned(),
            name => self.string(memory, name)?,
        };
        let name = match field(FUNCTION_SCOPE)? {
            0 => name,
            class => match u64_at(memory, "a PHP class", class.wrapping_add(CLASS_NAME))? {
                0 => name,
                class_name => format!("{}::{name}", self.string(memory, class_name)?),
            },
        };
        let file = match field(FUNCTION_FILE)? {
            0 => String::new(),
            file => self.string(memory, file)?,
        };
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
        if ops > 0 && ops <= MAX_OPS {
            let opcodes = field(FUNCTION_OPCODES)?;
            if opcodes != 0 {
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
        }
        Ok(Code {
            name,
            file,
            first_line,
            first_column: None,
            lines,
        })
    }

    fn identity(&self, memory: &dyn Memory, function: u64) -> Result<Option<u64>, Error> {
        let kind = bytes_at(memory, "a PHP function", function, 1)?[0];
        if kind != USER_FUNCTION && kind != EVAL_CODE {
            return Err(Error::Torn(format!("no PHP function at {function:#x}")));
        }
        let field = |offset: u64| u64_at(memory, "a PHP function", function.wrapping_add(offset));
        let int = |offset: u64| u32_at(memory, "a PHP function", function.wrapping_add(offset));
        Ok(Some(identity_of((
            kind,
            field(FUNCTION_NAME)?,
            field(FUNCTION_SCOPE)?,
            field(FUNCTION_OPCODES)?,
            int(FUNCTION_OPS)?,
            field(FUNCTION_FILE)?,
            int(FUNCTION_FIRST_LINE)?,
        ))))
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

    #[test]
    fn reads_php_code_with_null_guards_and_distinguishes_reused_functions() {
        let mut buf = vec![0u8; 0x1000];
        let write_u64 = |buf: &mut [u8], at: usize, v: u64| {
            buf[at..at + 8].copy_from_slice(&v.to_ne_bytes());
        };
        let write_u32 = |buf: &mut [u8], at: usize, v: u32| {
            buf[at..at + 4].copy_from_slice(&v.to_ne_bytes());
        };
        let write_zend_str = |buf: &mut [u8], at: usize, s: &str| {
            write_u64(buf, at + STRING_LENGTH as usize, s.len() as u64);
            let start = at + STRING_CHARS as usize;
            buf[start..start + s.len()].copy_from_slice(s.as_bytes());
        };

        let engine = ZendEngine {
            found: Found {
                runtime: "php",
                version: "8.3.6".into(),
                walk: Walk {
                    frames: Frames::Memory {
                        thread: Thread::Global {
                            state: 0,
                            frame: vec![],
                        },
                        step: Step::Pointer(FRAME_PREVIOUS),
                    },
                    copy: Copy {
                        from: 0,
                        bytes: FRAME_COPY,
                        reads: Vec::new(),
                    },
                    frame_pointers: false,
                    awaits: None,
                },
                eval_loop: Vec::new(),
            },
        };

        // Eval function with null filename and zero opcodes.
        let func = 0x100usize;
        buf[func] = EVAL_CODE;
        write_zend_str(&mut buf, 0x300, "dynamic");
        write_u64(&mut buf, func + FUNCTION_NAME as usize, 0x300);
        write_u32(&mut buf, func + FUNCTION_FIRST_LINE as usize, 7);
        let mem = Bytes(buf.clone());
        let code = engine.code(&mem, func as u64).unwrap();
        assert_eq!(code.name, "dynamic");
        assert_eq!(code.file, "");
        assert_eq!(code.first_line, 7);
        assert!(code.lines.is_empty());
        let first_id = engine.identity(&mem, func as u64).unwrap().unwrap();

        // Reuse the same op_array address for a user function with opcodes.
        buf[func] = USER_FUNCTION;
        write_zend_str(&mut buf, 0x400, "work");
        write_zend_str(&mut buf, 0x500, "app.php");
        write_u64(&mut buf, func + FUNCTION_NAME as usize, 0x400);
        write_u64(&mut buf, func + FUNCTION_FILE as usize, 0x500);
        write_u32(&mut buf, func + FUNCTION_FIRST_LINE as usize, 12);
        write_u32(&mut buf, func + FUNCTION_OPS as usize, 1);
        write_u64(&mut buf, func + FUNCTION_OPCODES as usize, 0x600);
        write_u32(&mut buf, 0x600 + OP_LINE, 15);
        let mem = Bytes(buf.clone());
        let code = engine.code(&mem, func as u64).unwrap();
        assert_eq!(code.name, "work");
        assert_eq!(code.file, "app.php");
        assert_eq!(code.lines, vec![(0x600..0x600 + OP_SIZE, 15)]);
        let second_id = engine.identity(&mem, func as u64).unwrap().unwrap();
        assert_ne!(first_id, second_id);

        // Freed / overwritten memory with non-function type byte is rejected.
        buf[func] = 0;
        let mem = Bytes(buf);
        assert!(matches!(
            engine.identity(&mem, func as u64),
            Err(Error::Torn(_))
        ));
        assert!(matches!(
            engine.code(&mem, func as u64),
            Err(Error::Torn(_))
        ));
    }
}
