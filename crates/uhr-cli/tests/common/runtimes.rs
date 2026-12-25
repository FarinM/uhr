//! The runtimes whose frames uhr reads, as the tests find them on this
//! host, each `None`, having skipped, where the host has none uhr reads,
//! and what a recording of their test programs must show on every platform.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

use super::require::{or_skip, program};
use super::{find, functions, share};

/// What `program` prints when run with `args`.
fn says(program: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    Some(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// The CPython of `version`, as "3.12".
pub fn python(version: &str) -> Option<PathBuf> {
    program(&format!("python{version}"), &format!("Python {version}"))
}

/// Each CPython whose frames uhr reads, by the name of its command.
pub fn pythons() -> Vec<(&'static str, PathBuf)> {
    let pythons: Vec<_> = [
        "python3.11",
        "python3.12",
        "python3.13",
        "python3.14",
        "python3.15",
    ]
    .into_iter()
    .filter_map(|name| Some((name, find(name)?)))
    .collect();
    or_skip(
        (!pythons.is_empty()).then_some(pythons),
        "Python 3.11 or later",
    )
    .unwrap_or_default()
}

/// A CPython, 3.12 where there is one.
pub fn any_python() -> Option<PathBuf> {
    or_skip(find("python3.12").or_else(|| find("python3")), "Python")
}

/// A Python 3.13 with a shared library to embed, as uv's builds have: where
/// its headers are, the library's directory and its version.
pub fn shared_python() -> Option<(String, String, String)> {
    let shared = find("python3.13").and_then(|python| {
        let config = |name: &str| {
            let query = format!("import sysconfig; print(sysconfig.get_config_var({name:?}))");
            says(&python, &["-c", &query]).unwrap()
        };
        let (include, libdir, version) =
            (config("INCLUDEPY"), config("LIBDIR"), config("LDVERSION"));
        let library = Path::new(&libdir).join(format!("libpython{version}.so"));
        library.exists().then_some((include, libdir, version))
    });
    or_skip(shared, "Python 3.13 with a shared library")
}

/// The major version of the V8 `node` runs.
fn v8_major(node: &Path) -> Option<u32> {
    let version = says(node, &["-p", "process.versions.v8"])?;
    version.split('.').next()?.parse().ok()
}

/// A `node` whose V8 uhr reads the frames of.
pub fn node() -> Option<PathBuf> {
    let reads = |node: &PathBuf| v8_major(node).is_some_and(|v8| (11..=13).contains(&v8));
    or_skip(find("node").filter(reads), "Node 20 to 24")
}

/// A `ruby` whose frames uhr reads.
pub fn ruby() -> Option<PathBuf> {
    let reads = |ruby: &PathBuf| {
        says(ruby, &["-e", "print RUBY_VERSION"]).is_some_and(|version| version.starts_with("3.2."))
    };
    or_skip(find("ruby").filter(reads), "Ruby 3.2")
}

/// A `php` whose frames uhr reads.
pub fn php() -> Option<PathBuf> {
    let reads = |php: &PathBuf| {
        says(php, &["-r", "echo PHP_VERSION;"]).is_some_and(|version| version.starts_with("8.3."))
    };
    or_skip(find("php").filter(reads), "PHP 8.3")
}

pub fn bun() -> Option<PathBuf> {
    program("bun", "Bun")
}

/// A `bun` whose promises keep the function that waits for each, as those
/// of 1.4 and later do.
pub fn bun_whose_promises_say_who_waits() -> Option<PathBuf> {
    let bun = bun()?;
    let version = says(&bun, &["--version"])?;
    let mut parts = version.split('.').map(|part| part.parse().unwrap_or(0));
    let keeps = (parts.next()?, parts.next()?) >= (1u32, 4u32);
    or_skip(
        keeps.then_some(bun),
        &format!("Bun 1.4 or later, not {version}"),
    )
}

/// The row of the function `name` of `runtime`, read from its frames or
/// named in a perf map, which are one function.
pub fn runtime_function<'a>(rows: &'a [Value], runtime: &str, name: &str) -> &'a Value {
    let module = format!("[{runtime}]");
    let of_runtime = || rows.iter().filter(|r| r["module"] == module.as_str());
    of_runtime()
        .find(|r| r["function"] == name)
        .unwrap_or_else(|| {
            let functions: Vec<&Value> = of_runtime().map(|r| &r["function"]).collect();
            panic!("no {runtime} function {name} among {functions:?}")
        })
}

/// That `program` of `runtime` split its time as jit.py does: hot() does
/// four times the work of warm().
pub fn splits_hot_and_warm(rows: &[Value], runtime: &str, program: &str) {
    let hot = runtime_function(rows, runtime, "hot");
    let file = hot["file"].as_str().unwrap();
    assert!(file.ends_with(&format!("test-programs/{program}")), "{hot}");
    let (hot, warm) = (
        share(hot, "self_share"),
        share(runtime_function(rows, runtime, "warm"), "self_share"),
    );
    let split = hot / (hot + warm);
    assert!(hot + warm > 0.7, "hot {hot}, warm {warm}");
    assert!((0.7..0.9).contains(&split), "hot gets {split} of the two");
}

/// Whether a node of a call-paths tree, or one under it, is one `wanted`.
pub fn has(nodes: &Value, wanted: &dyn Fn(&Value) -> bool) -> bool {
    let nodes = nodes.as_array().unwrap();
    nodes
        .iter()
        .any(|node| wanted(node) || has(&node["children"], wanted))
}

/// Whether a node of a call-paths tree, or one under it, is the Python
/// function `name`.
pub fn has_python(nodes: &Value, name: &str) -> bool {
    has(nodes, &|node| {
        node["origin"] == "interpreted" && node["function"] == name
    })
}

/// That the functions of await.js that waited for inner() have the time it
/// worked for, once resumed, with none of them on the stack.
pub fn has_the_functions_that_waited(recording: &str, runtime: &str) {
    let rows = functions(recording);
    let total = |name: &str| share(runtime_function(&rows, runtime, name), "total_share");
    let work = total("work");
    assert!(work > 0.5, "{work}");
    for name in ["inner", "middle", "outer", "main"] {
        assert!(
            total(name) >= work - 0.05,
            "{name}: {} of {work}",
            total(name)
        );
    }
}
