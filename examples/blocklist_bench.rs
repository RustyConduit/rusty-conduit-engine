//! Dependency-free benchmark for subscribed blocklists: parse and build time, table size, and
//! `BlocklistPolicy::blocked_by`.
//!
//! Run with: `cargo run --release --example blocklist_bench --locked -- <file>...`
//!
//! Each file is one list. Without files it generates 4 lists of 100,000 names each.

use std::fmt::Write as _;
use std::hint::black_box;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Instant;

use rusty_conduit_engine::blocklist::{BlocklistPolicy, Blocklists};

const GENERATED_LISTS: usize = 4;
const GENERATED_NAMES: usize = 100_000;
const LOOKUPS: usize = 1_000_000;
const LCG_SEED: u64 = 42;

struct Lcg {
    state: u64,
}

impl Lcg {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next(&mut self) -> u64 {
        self.state = self
            .state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.state
    }
}

/// `(name, text)` of each generated list. Neighbouring lists share half of their names.
fn generate() -> Vec<(String, String)> {
    let mut rng = Lcg::new(LCG_SEED);
    let step = GENERATED_NAMES / 2;
    let names: Vec<String> = (0..step * (GENERATED_LISTS + 1))
        .map(|_| {
            let n = rng.next();
            format!("h{:x}.d{}.example", n >> 24, n >> 54)
        })
        .collect();
    (0..GENERATED_LISTS)
        .map(|list| {
            let mut text = String::new();
            for name in &names[list * step..][..GENERATED_NAMES] {
                let _ = writeln!(text, "{name}");
            }
            (format!("generated-{}", list + 1), text)
        })
        .collect()
}

fn read(paths: &[String]) -> Result<Vec<(String, String)>, String> {
    paths
        .iter()
        .map(|path| {
            let bytes = std::fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))?;
            Ok((path.clone(), String::from_utf8_lossy(&bytes).into_owned()))
        })
        .collect()
}

/// A name that `policy` blocks, taken from the middle of `text` on.
fn listed_host(policy: &BlocklistPolicy, text: &str) -> Option<String> {
    let middle = text.lines().count() / 2;
    text.lines()
        .skip(middle)
        .filter_map(|line| line.split_whitespace().last())
        .map(|word| word.trim_start_matches("||").trim_end_matches('^'))
        .find(|name| !policy.blocked_by(name).is_empty())
        .map(str::to_string)
}

fn run(paths: &[String]) -> Result<(), String> {
    let texts = if paths.is_empty() {
        generate()
    } else {
        read(paths)?
    };
    let names = texts.iter().map(|(name, _)| name.clone()).collect();
    let lists = Arc::new(Blocklists::new(names).map_err(|e| e.to_string())?);

    let start = Instant::now();
    let parsed = texts
        .iter()
        .enumerate()
        .map(|(list, (_, text))| (list, Some(lists.parse(text))))
        .collect();
    let parse_time = start.elapsed();
    let start = Instant::now();
    lists.update(parsed);
    let build_time = start.elapsed();

    for (list, name) in lists.names().iter().enumerate() {
        let stats = lists.stats(list);
        println!(
            "{name}: blocked={} exceptions={} skipped={}",
            stats.blocked, stats.exceptions, stats.skipped
        );
    }
    println!("unique names: {}", lists.len());
    println!("table: {:.1} MB", lists.table_bytes() as f64 / 1e6);
    println!(
        "parse: {} ms, build: {} ms",
        parse_time.as_millis(),
        build_time.as_millis()
    );

    let policy = BlocklistPolicy::all(Arc::clone(&lists));
    let listed = texts
        .iter()
        .find_map(|(_, text)| listed_host(&policy, text))
        .ok_or("no list blocks anything")?;
    let hosts = [
        format!("a.b.{listed}"),
        listed,
        "www.not-listed.example".to_string(),
        "cdn.static.assets.not-listed.example".to_string(),
    ];
    let blocked = hosts
        .iter()
        .filter(|host| !policy.blocked_by(host).is_empty())
        .count();

    let start = Instant::now();
    for host in hosts.iter().cycle().take(LOOKUPS) {
        black_box(policy.blocked_by(black_box(host)));
    }
    let elapsed = start.elapsed();
    println!(
        "lookup: {} ns mean over {LOOKUPS} calls ({blocked} of {} hosts blocked)",
        elapsed.as_nanos() / LOOKUPS as u128,
        hosts.len()
    );
    Ok(())
}

fn main() -> ExitCode {
    let paths: Vec<String> = std::env::args().skip(1).collect();
    match run(&paths) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
