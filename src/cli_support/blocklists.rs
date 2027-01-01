//! Loads the `--block-list` files into a [`Blocklists`] and re-reads a file when it changes.
//!
//! The CLIs never download lists: a cron job or a sidecar container replaces the files, often
//! by renaming a new file over the old one, sometimes in a mounted folder. So
//! [`BlocklistFiles::refresh`] compares each file's modification time and length with what it
//! saw last, instead of using a file watcher.
//!
//! At startup, [`BlocklistFiles::load_strict`] fails when any file is bad, so a mistyped path does
//! not quietly block nothing. [`BlocklistFiles::load`] starts anyway, for setups where the files
//! arrive later. Once running, a bad file never stops the proxy. It is logged once per change of
//! its state; until it is usable, its list blocks nothing, or keeps the entries of its last good
//! version.

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use crate::blocklist::{BlocklistError, Blocklists, ListStats, ParsedList};
use crate::logging::Logger;

/// How often the CLIs look for changed list files.
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(60);
/// Larger files are refused.
pub const MAX_FILE_SIZE: u64 = 128 * 1024 * 1024;

/// What tells one version of a file from the next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    modified: Option<SystemTime>,
    len: u64,
}

/// Why a file gives no list.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Problem {
    Unreadable(String),
    TooLarge,
    NoEntries,
}

impl Problem {
    fn unreadable(error: io::Error) -> Self {
        Self::Unreadable(error.to_string())
    }

    /// The problem as a message about `path`.
    fn describe(&self, path: &Path) -> String {
        let path = path.display();
        match self {
            Self::Unreadable(error) => format!("cannot read {path}: {error}"),
            Self::TooLarge => format!("{path} is larger than {} MiB", MAX_FILE_SIZE >> 20),
            Self::NoEntries => format!("{path} has no usable entries"),
        }
    }
}

/// Why [`BlocklistFiles::load_strict`] refused to start.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BlocklistLoadError {
    #[error(transparent)]
    Lists(#[from] BlocklistError),
    /// One message per file that is missing, unreadable, not a regular file, too large, or
    /// without a usable entry.
    #[error("{}", .0.join("; "))]
    Files(Vec<String>),
}

/// How a file was found at the last look; `stamp` is `None` when it was not there.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    stamp: Option<Stamp>,
    problem: Option<Problem>,
}

#[derive(Debug, Clone, Default)]
struct FileState {
    seen: Option<Seen>,
    /// Whether the list holds entries of this file.
    loaded: bool,
}

/// The list files of one CLI and the [`Blocklists`] they fill, one list per file.
///
/// A list is named after its file (`multi.txt`); files that share a name are numbered
/// (`multi.txt (2)`).
pub struct BlocklistFiles {
    lists: Arc<Blocklists>,
    paths: Vec<PathBuf>,
    /// One per path. Held during a whole refresh, so refreshes run one at a time.
    states: Mutex<Vec<FileState>>,
}

impl fmt::Debug for BlocklistFiles {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlocklistFiles")
            .field("paths", &self.paths)
            .finish_non_exhaustive()
    }
}

impl BlocklistFiles {
    fn empty(paths: &[PathBuf]) -> Result<Self, BlocklistError> {
        Ok(Self {
            lists: Arc::new(Blocklists::new(list_names(paths))?),
            paths: paths.to_vec(),
            states: Mutex::new(vec![FileState::default(); paths.len()]),
        })
    }

    /// Read every file. Problems with single files are logged, not returned. Blocking.
    ///
    /// This fails open: a list whose file cannot be used blocks nothing. Prefer
    /// [`Self::load_strict`] unless the files are expected to arrive later, and then see
    /// [`Self::all_loaded`] before treating `allow` rules as exceptions.
    pub fn load(paths: &[PathBuf], logger: &Logger) -> Result<Arc<Self>, BlocklistError> {
        let files = Self::empty(paths)?;
        files.refresh(logger);
        Ok(Arc::new(files))
    }

    /// Read every file, and fail if any of them is missing, unreadable, not a regular file,
    /// larger than [`MAX_FILE_SIZE`], or without a usable entry. Blocking.
    ///
    /// The error names every bad file. Later changes are handled as after [`Self::load`]: a file
    /// that goes bad keeps its last good entries.
    pub fn load_strict(
        paths: &[PathBuf],
        logger: &Logger,
    ) -> Result<Arc<Self>, BlocklistLoadError> {
        let files = Self::empty(paths)?;
        let (mut states, mut changes) = (Vec::new(), Vec::new());
        let (mut loads, mut problems) = (Vec::new(), Vec::new());
        for (list, (path, name)) in paths.iter().zip(files.lists.names()).enumerate() {
            let read = stamp(path)
                .and_then(|stamp| read_list(&files.lists, path, stamp).map(|list| (stamp, list)));
            match read {
                Ok((stamp, parsed)) => {
                    loads.push((name.as_str(), parsed.stats()));
                    changes.push((list, Some(parsed)));
                    states.push(FileState {
                        seen: Some(Seen {
                            stamp: Some(stamp),
                            problem: None,
                        }),
                        loaded: true,
                    });
                }
                Err(problem) => {
                    problems.push(format!("blocklist {name}: {}", problem.describe(path)));
                }
            }
        }
        if !problems.is_empty() {
            return Err(BlocklistLoadError::Files(problems));
        }
        files.lists.update(changes);
        log_loads(&loads, logger);
        *files.states.lock().unwrap_or_else(PoisonError::into_inner) = states;
        Ok(Arc::new(files))
    }

    /// Whether there are files and the list of every one of them holds entries.
    ///
    /// Only then are `allow` rules safe to treat as exceptions to the blocklists
    /// ([`HostFilter::from_lists_with_blocklists`]). Otherwise build the filter with
    /// [`HostFilter::from_lists`], which keeps an allowlist an allowlist: exceptions to lists
    /// that block nothing would allow everything.
    ///
    /// [`HostFilter::from_lists_with_blocklists`]: crate::filter::HostFilter::from_lists_with_blocklists
    /// [`HostFilter::from_lists`]: crate::filter::HostFilter::from_lists
    pub fn all_loaded(&self) -> bool {
        let states = self.states.lock().unwrap_or_else(PoisonError::into_inner);
        !states.is_empty() && states.iter().all(|s| s.loaded)
    }

    /// The lists the files fill.
    pub fn lists(&self) -> &Arc<Blocklists> {
        &self.lists
    }

    /// The files, in the order of [`Blocklists::names`].
    pub fn paths(&self) -> &[PathBuf] {
        &self.paths
    }

    /// Re-read files whose modification time or length changed, or that appeared. Blocking.
    /// Returns whether any list was replaced.
    ///
    /// A file that could not be read is tried again on every call, because a change of its
    /// permissions alone changes neither its time nor its length.
    pub fn refresh(&self, logger: &Logger) -> bool {
        let mut states = self.states.lock().unwrap_or_else(PoisonError::into_inner);
        let mut changes = Vec::new();
        let mut loads: Vec<(&str, ListStats)> = Vec::new();
        let files = self.paths.iter().zip(self.lists.names()).zip(&mut *states);
        for (list, ((path, name), state)) in files.enumerate() {
            let stamp = stamp(path);
            if let (Ok(stamp), Some(seen)) = (&stamp, &state.seen) {
                let unreadable = matches!(seen.problem, Some(Problem::Unreadable(_)));
                if seen.stamp == Some(*stamp) && !unreadable {
                    continue;
                }
            }
            let result = match &stamp {
                Ok(stamp) => read_list(&self.lists, path, *stamp),
                Err(problem) => Err(problem.clone()),
            };
            let seen = Seen {
                stamp: stamp.ok(),
                problem: result.as_ref().err().cloned(),
            };
            match result {
                Ok(parsed) => {
                    loads.push((name, parsed.stats()));
                    changes.push((list, Some(parsed)));
                    state.loaded = true;
                }
                Err(problem) if state.seen.as_ref() != Some(&seen) => {
                    let effect = if state.loaded {
                        "keeping the previous entries"
                    } else {
                        "it blocks nothing until the file can be read"
                    };
                    logger.error(format!(
                        "blocklist {name}: {}; {effect}",
                        problem.describe(path)
                    ));
                }
                Err(_) => {}
            }
            state.seen = Some(seen);
        }
        if changes.is_empty() {
            return false;
        }
        self.lists.update(changes);
        log_loads(&loads, logger);
        true
    }

    /// Call [`Self::refresh`] every `interval` on the blocking pool until every other `Arc` is
    /// gone. Must be called inside a Tokio runtime.
    pub fn spawn_refresh(
        self: &Arc<Self>,
        interval: Duration,
        logger: Logger,
    ) -> tokio::task::JoinHandle<()> {
        let files = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                let Some(files) = files.upgrade() else {
                    return;
                };
                let task_logger = logger.clone();
                let refresh = tokio::task::spawn_blocking(move || files.refresh(&task_logger));
                if let Err(e) = refresh.await {
                    logger.error(format!("blocklists: refresh failed: {e}"));
                }
            }
        })
    }
}

fn log_loads(loads: &[(&str, ListStats)], logger: &Logger) {
    for (name, stats) in loads {
        logger.info(format!(
            "blocklist {name}: {} names blocked, {} lines skipped",
            stats.blocked, stats.skipped
        ));
    }
}

/// For `validate`: one message per file that is missing, unreadable, too large, or without a
/// usable entry.
pub fn check_files(paths: &[PathBuf]) -> Vec<String> {
    // Only parses; one list is enough however many files there are.
    let Ok(lists) = Blocklists::new(vec!["check".into()]) else {
        return Vec::new();
    };
    paths
        .iter()
        .zip(list_names(paths))
        .filter_map(|(path, name)| {
            let problem = stamp(path)
                .and_then(|stamp| read_list(&lists, path, stamp))
                .err()?;
            Some(format!("blocklist {name}: {}", problem.describe(path)))
        })
        .collect()
}

/// Each file's name, numbered from the second use of a name on.
fn list_names(paths: &[PathBuf]) -> Vec<String> {
    let mut names: Vec<String> = Vec::with_capacity(paths.len());
    for path in paths {
        let base = path.file_name().unwrap_or(path.as_os_str());
        let base = base.to_string_lossy();
        let mut name = base.to_string();
        let mut n = 2;
        while !name.is_empty() && names.contains(&name) {
            name = format!("{base} ({n})");
            n += 1;
        }
        names.push(name);
    }
    names
}

fn stamp(path: &Path) -> Result<Stamp, Problem> {
    let meta = fs::metadata(path).map_err(Problem::unreadable)?;
    // Opening a pipe would wait for a writer, and a device may never end.
    if !meta.is_file() {
        return Err(Problem::Unreadable("not a regular file".into()));
    }
    Ok(Stamp {
        modified: meta.modified().ok(),
        len: meta.len(),
    })
}

/// Read and parse `path`. The caller takes `stamp` first, so that a write during the read shows
/// as a change at the next look.
fn read_list(lists: &Blocklists, path: &Path, stamp: Stamp) -> Result<ParsedList, Problem> {
    if stamp.len > MAX_FILE_SIZE {
        return Err(Problem::TooLarge);
    }
    let mut bytes = Vec::new();
    // One byte over the limit shows that the file grew past it since.
    File::open(path)
        .and_then(|file| file.take(MAX_FILE_SIZE + 1).read_to_end(&mut bytes))
        .map_err(Problem::unreadable)?;
    if bytes.len() as u64 > MAX_FILE_SIZE {
        return Err(Problem::TooLarge);
    }
    let parsed = lists.parse(&String::from_utf8_lossy(&bytes));
    if parsed.stats().blocked == 0 {
        return Err(Problem::NoEntries);
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use std::slice::from_ref;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::blocklist::BlocklistPolicy;
    use crate::logging::LogLevel;

    /// A folder of its own for one test, removed at the end.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            static N: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "rusty-conduit-blocklists-test-{}-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::SeqCst),
                SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }

        fn write(&self, name: &str, text: &str) -> PathBuf {
            let path = self.path(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, text).unwrap();
            path
        }

        /// Replace a file the way a download script does.
        fn replace(&self, name: &str, text: &str) {
            let new = self.write("download.tmp", text);
            fs::rename(new, self.path(name)).unwrap();
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).ok();
        }
    }

    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Log {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().write(bytes)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Log {
        fn logger(&self) -> Logger {
            Logger::with_writer(LogLevel::Info, Box::new(self.clone()))
        }

        /// The lines logged since the last call, as `LEVEL message`.
        fn take(&self) -> Vec<String> {
            let bytes = std::mem::take(&mut *self.0.lock().unwrap());
            String::from_utf8(bytes)
                .unwrap()
                .lines()
                .map(|line| {
                    let (_time, rest) = line.split_once(' ').unwrap();
                    let (level, message) = rest.split_once(' ').unwrap();
                    format!("{level} {}", message.trim_start())
                })
                .collect()
        }
    }

    fn blocked_by(files: &BlocklistFiles, host: &str) -> Vec<String> {
        BlocklistPolicy::all(Arc::clone(files.lists()))
            .blocked_by(host)
            .into_iter()
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn loads_every_file() {
        let (dir, log) = (TempDir::new(), Log::default());
        let paths = [
            dir.write("multi.txt", "a.example.com\nb.example.com\nnot usable\n"),
            // Not UTF-8: the bad line is skipped, the others count.
            dir.path("hosts"),
        ];
        fs::write(&paths[1], b"0.0.0.0 a.example.com\n\xff\xfe\n").unwrap();
        let files = BlocklistFiles::load(&paths, &log.logger()).unwrap();
        assert_eq!(files.paths(), paths);
        assert_eq!(files.lists().names(), ["multi.txt", "hosts"]);
        assert_eq!(blocked_by(&files, "a.example.com"), ["multi.txt", "hosts"]);
        assert_eq!(blocked_by(&files, "b.example.com"), ["multi.txt"]);
        assert_eq!(
            log.take(),
            [
                "INFO blocklist multi.txt: 2 names blocked, 1 lines skipped",
                "INFO blocklist hosts: 1 names blocked, 1 lines skipped"
            ]
        );
    }

    #[test]
    fn a_missing_file_is_loaded_once_it_exists() {
        let (dir, log) = (TempDir::new(), Log::default());
        let path = dir.path("late.txt");
        let files = BlocklistFiles::load(from_ref(&path), &log.logger()).unwrap();
        let logged = log.take();
        assert_eq!(logged.len(), 1, "{logged:?}");
        assert!(
            logged[0].starts_with(&format!(
                "ERROR blocklist late.txt: cannot read {}: ",
                path.display()
            )),
            "{logged:?}"
        );
        assert!(
            logged[0].ends_with("; it blocks nothing until the file can be read"),
            "{logged:?}"
        );
        assert!(!files.refresh(&log.logger()));
        assert!(log.take().is_empty());

        dir.write("late.txt", "a.example.com");
        assert!(files.refresh(&log.logger()));
        assert_eq!(blocked_by(&files, "a.example.com"), ["late.txt"]);
        assert_eq!(
            log.take(),
            ["INFO blocklist late.txt: 1 names blocked, 0 lines skipped"]
        );
    }

    #[test]
    fn only_changed_files_are_read_again() {
        let (dir, log) = (TempDir::new(), Log::default());
        let paths = [
            dir.write("one.txt", "one.example.com"),
            dir.write("two.txt", "two.example.com"),
        ];
        let files = BlocklistFiles::load(&paths, &log.logger()).unwrap();
        log.take();
        assert!(!files.refresh(&log.logger()));
        assert!(log.take().is_empty());

        dir.replace("one.txt", "new.example.com\nnewer.example.com");
        assert!(files.refresh(&log.logger()));
        assert_eq!(blocked_by(&files, "new.example.com"), ["one.txt"]);
        assert!(blocked_by(&files, "one.example.com").is_empty());
        assert_eq!(blocked_by(&files, "two.example.com"), ["two.txt"]);
        assert_eq!(
            log.take(),
            ["INFO blocklist one.txt: 2 names blocked, 0 lines skipped"]
        );
        assert!(!files.refresh(&log.logger()));
    }

    #[test]
    fn a_deleted_file_keeps_its_entries() {
        let (dir, log) = (TempDir::new(), Log::default());
        let path = dir.write("gone.txt", "a.example.com");
        let files = BlocklistFiles::load(from_ref(&path), &log.logger()).unwrap();
        log.take();
        fs::remove_file(&path).unwrap();
        assert!(!files.refresh(&log.logger()));
        assert!(!files.refresh(&log.logger()));
        let logged = log.take();
        assert_eq!(logged.len(), 1, "{logged:?}");
        assert!(logged[0].starts_with("ERROR blocklist gone.txt: cannot read "));
        assert!(
            logged[0].ends_with("; keeping the previous entries"),
            "{logged:?}"
        );
        assert_eq!(blocked_by(&files, "a.example.com"), ["gone.txt"]);
    }

    #[test]
    fn a_file_without_entries_keeps_the_previous_ones() {
        let (dir, log) = (TempDir::new(), Log::default());
        let path = dir.write("list.txt", "a.example.com");
        let files = BlocklistFiles::load(from_ref(&path), &log.logger()).unwrap();
        log.take();
        dir.replace("list.txt", "# only\n! comments\n");
        assert!(!files.refresh(&log.logger()));
        assert!(!files.refresh(&log.logger()));
        let show = path.display();
        assert_eq!(
            log.take(),
            [format!(
                "ERROR blocklist list.txt: {show} has no usable entries; keeping the previous entries"
            )]
        );
        assert_eq!(blocked_by(&files, "a.example.com"), ["list.txt"]);

        // Another bad version is a new state, so it is logged again.
        dir.replace("list.txt", "");
        assert!(!files.refresh(&log.logger()));
        assert_eq!(log.take().len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn a_file_that_becomes_readable_is_loaded() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, log) = (TempDir::new(), Log::default());
        let path = dir.write("list.txt", "a.example.com");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        if File::open(&path).is_ok() {
            return; // Running as root: permissions do not apply.
        }
        let files = BlocklistFiles::load(from_ref(&path), &log.logger()).unwrap();
        assert!(!files.refresh(&log.logger()));
        assert_eq!(log.take().len(), 1);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(files.refresh(&log.logger()));
        assert_eq!(blocked_by(&files, "a.example.com"), ["list.txt"]);
    }

    #[test]
    fn equal_file_names_get_distinct_list_names() {
        let (dir, log) = (TempDir::new(), Log::default());
        let paths = [
            dir.write("a/multi.txt", "a.example.com"),
            dir.write("b/multi.txt", "b.example.com"),
            dir.write("c/multi.txt", "c.example.com"),
        ];
        let files = BlocklistFiles::load(&paths, &log.logger()).unwrap();
        assert_eq!(
            files.lists().names(),
            ["multi.txt", "multi.txt (2)", "multi.txt (3)"]
        );
        assert_eq!(blocked_by(&files, "b.example.com"), ["multi.txt (2)"]);
        // A file really called like a numbered one does not clash.
        assert_eq!(
            list_names(&["a/x (2)", "b/x", "c/x"].map(PathBuf::from)),
            ["x (2)", "x", "x (3)"]
        );
    }

    #[test]
    fn too_many_files_are_an_error() {
        let paths: Vec<PathBuf> = (0..33).map(|i| format!("{i}.txt").into()).collect();
        let log = Log::default();
        assert_eq!(
            BlocklistFiles::load(&paths, &log.logger()).err(),
            Some(BlocklistError::TooMany(33))
        );
        assert!(log.take().is_empty());
    }

    #[test]
    fn check_files_reports_exactly_the_bad_ones() {
        let dir = TempDir::new();
        let good = dir.write("good.txt", "a.example.com");
        let empty = dir.write("empty.txt", "# nothing\n");
        let large = dir.path("large.txt");
        File::create(&large)
            .unwrap()
            .set_len(MAX_FILE_SIZE + 1)
            .unwrap();
        let missing = dir.path("missing.txt");
        let folder = dir.path("folder");
        fs::create_dir(&folder).unwrap();
        assert!(check_files(from_ref(&good)).is_empty());

        let paths = [missing, good, empty, large, folder];
        let problems = check_files(&paths);
        assert_eq!(problems.len(), 4, "{problems:?}");
        assert!(problems[0].starts_with(&format!(
            "blocklist missing.txt: cannot read {}: ",
            paths[0].display()
        )));
        assert_eq!(
            problems[1..],
            [
                format!(
                    "blocklist empty.txt: {} has no usable entries",
                    paths[2].display()
                ),
                format!(
                    "blocklist large.txt: {} is larger than 128 MiB",
                    paths[3].display()
                ),
                format!(
                    "blocklist folder: cannot read {}: not a regular file",
                    paths[4].display()
                ),
            ]
        );
    }

    #[test]
    fn strict_load_fails_on_any_bad_file_and_names_them_all() {
        let (dir, log) = (TempDir::new(), Log::default());
        let good = dir.write("good.txt", "a.example.com");
        let missing = dir.path("missing.txt");
        let empty = dir.write("empty.txt", "");
        let comments = dir.write("comments.txt", "# nothing\n");
        let large = dir.path("large.txt");
        File::create(&large)
            .unwrap()
            .set_len(MAX_FILE_SIZE + 1)
            .unwrap();
        let folder = dir.path("folder");
        fs::create_dir(&folder).unwrap();

        for (bad, why) in [
            (&missing, "cannot read"),
            (&empty, "has no usable entries"),
            (&comments, "has no usable entries"),
            (&large, "is larger than 128 MiB"),
            (&folder, "not a regular file"),
        ] {
            let paths = [good.clone(), bad.clone()];
            let err = BlocklistFiles::load_strict(&paths, &log.logger()).unwrap_err();
            assert_eq!(err, BlocklistLoadError::Files(check_files(&paths)));
            let message = err.to_string();
            assert!(message.contains(why), "{message}");
            assert!(message.contains(&bad.display().to_string()), "{message}");
            // The lenient load still starts.
            let files = BlocklistFiles::load(&paths, &Log::default().logger()).unwrap();
            assert_eq!(blocked_by(&files, "a.example.com"), ["good.txt"]);
            assert!(!files.all_loaded());
        }
        let all = BlocklistFiles::load_strict(&[missing, good, empty], &log.logger());
        let BlocklistLoadError::Files(problems) = all.unwrap_err() else {
            panic!("expected file problems");
        };
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(log.take().is_empty(), "a refused start logs no list state");

        let too_many: Vec<PathBuf> = (0..33).map(|i| format!("{i}.txt").into()).collect();
        assert_eq!(
            BlocklistFiles::load_strict(&too_many, &log.logger()).err(),
            Some(BlocklistLoadError::Lists(BlocklistError::TooMany(33)))
        );
    }

    #[cfg(unix)]
    #[test]
    fn strict_load_refuses_a_pipe_without_waiting_for_it() {
        let (dir, log) = (TempDir::new(), Log::default());
        let pipe = dir.path("pipe");
        let c = std::ffi::CString::new(pipe.to_str().unwrap()).unwrap();
        // SAFETY: `c` is a valid NUL-terminated path that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let err = BlocklistFiles::load_strict(&[pipe], &log.logger()).unwrap_err();
        assert!(err.to_string().ends_with("not a regular file"), "{err}");
    }

    #[test]
    fn strict_load_then_refreshes_like_a_lenient_one() {
        let (dir, log) = (TempDir::new(), Log::default());
        let path = dir.write("list.txt", "a.example.com");
        let files = BlocklistFiles::load_strict(from_ref(&path), &log.logger()).unwrap();
        assert!(files.all_loaded());
        assert_eq!(blocked_by(&files, "a.example.com"), ["list.txt"]);
        assert_eq!(
            log.take(),
            ["INFO blocklist list.txt: 1 names blocked, 0 lines skipped"]
        );
        assert!(!files.refresh(&log.logger()), "the file did not change");
        fs::remove_file(&path).unwrap();
        assert!(!files.refresh(&log.logger()));
        assert_eq!(log.take().len(), 1);
        assert_eq!(blocked_by(&files, "a.example.com"), ["list.txt"]);
        assert!(files.all_loaded(), "the old entries still apply");
        dir.write("list.txt", "a.example.com\nb.example.com");
        assert!(files.refresh(&log.logger()));
        assert_eq!(blocked_by(&files, "b.example.com"), ["list.txt"]);
    }

    #[test]
    fn allow_rules_are_exceptions_only_to_lists_that_loaded() {
        use crate::filter::{FilterRule, HostFilter};
        let (dir, log) = (TempDir::new(), Log::default());
        let path = dir.path("late.txt");
        let files = BlocklistFiles::load(from_ref(&path), &log.logger()).unwrap();
        let filter = |files: &BlocklistFiles| {
            let allow: Vec<FilterRule> = vec!["ok.example.com".parse().unwrap()];
            if files.all_loaded() {
                HostFilter::from_lists_with_blocklists(allow, Vec::new())
            } else {
                HostFilter::from_lists(allow, Vec::new())
            }
        };
        // Nothing loaded: the allowlist must not turn into "allow everything".
        assert!(matches!(filter(&files), Some(HostFilter::Allow(_))));
        dir.write("late.txt", "ads.example.com");
        files.refresh(&log.logger());
        assert_eq!(filter(&files), None);

        let none = BlocklistFiles::load_strict(&[], &log.logger()).unwrap();
        assert!(!none.all_loaded());
        assert!(matches!(filter(&none), Some(HostFilter::Allow(_))));
    }

    #[tokio::test]
    async fn spawn_refresh_follows_changes_until_the_last_arc_is_gone() {
        let (dir, log) = (TempDir::new(), Log::default());
        let path = dir.write("list.txt", "a.example.com");
        let files = BlocklistFiles::load(&[path], &log.logger()).unwrap();
        let task = files.spawn_refresh(Duration::from_millis(20), log.logger());

        dir.replace("list.txt", "a.example.com\nnew.example.com");
        tokio::time::timeout(Duration::from_secs(5), async {
            while blocked_by(&files, "new.example.com").is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the change is picked up");
        assert!(!task.is_finished());

        drop(files);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the task ends")
            .unwrap();
    }
}
