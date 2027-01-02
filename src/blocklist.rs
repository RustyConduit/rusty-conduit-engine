//! Subscribed blocklists: large third-party lists of domain names, held in one compact table
//! that several proxies share and that can be replaced while they use it.
//!
//! [`Blocklists::parse`] accepts three line formats, which one list may mix:
//!
//! - **Domain names** (`ads.example.com` or `*.ads.example.com`): blocks the name and its
//!   subdomains.
//! - **Hosts files** (`0.0.0.0 ads.example.com`, any unspecified or loopback address): blocks
//!   exactly the names given, not their subdomains.
//! - **Adblock-style DNS rules** (`||ads.example.com^`): blocks the name and its subdomains.
//!   `@@||ok.example.com^` excepts a name and its subdomains from the same list.
//!
//! Lists are untrusted data, and a list can only block. It can never redirect a host, unblock
//! what another list blocks, block an IP address, or block a whole top-level domain. Lines that
//! ask for anything else are skipped and counted in [`ListStats::skipped`].
//!
//! A [`BlocklistPolicy`] is one proxy's view of the shared lists: which of them it uses, and the
//! user's exceptions.
//!
//! Names are not kept: each is stored as a 64-bit hash with marks saying which lists hold it.

use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::fmt;
use std::hash::BuildHasher;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use arc_swap::ArcSwap;

use crate::filter::{
    normalize_domain, strip_brackets, validate_domain, AccessDenied, DomainIndex, FilterRule,
};

/// Most lists one [`Blocklists`] can hold (one bit each).
pub const MAX_LISTS: usize = 32;

/// Why a set of blocklists was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BlocklistError {
    #[error("{0} blocklists are configured; the most is {MAX_LISTS}")]
    TooMany(usize),
    #[error("blocklist name {0:?} is empty or used twice")]
    BadName(String),
    #[error("unknown blocklist {0:?}")]
    UnknownList(String),
}

/// What one list held, counted after removing duplicates within the list.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ListStats {
    /// Distinct names the list blocks.
    pub blocked: usize,
    /// Distinct names the list's own `@@` lines except.
    pub exceptions: usize,
    /// Non-comment lines (or hosts-file names) that were not usable.
    pub skipped: usize,
}

/// The name and its subdomains are blocked.
const SUBDOMAINS: u8 = 1;
/// Only the name itself is blocked.
const EXACT: u8 = 2;
/// The name and its subdomains are an exception of the list.
const EXCEPT: u8 = 4;

/// One parsed list, ready for [`Blocklists::update`] on the same [`Blocklists`] that parsed it
/// (every instance hashes names differently).
pub struct ParsedList {
    /// Name hash and its `SUBDOMAINS` / `EXACT` / `EXCEPT` bits, sorted by hash, unique.
    entries: Vec<(u64, u8)>,
    stats: ListStats,
}

impl ParsedList {
    /// What the list held.
    pub fn stats(&self) -> ListStats {
        self.stats
    }
}

/// Which lists hold a name, and how: one bit per list.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
struct Marks {
    subdomains: u32,
    exact: u32,
    except: u32,
}

impl Marks {
    fn is_empty(self) -> bool {
        self == Self::default()
    }

    /// Add one list's entry; `bit` is the list's bit.
    fn add(&mut self, kinds: u8, bit: u32) {
        if kinds & SUBDOMAINS != 0 {
            self.subdomains |= bit;
        }
        if kinds & EXACT != 0 {
            self.exact |= bit;
        }
        if kinds & EXCEPT != 0 {
            self.except |= bit;
        }
    }

    fn without(self, lists: u32) -> Self {
        Self {
            subdomains: self.subdomains & !lists,
            exact: self.exact & !lists,
            except: self.except & !lists,
        }
    }
}

/// One immutable snapshot. Few distinct [`Marks`] exist, so each name holds an index to its own.
struct Table {
    /// Name hashes, sorted and unique.
    keys: Vec<u64>,
    /// For each key, an index into `mark_sets`.
    marks: Vec<u32>,
    mark_sets: Vec<Marks>,
    /// One per list.
    stats: Vec<ListStats>,
}

impl Table {
    fn get(&self, key: u64) -> Option<Marks> {
        let at = self.keys.binary_search(&key).ok()?;
        Some(self.mark_sets[self.marks[at] as usize])
    }
}

/// A fixed set of named blocklists whose contents can be replaced at any time.
///
/// Proxies share one instance, and each looks only at the lists it selected.
pub struct Blocklists {
    names: Vec<String>,
    /// One hasher for the instance's lifetime, so old and new entries stay comparable.
    hasher: RandomState,
    table: ArcSwap<Table>,
    /// Serializes [`Self::update`]; lookups never take it.
    updating: Mutex<()>,
}

impl Blocklists {
    /// Create the lists, all empty. Names must be non-empty and unique.
    pub fn new(names: Vec<String>) -> Result<Self, BlocklistError> {
        if names.len() > MAX_LISTS {
            return Err(BlocklistError::TooMany(names.len()));
        }
        for (i, name) in names.iter().enumerate() {
            if name.is_empty() || names[..i].contains(name) {
                return Err(BlocklistError::BadName(name.clone()));
            }
        }
        let table = Table {
            keys: Vec::new(),
            marks: Vec::new(),
            mark_sets: Vec::new(),
            stats: vec![ListStats::default(); names.len()],
        };
        Ok(Self {
            names,
            hasher: RandomState::new(),
            table: ArcSwap::from_pointee(table),
            updating: Mutex::new(()),
        })
    }

    /// The list names, in the order that gives each list its index.
    pub fn names(&self) -> &[String] {
        &self.names
    }

    /// Parse one list's text. CPU-bound: call it off the async runtime.
    pub fn parse(&self, text: &str) -> ParsedList {
        let mut parser = Parser {
            hasher: &self.hasher,
            entries: Vec::new(),
            skipped: 0,
        };
        let mut lowered = String::new();
        for line in text.strip_prefix('\u{feff}').unwrap_or(text).lines() {
            lowered.clear();
            lowered.push_str(line.trim());
            lowered.make_ascii_lowercase();
            parser.line(&lowered);
        }
        parser.finish()
    }

    /// Replace (`Some`) or empty (`None`) the given lists, by index into [`Self::names`]; every
    /// other list keeps its entries. Lookups see the old table until the new one is ready.
    ///
    /// An index out of range is ignored; if an index is repeated, its last change wins.
    /// CPU-bound: call it off the async runtime.
    pub fn update(&self, changes: Vec<(usize, Option<ParsedList>)>) {
        let _updating = self.updating.lock().unwrap_or_else(PoisonError::into_inner);
        let old = self.table.load_full();

        let mut stats = old.stats.clone();
        let mut changed = 0u32;
        let mut new_lists: Vec<Option<ParsedList>> = Vec::new();
        new_lists.resize_with(self.names.len(), || None);
        for (list, parsed) in changes {
            if list < self.names.len() {
                changed |= 1 << list;
                stats[list] = parsed.as_ref().map(ParsedList::stats).unwrap_or_default();
                new_lists[list] = parsed;
            }
        }
        // The unread part of each new list, with the list's bit.
        let mut sources: Vec<(u32, &[(u64, u8)])> = new_lists
            .iter()
            .enumerate()
            .filter_map(|(list, parsed)| Some((1 << list, parsed.as_ref()?.entries.as_slice())))
            .collect();

        let mut keys = Vec::with_capacity(old.keys.len());
        let mut marks = Vec::with_capacity(old.keys.len());
        let mut mark_sets = Vec::new();
        let mut set_index: HashMap<Marks, u32> = HashMap::new();
        let mut old_at = 0;
        // Merge the old table and the new lists, all sorted by key.
        while let Some(key) = sources
            .iter()
            .filter_map(|(_, entries)| entries.first().map(|entry| entry.0))
            .chain(old.keys.get(old_at).copied())
            .min()
        {
            let mut merged = Marks::default();
            if old.keys.get(old_at) == Some(&key) {
                merged = old.mark_sets[old.marks[old_at] as usize].without(changed);
                old_at += 1;
            }
            for (bit, entries) in &mut sources {
                if let Some((&(first, kinds), rest)) = entries.split_first() {
                    if first == key {
                        merged.add(kinds, *bit);
                        *entries = rest;
                    }
                }
            }
            if merged.is_empty() {
                continue;
            }
            keys.push(key);
            marks.push(*set_index.entry(merged).or_insert_with(|| {
                mark_sets.push(merged);
                (mark_sets.len() - 1) as u32
            }));
        }
        keys.shrink_to_fit();
        marks.shrink_to_fit();
        mark_sets.shrink_to_fit();
        self.table.store(Arc::new(Table {
            keys,
            marks,
            mark_sets,
            stats,
        }));
    }

    /// What the given list holds now (all zero for an index out of range).
    pub fn stats(&self, list: usize) -> ListStats {
        self.table
            .load()
            .stats
            .get(list)
            .copied()
            .unwrap_or_default()
    }

    /// Unique names in the table.
    pub fn len(&self) -> usize {
        self.table.load().keys.len()
    }

    /// Whether no list holds any name.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Bytes held by the table.
    pub fn table_bytes(&self) -> usize {
        let table = self.table.load();
        table.keys.capacity() * size_of::<u64>()
            + table.marks.capacity() * size_of::<u32>()
            + table.mark_sets.capacity() * size_of::<Marks>()
            + table.stats.capacity() * size_of::<ListStats>()
    }

    /// Bit mask of the lists in `mask` that block `host`.
    pub(crate) fn lookup(&self, host: &str, mask: u32) -> u32 {
        let table = self.table.load();
        if mask == 0 || table.keys.is_empty() {
            return 0;
        }
        let domain = normalize_domain(strip_brackets(host));
        if domain.parse::<IpAddr>().is_ok() {
            return 0;
        }
        let mut blocked = 0;
        let mut except = 0;
        let mut name = domain.as_str();
        // The host, then each parent; a name without a dot is never in a list.
        while let Some((_, parent)) = name.split_once('.') {
            if let Some(marks) = table.get(self.hasher.hash_one(name)) {
                blocked |= marks.subdomains;
                if name.len() == domain.len() {
                    blocked |= marks.exact;
                }
                except |= marks.except;
            }
            name = parent;
        }
        blocked & !except & mask
    }
}

/// Called for each refused request with the host and the names of the lists that block it.
/// Runs on the request path: it must return quickly and never block.
pub type BlockObserver = Arc<dyn Fn(&str, &[&str]) + Send + Sync>;

/// One proxy's view of the shared [`Blocklists`]: the lists it uses and the user's exceptions.
///
/// It reads the lists' current contents, so [`Blocklists::update`] takes effect at once.
#[derive(Clone)]
pub struct BlocklistPolicy {
    lists: Arc<Blocklists>,
    /// The selected lists, one bit each.
    mask: u32,
    allow: Vec<FilterRule>,
    /// The domain rules of `allow`.
    exceptions: DomainIndex,
    observer: Option<BlockObserver>,
}

impl BlocklistPolicy {
    /// Every list in `lists`.
    pub fn all(lists: Arc<Blocklists>) -> Self {
        let mask = (0..lists.names.len()).fold(0, |mask, list| mask | 1 << list);
        Self::with_mask(lists, mask)
    }

    /// Only the named lists.
    pub fn new<S: AsRef<str>>(
        lists: Arc<Blocklists>,
        selected: &[S],
    ) -> Result<Self, BlocklistError> {
        let mut mask = 0;
        for name in selected {
            let name = name.as_ref();
            let list = lists
                .names
                .iter()
                .position(|n| n == name)
                .ok_or_else(|| BlocklistError::UnknownList(name.to_string()))?;
            mask |= 1 << list;
        }
        Ok(Self::with_mask(lists, mask))
    }

    fn with_mask(lists: Arc<Blocklists>, mask: u32) -> Self {
        Self {
            lists,
            mask,
            allow: Vec::new(),
            exceptions: DomainIndex::default(),
            observer: None,
        }
    }

    /// Hosts matching these rules are never blocked by a list. IP and CIDR rules have no effect
    /// here. Replaces any earlier exceptions.
    pub fn with_exceptions(mut self, allow: Vec<FilterRule>) -> Self {
        self.exceptions = DomainIndex::new(&allow);
        self.allow = allow;
        self
    }

    /// Call `observer` for every host [`Self::check_host`] refuses.
    pub fn with_observer(mut self, observer: BlockObserver) -> Self {
        self.observer = Some(observer);
        self
    }

    /// The shared lists.
    pub fn lists(&self) -> &Arc<Blocklists> {
        &self.lists
    }

    /// Names of the selected lists that block `host`; empty when it is allowed. Never calls the
    /// observer.
    pub fn blocked_by(&self, host: &str) -> Vec<&str> {
        let blocked = self.lists.lookup(host, self.mask);
        if blocked == 0
            || self
                .exceptions
                .matches(&normalize_domain(strip_brackets(host)))
        {
            return Vec::new();
        }
        self.names_in(blocked).collect()
    }

    /// `Err` when a selected list blocks `host`; calls the observer.
    pub fn check_host(&self, host: &str) -> Result<(), AccessDenied> {
        let names = self.blocked_by(host);
        if names.is_empty() {
            return Ok(());
        }
        if let Some(observer) = &self.observer {
            observer(host, &names);
        }
        Err(AccessDenied(format!(
            "destination {host} is blocklisted by {}",
            names.join(", ")
        )))
    }

    fn names_in(&self, mask: u32) -> impl Iterator<Item = &str> {
        self.lists
            .names
            .iter()
            .enumerate()
            .filter(move |(list, _)| mask & (1 << list) != 0)
            .map(|(_, name)| name.as_str())
    }
}

/// Equal policies share the same [`Blocklists`] and observer, and have the same selection and
/// exceptions.
impl PartialEq for BlocklistPolicy {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.lists, &other.lists)
            && self.mask == other.mask
            && self.allow == other.allow
            && match (&self.observer, &other.observer) {
                (None, None) => true,
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                _ => false,
            }
    }
}

impl Eq for BlocklistPolicy {}

impl fmt::Debug for BlocklistPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlocklistPolicy")
            .field("lists", &self.names_in(self.mask).collect::<Vec<_>>())
            .field("exceptions", &self.allow.len())
            .field("observer", &self.observer.is_some())
            .finish()
    }
}

/// Collects one list's entries line by line.
struct Parser<'a> {
    hasher: &'a RandomState,
    entries: Vec<(u64, u8)>,
    skipped: usize,
}

impl Parser<'_> {
    /// Read one trimmed, lowercase line.
    fn line(&mut self, line: &str) {
        if line.is_empty() || line.starts_with(['#', '!', '[']) {
            return;
        }
        if let Some(rule) = line.strip_prefix("@@||") {
            return self.adblock_rule(rule, EXCEPT);
        }
        if let Some(rule) = line.strip_prefix("||") {
            return self.adblock_rule(rule, SUBDOMAINS);
        }
        let mut words = line
            .split_whitespace()
            .take_while(|word| !word.starts_with('#'));
        let Some(first) = words.next() else {
            return;
        };
        let mut words = words.peekable();
        if let Ok(ip) = first.parse::<IpAddr>() {
            // Any other address would be a redirect, which a list may not ask for.
            if !(ip.is_unspecified() || ip.is_loopback()) || words.peek().is_none() {
                self.skipped += 1;
                return;
            }
            for name in words {
                self.name(name, EXACT);
            }
        } else if words.peek().is_none() {
            self.name(first.strip_prefix("*.").unwrap_or(first), SUBDOMAINS);
        } else {
            self.skipped += 1;
        }
    }

    /// Read what follows `||`. A rule without `^`, or with other modifiers, asks for something
    /// other than blocking a whole name.
    fn adblock_rule(&mut self, rule: &str, kind: u8) {
        match rule.split_once('^') {
            Some((name, "" | "|" | "$important" | "|$important")) => self.name(name, kind),
            _ => self.skipped += 1,
        }
    }

    fn name(&mut self, raw: &str, kind: u8) {
        let name = raw.strip_suffix('.').unwrap_or(raw);
        if name.contains('.')
            && validate_domain(name, raw).is_ok()
            && name.parse::<IpAddr>().is_err()
        {
            self.entries.push((self.hasher.hash_one(name), kind));
        } else {
            self.skipped += 1;
        }
    }

    fn finish(self) -> ParsedList {
        let mut entries = self.entries;
        entries.sort_unstable();
        entries.dedup_by(|next, kept| {
            let same = next.0 == kept.0;
            if same {
                kept.1 |= next.1;
            }
            same
        });
        entries.shrink_to_fit();
        let count = |kinds: u8| entries.iter().filter(|entry| entry.1 & kinds != 0).count();
        let stats = ListStats {
            blocked: count(SUBDOMAINS | EXACT),
            exceptions: count(EXCEPT),
            skipped: self.skipped,
        };
        ParsedList { entries, stats }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    fn lists(count: usize) -> Blocklists {
        Blocklists::new((0..count).map(|i| format!("list{i}")).collect()).unwrap()
    }

    fn load(lists: &Blocklists, list: usize, text: &str) {
        lists.update(vec![(list, Some(lists.parse(text)))]);
    }

    /// One list holding `text`.
    fn single(text: &str) -> Blocklists {
        let lists = lists(1);
        load(&lists, 0, text);
        lists
    }

    fn blocks(lists: &Blocklists, host: &str) -> bool {
        lists.lookup(host, 1) == 1
    }

    fn stats(blocked: usize, exceptions: usize, skipped: usize) -> ListStats {
        ListStats {
            blocked,
            exceptions,
            skipped,
        }
    }

    #[test]
    fn plain_names_block_subdomains() {
        for text in ["ads.example.com", "*.ads.example.com"] {
            let list = single(text);
            assert_eq!(list.stats(0), stats(1, 0, 0), "{text:?}");
            assert!(blocks(&list, "ads.example.com"), "{text:?}");
            assert!(blocks(&list, "x.ads.example.com"), "{text:?}");
            assert!(!blocks(&list, "example.com"), "{text:?}");
            assert!(!blocks(&list, "xads.example.com"), "{text:?}");
        }
    }

    #[test]
    fn hosts_lines_block_exact_names() {
        let list = single("0.0.0.0 t.example.com");
        assert_eq!(list.stats(0), stats(1, 0, 0));
        assert!(blocks(&list, "t.example.com"));
        assert!(!blocks(&list, "x.t.example.com"));

        let list = single("127.0.0.1 a.example.com b.example.com # note");
        assert_eq!(list.stats(0), stats(2, 0, 0));
        assert!(blocks(&list, "a.example.com"));
        assert!(blocks(&list, "b.example.com"));
        assert!(!blocks(&list, "x.a.example.com"));
        assert!(!blocks(&list, "x.b.example.com"));

        let list = single("::1 c.example.com");
        assert_eq!(list.stats(0), stats(1, 0, 0));
        assert!(blocks(&list, "c.example.com"));
        assert!(!blocks(&list, "x.c.example.com"));
    }

    #[test]
    fn adblock_rules_block_subdomains() {
        for text in [
            "||ad.example.com^",
            "||ad.example.com^|",
            "||ad.example.com^$important",
            "||ad.example.com^|$important",
        ] {
            let list = single(text);
            assert_eq!(list.stats(0), stats(1, 0, 0), "{text:?}");
            assert!(blocks(&list, "ad.example.com"), "{text:?}");
            assert!(blocks(&list, "x.ad.example.com"), "{text:?}");
            assert!(!blocks(&list, "example.com"), "{text:?}");
        }
    }

    #[test]
    fn unusable_lines_are_skipped() {
        for text in [
            "10.0.0.1 evil.example.com",
            "0.0.0.0 0.0.0.0",
            "0.0.0.0",
            "127.0.0.1 localhost",
            "com",
            "*.com",
            "192.0.2.1",
            "||com^",
            "||192.0.2.1^",
            "||ad.example.com",
            "||ad.example.com^$third-party",
            "||ad*.example.com^",
            "||ad.example.com/path^",
            "|https://x.example.com^",
            "example.com##.ad",
            "example.com/ads",
            "two words",
        ] {
            let list = single(text);
            assert_eq!(list.stats(0), stats(0, 0, 1), "{text:?}");
            assert!(list.is_empty(), "{text:?}");
        }
        // Each unusable hosts-file name counts; the usable ones still block.
        let list = single("0.0.0.0 localhost a.example.com broadcasthost");
        assert_eq!(list.stats(0), stats(1, 0, 2));
        assert!(blocks(&list, "a.example.com"));
    }

    #[test]
    fn exceptions_apply_within_their_list() {
        let list = single("@@||ok.example.com^\n||example.com^");
        assert_eq!(list.stats(0), stats(1, 1, 0));
        assert!(blocks(&list, "example.com"));
        assert!(blocks(&list, "a.example.com"));
        assert!(!blocks(&list, "ok.example.com"));
        assert!(!blocks(&list, "x.ok.example.com"));
    }

    #[test]
    fn comments_and_blank_lines_are_not_counted() {
        for text in ["# x", "  # x", "! x", "[Adblock Plus]", "", " \t"] {
            let list = single(text);
            assert_eq!(list.stats(0), stats(0, 0, 0), "{text:?}");
            assert!(list.is_empty(), "{text:?}");
        }
    }

    #[test]
    fn text_details_are_normalized() {
        let list = single("\u{feff}bom.example.com");
        assert!(blocks(&list, "bom.example.com"));
        assert_eq!(list.stats(0), stats(1, 0, 0));

        let list = single("\u{feff}# comment\r\na.example.com\r\n||b.example.com^\r\n\r\n");
        assert!(blocks(&list, "a.example.com"));
        assert!(blocks(&list, "b.example.com"));
        assert_eq!(list.stats(0), stats(2, 0, 0));

        let list = single("UPPER.Example.COM");
        assert!(blocks(&list, "upper.example.com"));

        let list = single("dot.example.com.\ntwo.example.com..");
        assert!(blocks(&list, "dot.example.com"));
        assert_eq!(list.stats(0), stats(1, 0, 1));
    }

    #[test]
    fn duplicates_count_once() {
        let list = single("a.example.com\na.example.com\n0.0.0.0 a.example.com\n||A.example.com.^");
        assert_eq!(list.stats(0), stats(1, 0, 0));
        assert_eq!(list.len(), 1);
    }

    #[test]
    fn exceptions_do_not_reach_other_lists() {
        let lists = lists(2);
        load(&lists, 0, "||a.example.com^\n@@||a.example.com^");
        load(&lists, 1, "||a.example.com^");
        assert_eq!(lists.lookup("a.example.com", 0b11), 0b10);
        assert_eq!(lists.lookup("x.a.example.com", 0b11), 0b10);
        assert_eq!(lists.lookup("a.example.com", 0b01), 0);
    }

    #[test]
    fn lookup_honours_the_mask() {
        let lists = lists(MAX_LISTS);
        for list in [0, 3, 31] {
            load(&lists, list, "a.example.com");
        }
        let all = 1 | 1 << 3 | 1 << 31;
        assert_eq!(lists.lookup("a.example.com", u32::MAX), all);
        assert_eq!(lists.lookup("a.example.com", 1 << 3), 1 << 3);
        assert_eq!(lists.lookup("a.example.com", 1 << 31 | 1 << 5), 1 << 31);
        assert_eq!(lists.lookup("a.example.com", 1 << 5), 0);
        assert_eq!(lists.lookup("a.example.com", 0), 0);
    }

    #[test]
    fn update_changes_only_the_given_lists() {
        let lists = lists(3);
        assert!(lists.is_empty());
        lists.update(vec![
            (0, Some(lists.parse("old.example.com\nshared.example.com"))),
            (1, Some(lists.parse("one.example.com\nshared.example.com"))),
            (
                2,
                Some(lists.parse("two.example.com\nshared.example.com\n@@||ok.example.com^\n%")),
            ),
        ]);
        assert_eq!(lists.len(), 5);
        assert!(!lists.is_empty());
        assert!(lists.table_bytes() >= 5 * 12);
        assert_eq!(lists.lookup("shared.example.com", 0b111), 0b111);

        lists.update(vec![
            (0, Some(lists.parse("new.example.com"))),
            (1, None),
            (3, Some(lists.parse("ignored.example.com"))),
        ]);
        assert_eq!(lists.lookup("new.example.com", 0b111), 0b001);
        assert_eq!(lists.lookup("old.example.com", 0b111), 0);
        assert_eq!(lists.lookup("one.example.com", 0b111), 0);
        assert_eq!(lists.lookup("ignored.example.com", u32::MAX), 0);
        assert_eq!(lists.lookup("two.example.com", 0b111), 0b100);
        assert_eq!(lists.lookup("shared.example.com", 0b111), 0b100);
        assert_eq!(lists.stats(0), stats(1, 0, 0));
        assert_eq!(lists.stats(1), ListStats::default());
        assert_eq!(lists.stats(2), stats(2, 1, 1));
        assert_eq!(lists.stats(3), ListStats::default());
        // new, two, shared, ok
        assert_eq!(lists.len(), 4);

        lists.update(vec![(0, None), (2, None)]);
        assert!(lists.is_empty());
        assert_eq!(lists.len(), 0);
        assert_eq!(lists.stats(2), ListStats::default());
        assert_eq!(lists.lookup("two.example.com", 0b111), 0);
    }

    #[test]
    fn new_rejects_bad_names() {
        let new = |names: Vec<String>| Blocklists::new(names).map(|lists| lists.names().to_vec());
        let numbered = |count: usize| (0..count).map(|i| i.to_string()).collect::<Vec<_>>();
        assert_eq!(new(numbered(MAX_LISTS)), Ok(numbered(MAX_LISTS)));
        let too_many = new(numbered(33)).unwrap_err();
        assert_eq!(too_many, BlocklistError::TooMany(33));
        assert_eq!(
            too_many.to_string(),
            "33 blocklists are configured; the most is 32"
        );
        assert_eq!(
            new(vec!["a".into(), String::new()]),
            Err(BlocklistError::BadName(String::new()))
        );
        assert_eq!(
            new(vec!["a".into(), "b".into(), "a".into()]),
            Err(BlocklistError::BadName("a".into()))
        );
    }

    #[test]
    fn hosts_are_normalized_and_ips_never_match() {
        // `2.1` is a usable name, and a parent of the address if it were read as one.
        let list = single("example.com\n2.1\n192.0.2.1\n0.0.0.0 ::1");
        assert!(blocks(&list, "Example.COM."));
        assert!(blocks(&list, "x.2.1"));
        for host in ["192.0.2.1", "192.0.2.1.", "::1", "[::1]", "com", ""] {
            assert!(!blocks(&list, host), "{host:?}");
        }
    }

    #[test]
    fn lookup_agrees_with_a_plain_model() {
        let mut state = 11u64;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            state >> 33
        };
        let labels = ["ads", "example", "com", "corp", "a", "b", "cdn", "x"];
        let mut name = |least: u64| -> String {
            (0..least + next() % 3)
                .map(|_| labels[(next() % labels.len() as u64) as usize])
                .collect::<Vec<_>>()
                .join(".")
        };
        let covers = |name: &str, host: &str| {
            host.strip_suffix(name)
                .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
        };

        let lists = lists(4);
        let mut model: Vec<Vec<(u8, String)>> = Vec::new();
        let mut changes = Vec::new();
        for list in 0..4 {
            let entries: Vec<(u8, String)> = (0..200)
                .map(|i| ([SUBDOMAINS, EXACT, EXCEPT][i % 3], name(2)))
                .collect();
            let text: String = entries
                .iter()
                .map(|(kind, name)| match *kind {
                    SUBDOMAINS => format!("||{name}^\n"),
                    EXACT => format!("0.0.0.0 {name}\n"),
                    _ => format!("@@||{name}^\n"),
                })
                .collect();
            changes.push((list, Some(lists.parse(&text))));
            model.push(entries);
        }
        lists.update(changes);

        let mut seen = std::collections::HashSet::new();
        for i in 0..20_000u32 {
            let host = name(1);
            let mask = i % 16;
            let mut expected = 0;
            for (list, entries) in model.iter().enumerate() {
                let any = |kind: u8, matches: &dyn Fn(&str) -> bool| {
                    entries.iter().any(|(k, name)| *k == kind && matches(name))
                };
                let blocked = any(SUBDOMAINS, &|name| covers(name, &host))
                    || any(EXACT, &|name| name == host);
                if blocked && !any(EXCEPT, &|name| covers(name, &host)) {
                    expected |= 1 << list;
                }
            }
            assert_eq!(lists.lookup(&host, u32::MAX), expected, "{host:?}");
            assert_eq!(lists.lookup(&host, mask), expected & mask, "{host:?}");
            seen.insert(expected);
        }
        // The comparison means something only if each list blocks some hosts and not others.
        for list in 0..4 {
            assert!(seen.iter().any(|mask| mask & (1 << list) != 0));
            assert!(seen.iter().any(|mask| mask & (1 << list) == 0));
        }
    }

    #[test]
    fn update_while_reading() {
        let lists = lists(2);
        let filler = |tag: &str| -> String {
            (0..2000)
                .map(|i| format!("{tag}{i}.example.net\n"))
                .collect()
        };
        let texts = [
            format!("always.example.com\n{}", filler("a")),
            format!("{}always.example.com\n", filler("b")),
        ];
        load(&lists, 0, &texts[0]);
        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for i in 1..=50 {
                    load(&lists, 0, &texts[i % 2]);
                }
                done.store(true, Ordering::Release);
            });
            loop {
                let last = done.load(Ordering::Acquire);
                assert!(blocks(&lists, "always.example.com"));
                if last {
                    break;
                }
            }
        });
        assert!(blocks(&lists, "a0.example.net"));
        assert!(!blocks(&lists, "b0.example.net"));
        assert_eq!(lists.len(), 2001);
    }

    /// Lists `list0` and `list1`; `list0` blocks `example.com`, both block `both.example.net`.
    fn shared() -> Arc<Blocklists> {
        let lists = lists(2);
        load(&lists, 0, "example.com\nboth.example.net");
        load(&lists, 1, "both.example.net");
        Arc::new(lists)
    }

    fn rules(raw: &[&str]) -> Vec<FilterRule> {
        raw.iter().map(|rule| rule.parse().unwrap()).collect()
    }

    #[test]
    fn policy_selects_lists() {
        let lists = shared();
        let all = BlocklistPolicy::all(Arc::clone(&lists));
        assert_eq!(all.blocked_by("both.example.net"), ["list0", "list1"]);
        assert_eq!(all.blocked_by("a.example.com"), ["list0"]);
        assert!(all.blocked_by("other.example.org").is_empty());
        assert!(Arc::ptr_eq(all.lists(), &lists));

        let second = BlocklistPolicy::new(Arc::clone(&lists), &["list1"]).unwrap();
        assert_eq!(second.blocked_by("both.example.net"), ["list1"]);
        assert!(second.blocked_by("example.com").is_empty());

        let none = BlocklistPolicy::new::<&str>(Arc::clone(&lists), &[]).unwrap();
        assert!(none.blocked_by("both.example.net").is_empty());

        assert_eq!(
            BlocklistPolicy::new(Arc::clone(&lists), &["list1", "nope"]),
            Err(BlocklistError::UnknownList("nope".into()))
        );

        // All 32 bits, and no list at all.
        let full = Arc::new(self::lists(MAX_LISTS));
        load(&full, 31, "example.com");
        assert_eq!(BlocklistPolicy::all(full).mask, u32::MAX);
        assert_eq!(BlocklistPolicy::all(Arc::new(self::lists(0))).mask, 0);
    }

    #[test]
    fn policy_exceptions_win_over_lists() {
        let policy = BlocklistPolicy::all(shared());
        let wildcard = policy.clone().with_exceptions(rules(&["*.example.com"]));
        assert_eq!(wildcard.check_host("a.example.com"), Ok(()));
        assert_eq!(wildcard.check_host("A.Example.com."), Ok(()));
        assert!(wildcard.check_host("example.com").is_err());

        let exact = policy.clone().with_exceptions(rules(&["example.com"]));
        assert_eq!(exact.check_host("example.com"), Ok(()));
        assert!(exact.check_host("a.example.com").is_err());

        // IP rules change nothing, not even one that covers every address.
        let ip = policy.with_exceptions(rules(&["0.0.0.0/0", "::/0"]));
        assert!(ip.check_host("example.com").is_err());
    }

    #[test]
    fn policy_reports_refusals_to_the_observer() {
        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        let sink = Arc::clone(&seen);
        let policy = BlocklistPolicy::all(shared())
            .with_exceptions(rules(&["ok.example.com"]))
            .with_observer(Arc::new(move |host, lists| {
                sink.lock().unwrap().push(format!("{host} {lists:?}"));
            }));

        assert_eq!(policy.blocked_by("both.example.net").len(), 2);
        assert_eq!(policy.check_host("other.example.org"), Ok(()));
        assert_eq!(policy.check_host("ok.example.com"), Ok(()));
        assert!(seen.lock().unwrap().is_empty());

        assert_eq!(
            policy.check_host("both.example.net"),
            Err(AccessDenied(
                "destination both.example.net is blocklisted by list0, list1".into()
            ))
        );
        assert_eq!(
            *seen.lock().unwrap(),
            [r#"both.example.net ["list0", "list1"]"#]
        );
    }

    #[test]
    fn policy_equality_and_debug() {
        let lists = shared();
        let policy = BlocklistPolicy::all(Arc::clone(&lists));
        assert_eq!(policy, policy.clone());
        assert_eq!(
            policy,
            BlocklistPolicy::new(Arc::clone(&lists), &["list1", "list0"]).unwrap()
        );
        assert_ne!(policy, BlocklistPolicy::all(shared()));
        assert_ne!(
            policy,
            BlocklistPolicy::new(Arc::clone(&lists), &["list0"]).unwrap()
        );
        let excepting = policy.clone().with_exceptions(rules(&["example.com"]));
        assert_ne!(policy, excepting);
        assert_eq!(
            excepting,
            policy.clone().with_exceptions(rules(&["example.com"]))
        );

        let observer: BlockObserver = Arc::new(|_, _| {});
        let observed = policy.clone().with_observer(Arc::clone(&observer));
        assert_ne!(policy, observed);
        assert_eq!(observed, policy.clone().with_observer(observer));
        assert_ne!(observed, policy.clone().with_observer(Arc::new(|_, _| {})));

        assert_eq!(
            format!("{:?}", excepting),
            "BlocklistPolicy { lists: [\"list0\", \"list1\"], exceptions: 1, observer: false }"
        );
    }
}
