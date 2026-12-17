//! Indexed-room ongoing monitoring, refusal cooldown, and link discovery.
//!
//! Covers two responsibilities for `[Room]` entries in the index:
//! 1. Periodic `atlasctl room-refresh` + content-safety recheck on every live
//!    indexed room via `atlasctl room-inspect --include-indexed`: quiet rooms
//!    with an unchanged full-snapshot BLAKE3 fingerprint skip at zero LLM token
//!    cost; rooms with new messages pass through chunked general-audience LLM
//!    safety checks and are immediately delisted (with a timed refusal cooldown)
//!    on failure.
//! 2. Link discovery (`?room=` and `open#`) from verified healthy rooms, ordered
//!    in per-member round-robin fairness under a per-source-room rolling 24h cap.

use super::*;

/// Default per-source-room rolling 24h cap on genuinely new discovery
/// candidates extracted from a healthy indexed River room.
pub(crate) const DEFAULT_ROOM_DAILY_CAP: usize = 8;

/// Default dedicated per-pass LLM attempt budget for indexed-room safety
/// rechecks (independent of Phase 2's `--max`, sharing `--daily-max` and
/// `--monthly-max`).
pub(crate) const DEFAULT_ROOM_MONITOR_MAX: usize = 10;

/// Default refusal cooldown for rooms refused by the safety gate or delisted on
/// room content recheck (30 days).
pub(crate) const DEFAULT_ROOM_REFUSAL_COOLDOWN_SECS: u64 = 30 * 86_400;

/// Default minimum interval (seconds) between `room-refresh` / re-inspecting an
/// indexed room in normal/daemon crawl runs (1 hour). Standalone `--room-monitor`
/// defaults to 0 (inspect every room immediately).
pub(crate) const DEFAULT_ROOM_MONITOR_INTERVAL_SECS: u64 = 3_600;

/// How long partial chunk-verification progress is retained before expiring (7 days).
const ROOM_PROGRESS_TTL_SECS: u64 = 7 * 86_400;

/// Consecutive content-dependent LLM failures (`LlmFailure::AboutText`,
/// `LlmFailure::Unsure`, or missing safety assessment) on the exact same room
/// fingerprint before the monitor stops billing, flags the room for curator
/// review, and stops vouching its links until its content changes.
const MAX_ROOM_CONTENT_FAILURES: u32 = 3;

/// Marker indicating an indexed room's safety check ran out of per-pass chunk
/// budget mid-room and should be deferred without burning a quarantine retry.
#[derive(Debug)]
pub(crate) struct RoomBudgetDeferred;

impl std::fmt::Display for RoomBudgetDeferred {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "room safety check deferred after exhausting per-chunk budget"
        )
    }
}

impl std::error::Error for RoomBudgetDeferred {}

pub(crate) fn effective_room_monitor_interval(cli: &Cli) -> u64 {
    cli.room_monitor_interval.unwrap_or(if cli.room_monitor {
        0
    } else {
        DEFAULT_ROOM_MONITOR_INTERVAL_SECS
    })
}

fn room_content_failure_backoff_secs(count: u32) -> u64 {
    match count {
        0 => 0,
        1 => 600,
        2 => 3_600,
        _ => u64::MAX,
    }
}

/// Full-text cryptographic fingerprint of a room's redacted snapshot (room name,
/// owner description, and every inspected public message, never truncated to
/// `LLM_TEXT_CHARS`).
pub(crate) fn room_fingerprint(clean_text: &str) -> String {
    blake3::hash(clean_text.as_bytes()).to_hex().to_string()
}

/// Split a room's full redacted snapshot into `<= max_chars`-character chunks
/// so `describe_llm` never silently drops older messages or the tail of a long
/// owner description. Every message chunk carries the room header prefix as
/// context, and if the header itself exceeds that prefix budget, full header
/// chunks are emitted first so every character of `clean_text` appears verbatim
/// in at least one chunk.
pub(crate) fn room_safety_chunks(clean_text: &str, max_chars: usize) -> Vec<String> {
    let max_chars = max_chars.max(64);
    if clean_text.chars().count() <= max_chars {
        return vec![clean_text.to_string()];
    }

    const MARKER: &str = "\nRecent messages:\n";
    if let Some((raw_header, raw_msgs)) = clean_text.split_once(MARKER) {
        let marker_chars = MARKER.chars().count();
        let header_budget = (max_chars / 2).saturating_sub(marker_chars).max(16);
        let raw_header_chars: Vec<char> = raw_header.chars().collect();
        let mut chunks: Vec<String> = Vec::new();
        if raw_header_chars.len() > header_budget {
            for piece in raw_header_chars.chunks(max_chars) {
                chunks.push(piece.iter().collect());
            }
        }
        let mut header: String = raw_header_chars.iter().take(header_budget).collect();
        header.push_str(MARKER);
        let header_chars = header.chars().count();
        let body_budget = max_chars.saturating_sub(header_chars).max(16);

        let mut cur = header.clone();
        let mut cur_body_chars = 0usize;

        for line in raw_msgs.lines() {
            let line_chars = line.chars().count();
            if line_chars > body_budget {
                if cur_body_chars > 0 {
                    chunks.push(cur);
                    cur = header.clone();
                    cur_body_chars = 0;
                }
                let chars: Vec<char> = line.chars().collect();
                for piece in chars.chunks(body_budget) {
                    let mut c = header.clone();
                    c.extend(piece);
                    chunks.push(c);
                }
                continue;
            }
            let sep_len = usize::from(cur_body_chars > 0);
            if cur_body_chars > 0 && cur_body_chars + sep_len + line_chars > body_budget {
                chunks.push(cur);
                cur = header.clone();
                cur_body_chars = 0;
            }
            if cur_body_chars > 0 {
                cur.push('\n');
                cur_body_chars += 1;
            }
            cur.push_str(line);
            cur_body_chars += line_chars;
        }
        if cur_body_chars > 0 || chunks.is_empty() {
            chunks.push(cur);
        }
        return chunks;
    }

    let chars: Vec<char> = clean_text.chars().collect();
    chars
        .chunks(max_chars)
        .map(|slice| slice.iter().collect())
        .collect()
}

/// Per-pass cap on automatic room removals: `explicit` if given, else
/// `max(1, 20% of indexed rooms)`. Protects small and large indices alike from
/// a model or prompt regression wiping the directory.
pub(crate) fn room_monitor_removal_cap(indexed_rooms: usize, explicit: Option<usize>) -> usize {
    explicit.unwrap_or_else(|| (indexed_rooms / 5).max(1))
}

fn is_blake3_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[derive(Debug, serde::Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum RoomInspectJson {
    InvalidOwner {
        reason: String,
    },
    AlreadyIndexed {
        subject_id: String,
    },
    Collision {
        reason: String,
    },
    Excluded {
        reason: String,
    },
    Eligible {
        name: String,
        #[serde(default)]
        configuration_version: Option<u32>,
        text: String,
        #[serde(default)]
        messages: Vec<String>,
        #[serde(default)]
        message_authors: Vec<Option<i64>>,
        #[serde(default)]
        subject_id: Option<String>,
        #[serde(default)]
        index_version: Option<u64>,
        #[serde(default)]
        truncated: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RoomContentFailure {
    fingerprint: String,
    count: u32,
    last_failed_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RoomChunkProgress {
    fingerprint: String,
    chunks_passed: usize,
    updated_at: u64,
}

/// Persistent local state for ongoing indexed-room monitoring:
/// - `refresh\t<unix>`: last successful `atlasctl room-refresh` timestamp
/// - `room\t<locator>\t<checked_at>\t<blake3_hex>`: last safety-checked full
///   snapshot fingerprint per live indexed room (quiet rooms spend zero tokens)
/// - `attempt\t<locator>\t<attempted_at>`: last attempted timestamp used for
///   fair rotation so budget-short or failing rooms never starve other rooms
/// - `progress\t<locator>\t<blake3_hex>\t<chunks_passed>\t<updated_at>`:
///   per-chunk verification checkpoint so multi-chunk rooms resume after budget
///   exhaustion or transient `atlasctl update` failure without re-billing
/// - `flagged\t<locator>\t<blake3_hex>`: fingerprint already flagged for curator
///   review (circuit breaker / truncated snapshot) so unchanged rooms do not
///   re-bill or spam duplicate `flagged-on-recheck` lines
/// - `ngflag\t<locator>\t<version>`: non-general live room version already
///   flagged for curator review (prevents auto-tombstoning curator rooms and
///   prevents duplicate decision log lines)
/// - `fail\t<locator>\t<blake3_hex>\t<count>\t<last_failed_at>`: consecutive
///   content-dependent safety-check failures on the same fingerprint
/// - `refusal\t<locator>\t<until_unix>`: refusal/delisting cooldown preventing
///   re-discovery and re-indexing of a refused or NSFW-delisted room
/// - `cap\t<owner>\t<ts1,ts2,...>`: rolling 24h timestamps of genuinely new
///   discovery candidates accepted from each healthy indexed source room
pub(crate) struct RoomMonitorState {
    path: PathBuf,
    last_refresh_at: Option<u64>,
    rooms: HashMap<String, (u64, String)>,
    attempted: HashMap<String, u64>,
    progress: HashMap<String, RoomChunkProgress>,
    flagged: HashMap<String, String>,
    flagged_not_general: HashMap<String, u64>,
    failures: HashMap<String, RoomContentFailure>,
    refusals: HashMap<String, u64>,
    daily_caps: HashMap<String, Vec<u64>>,
    staged_caps: HashMap<String, Vec<u64>>,
    dirty: bool,
}

impl RoomMonitorState {
    pub(crate) fn load(path: &Path, now: u64) -> Result<Self> {
        let mut st = Self {
            path: path.to_path_buf(),
            last_refresh_at: None,
            rooms: HashMap::new(),
            attempted: HashMap::new(),
            progress: HashMap::new(),
            flagged: HashMap::new(),
            flagged_not_general: HashMap::new(),
            failures: HashMap::new(),
            refusals: HashMap::new(),
            daily_caps: HashMap::new(),
            staged_caps: HashMap::new(),
            dirty: false,
        };
        let body = match fs::read_to_string(path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(st),
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("reading room monitor state {}", path.display()));
            }
        };
        let cutoff = now.saturating_sub(SPEND_WINDOW_SECS);
        let progress_cutoff = now.saturating_sub(ROOM_PROGRESS_TTL_SECS);
        for raw in body.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split('\t').collect();
            match parts.as_slice() {
                ["refresh", at_s] => {
                    if let Ok(at) = at_s.parse::<u64>() {
                        st.last_refresh_at =
                            Some(st.last_refresh_at.map_or(at, |prev| prev.max(at)));
                    }
                }
                ["room", loc, checked_s, fp_s] => {
                    let Ok(checked_at) = checked_s.parse::<u64>() else {
                        continue;
                    };
                    if is_blake3_hex(fp_s) {
                        st.rooms
                            .insert((*loc).to_string(), (checked_at, (*fp_s).to_string()));
                    } else {
                        st.dirty = true;
                    }
                }
                ["attempt", loc, at_s] => {
                    if let Ok(at) = at_s.parse::<u64>() {
                        st.attempted
                            .entry((*loc).to_string())
                            .and_modify(|cur| *cur = (*cur).max(at))
                            .or_insert(at);
                    }
                }
                ["progress", loc, fp_s, passed_s, at_s] => {
                    let (Ok(chunks_passed), Ok(updated_at)) =
                        (passed_s.parse::<usize>(), at_s.parse::<u64>())
                    else {
                        continue;
                    };
                    if chunks_passed > 0 && is_blake3_hex(fp_s) && updated_at > progress_cutoff {
                        st.progress.insert(
                            (*loc).to_string(),
                            RoomChunkProgress {
                                fingerprint: (*fp_s).to_string(),
                                chunks_passed,
                                updated_at,
                            },
                        );
                    } else {
                        st.dirty = true;
                    }
                }
                ["flagged", loc, fp_s] => {
                    if is_blake3_hex(fp_s) {
                        st.flagged.insert((*loc).to_string(), (*fp_s).to_string());
                    } else {
                        st.dirty = true;
                    }
                }
                ["ngflag", loc, ver_s] => {
                    if let Ok(ver) = ver_s.parse::<u64>() {
                        st.flagged_not_general.insert((*loc).to_string(), ver);
                    }
                }
                ["fail", loc, fp_s, count_s, last_s] => {
                    let (Ok(count), Ok(last_failed_at)) =
                        (count_s.parse::<u32>(), last_s.parse::<u64>())
                    else {
                        continue;
                    };
                    if count > 0 && is_blake3_hex(fp_s) {
                        st.failures.insert(
                            (*loc).to_string(),
                            RoomContentFailure {
                                fingerprint: (*fp_s).to_string(),
                                count,
                                last_failed_at,
                            },
                        );
                    }
                }
                ["refusal", loc, until_s] => {
                    let Ok(until) = until_s.parse::<u64>() else {
                        continue;
                    };
                    if until > now {
                        st.refusals
                            .entry((*loc).to_string())
                            .and_modify(|cur| *cur = (*cur).max(until))
                            .or_insert(until);
                    } else {
                        st.dirty = true;
                    }
                }
                ["cap", owner, ts_list] => {
                    let mut kept: Vec<u64> = ts_list
                        .split(',')
                        .filter_map(|s| s.parse::<u64>().ok())
                        .filter(|&ts| ts > cutoff)
                        .collect();
                    kept.sort_unstable();
                    if kept.is_empty() {
                        st.dirty = true;
                    } else {
                        st.daily_caps.insert((*owner).to_string(), kept);
                    }
                }
                _ => {}
            }
        }
        Ok(st)
    }

    pub(crate) fn save(&mut self) -> bool {
        if !self.dirty {
            return true;
        }
        let mut lines: Vec<String> = Vec::new();
        if let Some(at) = self.last_refresh_at {
            lines.push(format!("refresh\t{at}\n"));
        }
        for (loc, (checked_at, fp)) in &self.rooms {
            lines.push(format!("room\t{loc}\t{checked_at}\t{fp}\n"));
        }
        for (loc, at) in &self.attempted {
            lines.push(format!("attempt\t{loc}\t{at}\n"));
        }
        for (loc, p) in &self.progress {
            lines.push(format!(
                "progress\t{loc}\t{}\t{}\t{}\n",
                p.fingerprint, p.chunks_passed, p.updated_at
            ));
        }
        for (loc, fp) in &self.flagged {
            lines.push(format!("flagged\t{loc}\t{fp}\n"));
        }
        for (loc, ver) in &self.flagged_not_general {
            lines.push(format!("ngflag\t{loc}\t{ver}\n"));
        }
        for (loc, f) in &self.failures {
            lines.push(format!(
                "fail\t{loc}\t{}\t{}\t{}\n",
                f.fingerprint, f.count, f.last_failed_at
            ));
        }
        for (loc, until) in &self.refusals {
            lines.push(format!("refusal\t{loc}\t{until}\n"));
        }
        for (owner, ts) in &self.daily_caps {
            if ts.is_empty() {
                continue;
            }
            let joined: Vec<String> = ts.iter().map(|t| t.to_string()).collect();
            lines.push(format!("cap\t{owner}\t{}\n", joined.join(",")));
        }
        lines.sort();
        let body: String = lines.concat();
        let tmp = sibling_tmp(&self.path);
        let write_ok = (|| -> std::io::Result<()> {
            if let Some(parent) = self.path.parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = fs::create_dir_all(parent);
                }
            }
            use std::io::Write;
            let mut file = fs::File::create(&tmp)?;
            file.write_all(body.as_bytes())?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp, &self.path)?;
            if let Some(parent) = self.path.parent() {
                if let Ok(dir) = fs::File::open(parent) {
                    let _ = dir.sync_all();
                }
            }
            Ok(())
        })();
        if write_ok.is_ok() {
            self.dirty = false;
            true
        } else {
            let _ = fs::remove_file(&tmp);
            eprintln!(
                "warn: could not persist room monitor state {}",
                self.path.display()
            );
            false
        }
    }

    pub(crate) fn refresh_due(&self, now: u64, min_interval_secs: u64) -> bool {
        if min_interval_secs == 0 {
            return true;
        }
        self.last_refresh_at
            .is_none_or(|at| now.saturating_sub(at) >= min_interval_secs)
    }

    pub(crate) fn record_refresh(&mut self, now: u64) {
        if self.last_refresh_at != Some(now) {
            self.last_refresh_at = Some(now);
            self.dirty = true;
        }
    }

    fn last_checked_at(&self, locator: &str) -> Option<u64> {
        self.rooms.get(locator).map(|(at, _)| *at)
    }

    fn last_attempted_at(&self, locator: &str) -> Option<u64> {
        self.attempted.get(locator).copied()
    }

    fn rotation_key(&self, locator: &str) -> u64 {
        self.last_attempted_at(locator)
            .unwrap_or(0)
            .max(self.last_checked_at(locator).unwrap_or(0))
    }

    fn record_attempted(&mut self, locator: &str, now: u64) {
        let cur = self.attempted.get(locator).copied();
        if cur != Some(now) {
            self.attempted.insert(locator.to_string(), now);
            self.dirty = true;
        }
    }

    fn last_print(&self, locator: &str) -> Option<&str> {
        self.rooms.get(locator).map(|(_, fp)| fp.as_str())
    }

    fn chunk_progress(&self, locator: &str, fp: &str) -> usize {
        self.progress
            .get(locator)
            .filter(|p| p.fingerprint == fp)
            .map(|p| p.chunks_passed)
            .unwrap_or(0)
    }

    fn record_chunk_progress(&mut self, locator: &str, fp: &str, chunks_passed: usize, now: u64) {
        if chunks_passed == 0 {
            return;
        }
        let changed = self
            .progress
            .get(locator)
            .is_none_or(|p| p.fingerprint != fp || p.chunks_passed != chunks_passed);
        if changed {
            self.progress.insert(
                locator.to_string(),
                RoomChunkProgress {
                    fingerprint: fp.to_string(),
                    chunks_passed,
                    updated_at: now,
                },
            );
            self.dirty = true;
        }
    }

    fn flagged_print(&self, locator: &str) -> Option<&str> {
        self.flagged.get(locator).map(String::as_str)
    }

    fn record_flagged(&mut self, locator: &str, fp: &str) {
        if self.flagged.get(locator).map(String::as_str) != Some(fp) {
            self.flagged.insert(locator.to_string(), fp.to_string());
            self.dirty = true;
        }
    }

    fn is_not_general_flagged(&self, locator: &str, version: u64) -> bool {
        self.flagged_not_general.get(locator) == Some(&version)
    }

    fn record_not_general_flagged(&mut self, locator: &str, version: u64) {
        if self.flagged_not_general.get(locator) != Some(&version) {
            self.flagged_not_general
                .insert(locator.to_string(), version);
            self.dirty = true;
        }
    }

    fn clear_not_general_flagged(&mut self, locator: &str) {
        if self.flagged_not_general.remove(locator).is_some() {
            self.dirty = true;
        }
    }

    fn record_checked(&mut self, locator: &str, fp: String, now: u64) {
        self.rooms.insert(locator.to_string(), (now, fp));
        self.attempted.insert(locator.to_string(), now);
        self.failures.remove(locator);
        self.progress.remove(locator);
        self.flagged.remove(locator);
        self.flagged_not_general.remove(locator);
        self.dirty = true;
    }

    fn touch_checked_at(&mut self, locator: &str, now: u64) {
        if let Some((at, _)) = self.rooms.get_mut(locator) {
            if *at != now {
                *at = now;
                self.dirty = true;
            }
        }
        self.record_attempted(locator, now);
    }

    fn content_failure(&self, locator: &str, fp: &str) -> Option<&RoomContentFailure> {
        self.failures.get(locator).filter(|f| f.fingerprint == fp)
    }

    fn record_content_failure(&mut self, locator: &str, fp: &str, now: u64) -> u32 {
        let count = match self.failures.get(locator) {
            Some(prev) if prev.fingerprint == fp => prev.count.saturating_add(1),
            _ => 1,
        };
        self.failures.insert(
            locator.to_string(),
            RoomContentFailure {
                fingerprint: fp.to_string(),
                count,
                last_failed_at: now,
            },
        );
        self.attempted.insert(locator.to_string(), now);
        self.dirty = true;
        count
    }

    fn clear_content_failure(&mut self, locator: &str) {
        if self.failures.remove(locator).is_some() {
            self.dirty = true;
        }
    }

    fn remove_room(&mut self, locator: &str) {
        let changed = self.rooms.remove(locator).is_some()
            | self.attempted.remove(locator).is_some()
            | self.progress.remove(locator).is_some()
            | self.flagged.remove(locator).is_some()
            | self.flagged_not_general.remove(locator).is_some()
            | self.failures.remove(locator).is_some();
        if changed {
            self.dirty = true;
        }
    }

    fn prune_rooms(&mut self, live_room_locators: &HashSet<String>) {
        let before = (
            self.rooms.len(),
            self.attempted.len(),
            self.flagged.len(),
            self.flagged_not_general.len(),
            self.failures.len(),
        );
        self.rooms.retain(|loc, _| live_room_locators.contains(loc));
        self.attempted
            .retain(|loc, _| live_room_locators.contains(loc));
        self.flagged
            .retain(|loc, _| live_room_locators.contains(loc));
        self.flagged_not_general
            .retain(|loc, _| live_room_locators.contains(loc));
        self.failures
            .retain(|loc, _| live_room_locators.contains(loc));
        // NOTE: `progress` is NOT pruned against `live_room_locators` so a
        // not-yet-indexed room deferred mid-chunk in Phase 2 keeps its checkpoint
        // until it is indexed, refused, or expires (`ROOM_PROGRESS_TTL_SECS`).
        let after = (
            self.rooms.len(),
            self.attempted.len(),
            self.flagged.len(),
            self.flagged_not_general.len(),
            self.failures.len(),
        );
        if after != before {
            self.dirty = true;
        }
    }

    pub(crate) fn record_refusal(&mut self, locator: &str, until: u64) {
        let entry = self.refusals.entry(locator.to_string()).or_insert(0);
        if until > *entry {
            *entry = until;
            self.dirty = true;
        }
        if self.progress.remove(locator).is_some() {
            self.dirty = true;
        }
    }

    pub(crate) fn is_refused(&self, locator: &str, now: u64) -> bool {
        self.refusals.get(locator).is_some_and(|&until| until > now)
    }

    pub(crate) fn active_refusals(&self, now: u64) -> Vec<String> {
        self.refusals
            .iter()
            .filter(|(_, &until)| until > now)
            .map(|(loc, _)| loc.clone())
            .collect()
    }

    pub(crate) fn forget_refusal(&mut self, locator: &str) -> bool {
        if self.refusals.remove(locator).is_some() {
            self.dirty = true;
            true
        } else {
            false
        }
    }

    fn can_accept_candidate(&self, owner: &str, now: u64, cap: usize) -> bool {
        if cap == 0 {
            return false;
        }
        let cutoff = now.saturating_sub(SPEND_WINDOW_SECS);
        let persisted = self
            .daily_caps
            .get(owner)
            .map(|ts| ts.iter().filter(|&&t| t > cutoff).count())
            .unwrap_or(0);
        let staged = self
            .staged_caps
            .get(owner)
            .map(|ts| ts.iter().filter(|&&t| t > cutoff).count())
            .unwrap_or(0);
        persisted.saturating_add(staged) < cap
    }

    fn stage_candidate(&mut self, owner: &str, now: u64) {
        self.staged_caps
            .entry(owner.to_string())
            .or_default()
            .push(now);
    }

    fn commit_staged_caps(&mut self, now: u64) {
        if self.staged_caps.is_empty() {
            return;
        }
        let cutoff = now.saturating_sub(SPEND_WINDOW_SECS);
        for (owner, staged) in self.staged_caps.drain() {
            let entry = self.daily_caps.entry(owner).or_default();
            entry.retain(|&t| t > cutoff);
            entry.extend(staged.into_iter().filter(|&t| t > cutoff));
            self.dirty = true;
        }
    }

    fn discard_staged_caps(&mut self) {
        self.staged_caps.clear();
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct RoomMonitorConfig {
    pub(crate) daily_cap: usize,
    pub(crate) cooldown_secs: u64,
    pub(crate) max_removals: Option<usize>,
    pub(crate) min_interval_secs: u64,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct RoomMonitorSummary {
    pub(crate) rooms_seen: usize,
    pub(crate) quiet_skipped: usize,
    pub(crate) interval_skipped: usize,
    pub(crate) checked_llm: usize,
    pub(crate) delisted: usize,
    pub(crate) flagged: usize,
    pub(crate) excluded: usize,
    pub(crate) inconclusive: usize,
    pub(crate) skipped_no_key: usize,
    pub(crate) skipped_no_budget: usize,
    pub(crate) links_captured: usize,
    pub(crate) links_capped: usize,
}

/// Remove `target_canon` (and any stored spelling that maps to `target_canon`)
/// from both the in-memory `seen` set and the persisted `seen_path` file.
///
/// Called after a room is delisted and its timed refusal cooldown is persisted,
/// so the room can be reconsidered once its cooldown expires rather than being
/// permanently blocked by `crawler-seen.txt`.
pub(crate) fn remove_from_seen(
    seen_path: &Path,
    seen: &mut HashSet<String>,
    target_canon: &str,
    registry: &AppRegistryView,
) -> Result<usize> {
    let matches_target = |raw: &str| -> bool {
        let trimmed = raw.trim();
        if trimmed == target_canon {
            return true;
        }
        normalize_mapped(trimmed, registry)
            .map(|(c, _)| c == target_canon)
            .unwrap_or(false)
    };
    seen.retain(|s| !matches_target(s));
    let body = match fs::read_to_string(seen_path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => {
            return Err(e).with_context(|| format!("reading seen file {}", seen_path.display()));
        }
    };
    let mut dropped = 0usize;
    let kept: Vec<&str> = body
        .lines()
        .filter(|line| {
            if matches_target(line) {
                dropped += 1;
                false
            } else {
                true
            }
        })
        .collect();
    if dropped == 0 {
        return Ok(0);
    }
    let tmp = sibling_tmp(seen_path);
    let mut out = kept.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    let write_res = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut f = fs::File::create(&tmp)?;
        f.write_all(out.as_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, seen_path)?;
        if let Some(parent) = seen_path.parent() {
            if let Ok(dir) = fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("rewriting seen file {}", seen_path.display()));
    }
    Ok(dropped)
}

pub(crate) fn inspect_room_via_atlasctl_with_options(
    cli: &Cli,
    owner: &str,
    include_indexed: bool,
) -> Result<RoomInspectJson> {
    let mut cmd = Command::new(&cli.atlasctl);
    cmd.args(["--node", &cli.node]);
    if let Some(kd) = &cli.key_dir {
        cmd.args(["--key-dir", &kd.to_string_lossy()]);
    }
    cmd.arg("room-inspect");
    if include_indexed {
        cmd.arg("--include-indexed");
    }
    cmd.args(["--json", "--", owner]);
    let out = cmd
        .output()
        .with_context(|| "running atlasctl room-inspect")?;
    if !out.status.success() {
        bail!(
            "atlasctl room-inspect failed: {}",
            redact_secrets(String::from_utf8_lossy(&out.stderr).trim())
        );
    }
    serde_json::from_slice(&out.stdout).with_context(|| "atlasctl room-inspect output not json")
}

pub(crate) fn add_room_entry(
    cli: &Cli,
    owner: &str,
    loc: &str,
    d: &Described,
    expected_config_version: Option<u32>,
) -> Result<()> {
    let mut cmd = Command::new(&cli.atlasctl);
    cmd.args(["--node", &cli.node]);
    if let Some(kd) = &cli.key_dir {
        cmd.args(["--key-dir", &kd.to_string_lossy()]);
    }
    cmd.arg("room-add");
    cmd.arg("--require-listed");
    if let Some(cv) = expected_config_version {
        cmd.arg(format!("--expected-config-version={cv}"));
    }
    // `d.snippet` is deliberately NOT published on auto-added rooms: the safety
    // check inspects the owner's description and latest messages, so a one-off
    // LLM snippet can paraphrase the owner's description into the index (where
    // it would outlive edits; see FREENET.md and atlas#84).
    if !d.tags.is_empty() {
        let tags: Vec<String> = d
            .tags
            .iter()
            .map(|t| t.replace(',', " ").trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();
        if !tags.is_empty() {
            cmd.arg(format!("--tags={}", tags.join(",")));
        }
    }
    cmd.arg(format!("--landing={LANDING_FLAG}"));
    cmd.arg(format!("--adult-sections={ADULT_SECTIONS_FLAG}"));
    cmd.arg("--volatility=feed");
    cmd.arg(format!("--classifier={CLASSIFIER_ID}"));
    cmd.args(["--", owner]);
    let out = cmd.output().with_context(|| "running atlasctl room-add")?;
    if !out.status.success() {
        bail!(
            "atlasctl room-add failed: {}",
            redact_secrets(&String::from_utf8_lossy(&out.stderr))
        );
    }
    println!("added room: {loc}");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn index_room_locator(
    cli: &Cli,
    client: &reqwest::blocking::Client,
    key: Option<&str>,
    model: &str,
    canon_loc: &str,
    owner: &str,
    usage: &mut Option<Usage>,
    log: &mut DecisionLog,
    room_monitor: Option<&mut RoomMonitorState>,
    mut extra_budget: Option<(&mut Budget<'_>, &Prices)>,
    now: u64,
) -> Result<Verdict> {
    index_room_locator_with(
        cli.room_refusal_cooldown,
        key,
        canon_loc,
        owner,
        usage,
        log,
        room_monitor,
        now,
        |o| inspect_room_via_atlasctl_with_options(cli, o, false),
        |prev_usage| match extra_budget.as_mut() {
            Some((budget, prices)) => {
                budget.settle(prev_usage.map(|u| prices.cost(&u)));
                budget.try_take_extra_chunk()
            }
            None => Ok(()),
        },
        |loc, chunk, chunk_usage| {
            let api_key = key.ok_or_else(|| anyhow!("OPENAI_API_KEY not set"))?;
            describe_llm(client, api_key, model, loc, chunk, chunk_usage)
        },
        |o, loc, d, cv| add_room_entry(cli, o, loc, d, cv),
    )
}

#[allow(clippy::too_many_arguments)]
fn index_room_locator_with<FInspect, FReserveNext, FClassify, FAdd>(
    refusal_cooldown_secs: u64,
    key: Option<&str>,
    canon_loc: &str,
    owner: &str,
    usage: &mut Option<Usage>,
    log: &mut DecisionLog,
    mut room_monitor: Option<&mut RoomMonitorState>,
    now: u64,
    mut inspect_room: FInspect,
    mut reserve_next_chunk: FReserveNext,
    mut classify_chunk: FClassify,
    mut add_room: FAdd,
) -> Result<Verdict>
where
    FInspect: FnMut(&str) -> Result<RoomInspectJson>,
    FReserveNext: FnMut(Option<Usage>) -> Result<(), Denied>,
    FClassify: FnMut(&str, &str, &mut Option<Usage>) -> Result<Described>,
    FAdd: FnMut(&str, &str, &Described, Option<u32>) -> Result<()>,
{
    if let Some(rm) = room_monitor.as_deref() {
        if rm.is_refused(canon_loc, now) {
            eprintln!("  room {canon_loc} is under refusal cooldown; skipping");
            return Ok(Verdict::CooldownRefused);
        }
    }

    let (text, truncated, expected_config_version) = match inspect_room(owner)? {
        RoomInspectJson::AlreadyIndexed { subject_id } => {
            let safe_sid = redact_secrets(&subject_id);
            eprintln!("  room {canon_loc} is already indexed ({safe_sid}); skipping");
            if !log.record(
                canon_loc,
                Outcome::RoomNotEligible,
                &format!("already indexed as {safe_sid}"),
                now,
            ) {
                bail!(
                    "decision log unwritable; leaving {canon_loc} queued rather than \
                     refusing it with no record"
                );
            }
            return Ok(Verdict::Refused);
        }
        RoomInspectJson::InvalidOwner { reason } | RoomInspectJson::Collision { reason } => {
            let clean_reason = redact_secrets(&reason);
            eprintln!("  not indexed: {canon_loc} ({clean_reason})");
            if !log.record(canon_loc, Outcome::RoomNotEligible, &clean_reason, now) {
                bail!(
                    "decision log unwritable; leaving {canon_loc} queued rather than \
                     refusing it with no record"
                );
            }
            return Ok(Verdict::Refused);
        }
        RoomInspectJson::Excluded { reason } => {
            // Mutable owner setting (`listed == false`, `listed == None`,
            // `Private`, etc.): fail transiently so the room enters quarantine
            // backoff rather than `crawler-seen.txt` and is picked up once its
            // owner opts into listing (spending zero LLM tokens meanwhile).
            let clean_reason = redact_secrets(&reason);
            bail!("room is not currently eligible ({clean_reason})");
        }
        RoomInspectJson::Eligible {
            text,
            truncated,
            configuration_version,
            ..
        } => (text, truncated, configuration_version),
    };

    if truncated {
        bail!(
            "room {canon_loc} snapshot truncated (more visible messages than the \
             inspection window); refusing to auto-index unverified history"
        );
    }

    // Settle the safe-search rating BEFORE adding the room: an unclassified
    // room entry is hidden by safe search (atlas#87), and defaulting `general`
    // without rating the room's text would publish a safety claim nobody made.
    if key.is_none() {
        eprintln!("  no OPENAI_API_KEY: not indexing unrated room: {canon_loc}");
        bail!("OPENAI_API_KEY is required to safety-rate room {canon_loc}");
    }
    let clean_text = redact_secrets(&text);
    let current_fp = room_fingerprint(&clean_text);
    let chunks = room_safety_chunks(&clean_text, LLM_TEXT_CHARS);
    if chunks.is_empty() {
        bail!("empty room safety chunks for {canon_loc}");
    }
    // Resume across runs if a prior pass deferred mid-room on budget. If all
    // chunks already passed (e.g. `add_room` failed transiently), re-run only
    // the final chunk so we still have `tags` for `add_room`.
    let saved_progress = room_monitor
        .as_deref()
        .map(|rm| rm.chunk_progress(canon_loc, &current_fp))
        .unwrap_or(0);
    let start_chunk = saved_progress.min(chunks.len().saturating_sub(1));

    let mut primary_desc: Option<Described> = None;
    for (classified_this_call, (idx, chunk)) in
        chunks.iter().enumerate().skip(start_chunk).enumerate()
    {
        if classified_this_call > 0 && reserve_next_chunk(usage.take()).is_err() {
            return Err(RoomBudgetDeferred.into());
        }
        let mut chunk_usage: Option<Usage> = None;
        let res = classify_chunk(canon_loc, chunk, &mut chunk_usage);
        *usage = chunk_usage;
        let desc = res?;
        let a = desc
            .assessment
            .as_ref()
            .ok_or_else(|| anyhow!("missing room safety assessment"))?;
        if let Admission::Refuse(outcome) = a.admit() {
            let evidence = a.evidence_for(outcome);
            let sep = if evidence.is_empty() { "" } else { ": " };
            eprintln!("  {}: {canon_loc}{sep}{evidence}", outcome.refusal_line());
            if !log.record(canon_loc, outcome, &evidence, now) {
                bail!(
                    "decision log unwritable; leaving {canon_loc} queued rather than \
                     refusing it with no record"
                );
            }
            if let Some(rm) = room_monitor.as_deref_mut() {
                rm.record_refusal(canon_loc, now.saturating_add(refusal_cooldown_secs));
                if !rm.save() {
                    bail!(
                        "room monitor state unwritable; leaving {canon_loc} queued rather \
                         than refusing it without a cooldown"
                    );
                }
                return Ok(Verdict::CooldownRefused);
            }
            return Ok(Verdict::Refused);
        }
        if primary_desc.is_none() {
            primary_desc = Some(desc);
        }
        if let Some(rm) = room_monitor.as_deref_mut() {
            rm.record_chunk_progress(canon_loc, &current_fp, idx + 1, now);
            rm.save();
        }
    }
    let desc = primary_desc.ok_or_else(|| anyhow!("empty room safety chunks for {canon_loc}"))?;

    add_room(owner, canon_loc, &desc, expected_config_version)?;
    if let Some(rm) = room_monitor {
        rm.record_checked(canon_loc, current_fp, now);
        rm.save();
    }
    let _ = log.record(canon_loc, Outcome::Indexed, "volatility=feed", now);
    Ok(Verdict::Indexed)
}

/// Tombstone `subject` at `cur_version + 1` and verify from the live index that
/// the tombstone actually took effect (catching concurrent version bumps where
/// `atlasctl remove` exits 0 but the contract discards the stale tombstone).
fn atlasctl_remove_and_verify(
    cli: &Cli,
    subject: &str,
    cur_version: u64,
    expect_other_live: bool,
) -> Result<()> {
    atlasctl_remove(cli, subject, cur_version)?;
    let live_after = fetch_live_index(cli)
        .with_context(|| format!("verifying tombstone for {subject} against live index"))?;
    if expect_other_live && live_after.is_empty() {
        bail!(
            "live index read back EMPTY while verifying tombstone for {subject}; \
             cannot confirm removal"
        );
    }
    if let Some(still) = live_after.iter().find(|e| e.subject_id == subject) {
        bail!(
            "tombstone for {subject} at v{} did not take effect (still live at v{})",
            cur_version.saturating_add(1),
            still.version
        );
    }
    Ok(())
}

/// Run `atlasctl room-refresh` so indexed rooms that went private, disabled
/// `listed` / `public_admission`, went unreachable (>24h), or renamed are
/// updated or delisted on schedule.
pub(crate) fn run_room_refresh(cli: &Cli) -> Result<String> {
    let mut cmd = Command::new(&cli.atlasctl);
    cmd.args(["--node", &cli.node]);
    if let Some(kd) = &cli.key_dir {
        cmd.args(["--key-dir", &kd.to_string_lossy()]);
    }
    cmd.arg("room-refresh");
    let out = cmd
        .output()
        .with_context(|| "running atlasctl room-refresh")?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let detail = if stderr.trim().is_empty() {
            stdout.trim()
        } else {
            stderr.trim()
        };
        bail!("atlasctl room-refresh failed: {}", redact_secrets(detail));
    }
    Ok(stdout)
}

/// Re-stamp general-audience classification on an opt-in indexed room whose
/// `class` was cleared by `room-refresh` after an owner rename, once the room
/// monitor's LLM safety recheck has verified the renamed room's content.
fn atlasctl_reclassify_room(cli: &Cli, subject: &str, cur_version: u64) -> Result<()> {
    let mut cmd = Command::new(&cli.atlasctl);
    cmd.args(["--node", &cli.node]);
    if let Some(kd) = &cli.key_dir {
        cmd.args(["--key-dir", &kd.to_string_lossy()]);
    }
    cmd.arg("update");
    cmd.arg(format!("--subject={subject}"));
    cmd.arg(format!("--cur-version={cur_version}"));
    cmd.arg(format!("--landing={LANDING_FLAG}"));
    cmd.arg(format!("--adult-sections={ADULT_SECTIONS_FLAG}"));
    cmd.arg(format!("--classifier={CLASSIFIER_ID}"));
    let out = cmd
        .output()
        .with_context(|| "running atlasctl update for room reclassification")?;
    if !out.status.success() {
        bail!(
            "atlasctl update failed: {}",
            redact_secrets(String::from_utf8_lossy(&out.stderr).trim())
        );
    }
    Ok(())
}

/// Extract normalized candidate links from a verified room's messages in
/// per-member round-robin order so one spammy member cannot exhaust the room's
/// 24h discovery cap ahead of other members.
pub(crate) fn room_candidates_fair_order(
    messages: &[String],
    message_authors: &[Option<i64>],
    registry: &AppRegistryView,
) -> Vec<(String, &'static str)> {
    let mut author_order: Vec<String> = Vec::new();
    let mut by_author: HashMap<String, std::collections::VecDeque<(String, &'static str)>> =
        HashMap::new();
    for (idx, msg) in messages.iter().enumerate() {
        let author = message_authors
            .get(idx)
            .copied()
            .flatten()
            .map(|id| format!("author:{id}"))
            .unwrap_or_else(|| format!("msg:{idx}"));
        let links: Vec<(String, &'static str)> = scan_urls(msg)
            .into_iter()
            .map(|(raw_loc, kind)| (map_or_collapse(raw_loc, registry), kind))
            .collect();
        if links.is_empty() {
            continue;
        }
        if !by_author.contains_key(&author) {
            author_order.push(author.clone());
        }
        by_author.entry(author).or_default().extend(links);
    }
    let mut ordered = Vec::new();
    loop {
        let mut progressed = false;
        for author in &author_order {
            if let Some(q) = by_author.get_mut(author) {
                if let Some(item) = q.pop_front() {
                    ordered.push(item);
                    progressed = true;
                }
            }
        }
        if !progressed {
            break;
        }
    }
    ordered
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn monitor_indexed_rooms(
    cli: &Cli,
    live: &[LiveEntry],
    registry: &AppRegistryView,
    client: &reqwest::blocking::Client,
    api_key: Option<&str>,
    model: &str,
    now: u64,
    seen_path: &Path,
    seen: &mut HashSet<String>,
    suppressed_discovered: &mut HashSet<String>,
    pending: &mut Pending,
    quarantine: &mut Quarantine,
    decisions: &mut DecisionLog,
    monitor: &mut RoomMonitorState,
    budget: &mut Budget,
    prices: &Prices,
) -> RoomMonitorSummary {
    let cfg = RoomMonitorConfig {
        daily_cap: cli.room_daily_cap,
        cooldown_secs: cli.room_refusal_cooldown,
        max_removals: cli.room_monitor_max_removals,
        min_interval_secs: effective_room_monitor_interval(cli),
    };
    let expect_other_live = live.len() > 1;
    monitor_indexed_rooms_with(
        live,
        registry,
        api_key,
        cfg,
        now,
        suppressed_discovered,
        pending,
        quarantine,
        decisions,
        monitor,
        budget,
        prices,
        |owner| inspect_room_via_atlasctl_with_options(cli, owner, true),
        |loc, text, usage| {
            let key = api_key.ok_or_else(|| anyhow!("OPENAI_API_KEY not set"))?;
            describe_llm(client, key, model, loc, text, usage)
        },
        |subject, version| atlasctl_remove_and_verify(cli, subject, version, expect_other_live),
        |subject, version| atlasctl_reclassify_room(cli, subject, version),
        |loc| {
            if let Err(err) = remove_from_seen(seen_path, seen, loc, registry) {
                eprintln!(
                    "warn: room monitor: could not remove delisted {loc} from {}: {err:#}",
                    seen_path.display()
                );
            }
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn monitor_indexed_rooms_with<FInspect, FClassify, FRemove, FReclassify, FClearSeen>(
    live: &[LiveEntry],
    registry: &AppRegistryView,
    api_key: Option<&str>,
    cfg: RoomMonitorConfig,
    now: u64,
    suppressed_discovered: &mut HashSet<String>,
    pending: &mut Pending,
    quarantine: &mut Quarantine,
    decisions: &mut DecisionLog,
    monitor: &mut RoomMonitorState,
    budget: &mut Budget,
    prices: &Prices,
    mut inspect_room: FInspect,
    mut classify_room: FClassify,
    mut remove_room: FRemove,
    mut reclassify_room: FReclassify,
    mut clear_seen: FClearSeen,
) -> RoomMonitorSummary
where
    FInspect: FnMut(&str) -> Result<RoomInspectJson>,
    FClassify: FnMut(&str, &str, &mut Option<Usage>) -> Result<Described>,
    FRemove: FnMut(&str, u64) -> Result<()>,
    FReclassify: FnMut(&str, u64) -> Result<()>,
    FClearSeen: FnMut(&str),
{
    let mut summary = RoomMonitorSummary::default();
    let mut live_locators: HashSet<String> = HashSet::new();
    let mut live_rooms: Vec<(&LiveEntry, &str)> = Vec::new();
    let mut live_room_locators: HashSet<String> = HashSet::new();
    for e in live {
        live_locators.insert(e.locator.clone());
        if let Some(mapped) = registry.map_locator(&e.locator) {
            live_locators.insert(mapped);
        }
        if e.kind.as_deref() == Some("Room") {
            if let Some(owner) = e.locator.strip_prefix("app:river/") {
                live_room_locators.insert(e.locator.clone());
                live_rooms.push((e, owner));
            }
        }
    }
    // Check least-recently-attempted/checked rooms first (tie-broken by locator)
    // so a budget-short or transiently failing room never starves other rooms.
    live_rooms.sort_by(|a, b| {
        let at_a = monitor.rotation_key(&a.0.locator);
        let at_b = monitor.rotation_key(&b.0.locator);
        at_a.cmp(&at_b).then_with(|| a.0.locator.cmp(&b.0.locator))
    });
    monitor.prune_rooms(&live_room_locators);
    summary.rooms_seen = live_rooms.len();

    let removal_limit = room_monitor_removal_cap(live_rooms.len(), cfg.max_removals);
    let mut removals_this_pass = 0usize;
    let mut llm_unavailable = false;

    // Shared removal helper enforcing the per-pass circuit breaker and audit
    // log writability before performing an irreversible tombstone.
    let mut try_delist = |e: &LiveEntry,
                          current_fp: &str,
                          outcome: Outcome,
                          reason: &str,
                          summary: &mut RoomMonitorSummary,
                          monitor: &mut RoomMonitorState,
                          pending: &mut Pending,
                          quarantine: &mut Quarantine,
                          decisions: &mut DecisionLog,
                          suppressed_discovered: &mut HashSet<String>,
                          clear_seen: &mut FClearSeen| {
        if decisions.broken {
            eprintln!(
                "  room monitor: {} failed safety gate ({reason}) but decision log is \
                 unwritable; refusing irreversible removal",
                e.locator
            );
            monitor.record_attempted(&e.locator, now);
            summary.inconclusive += 1;
            return;
        }
        if removals_this_pass >= removal_limit {
            if monitor.flagged_print(&e.locator) != Some(current_fp) {
                eprintln!(
                    "warn: room monitor: removal cap ({removal_limit}) reached; flagging {} ({}) \
                     instead of removing ({reason})",
                    e.locator, e.subject_id
                );
                let flag_reason = format!("removal cap reached ({removal_limit}): {reason}");
                let _ = decisions.record(&e.locator, Outcome::FlaggedOnRecheck, &flag_reason, now);
                monitor.record_flagged(&e.locator, current_fp);
                monitor.record_attempted(&e.locator, now);
                monitor.save();
            }
            summary.flagged += 1;
            return;
        }
        match remove_room(&e.subject_id, e.version) {
            Ok(()) => {
                removals_this_pass += 1;
                eprintln!(
                    "  room monitor: delisted {} ({}): {reason}",
                    e.locator, e.subject_id
                );
                if !decisions.record(&e.locator, outcome, reason, now) {
                    eprintln!(
                        "error: room monitor: delisted {} ({}) but decision log append failed",
                        e.locator, e.subject_id
                    );
                }
                monitor.record_refusal(&e.locator, now.saturating_add(cfg.cooldown_secs));
                monitor.remove_room(&e.locator);
                let cooldown_saved = monitor.save();
                if cooldown_saved {
                    // Only clear permanent `seen` AFTER the timed refusal
                    // cooldown is safely persisted on disk.
                    clear_seen(&e.locator);
                }
                pending.remove(&e.locator);
                quarantine.forget(&e.locator);
                suppressed_discovered.insert(e.locator.clone());
                summary.delisted += 1;
            }
            Err(err) => {
                eprintln!(
                    "  room monitor: {} failed safety gate ({reason}) but atlasctl remove \
                     failed: {err:#} (will retry next pass)",
                    e.locator
                );
                monitor.record_attempted(&e.locator, now);
                summary.inconclusive += 1;
            }
        }
    };

    for (e, owner) in live_rooms {
        monitor.save();

        // A room already published as non-general must NOT spend LLM tokens,
        // vouch links, or auto-tombstone curator-managed entries: flag it at
        // most once per published version so a curator can handle it via
        // `--not-general-tombstone` or `atlasctl remove`.
        if live_entry_not_general(e) {
            if !monitor.is_not_general_flagged(&e.locator, e.version) {
                let reason = format!(
                    "room v{} is published as not general (curator review / --not-general-tombstone)",
                    e.version
                );
                eprintln!(
                    "warn: room monitor: {} ({}): {reason}",
                    e.locator, e.subject_id
                );
                if !decisions.broken {
                    let _ = decisions.record(&e.locator, Outcome::FlaggedOnRecheck, &reason, now);
                    monitor.record_not_general_flagged(&e.locator, e.version);
                    monitor.record_attempted(&e.locator, now);
                    monitor.save();
                }
            }
            summary.flagged += 1;
            continue;
        }
        monitor.clear_not_general_flagged(&e.locator);

        // Only crawler-added opt-in rooms (`ext.sb == "o"`) whose `class` was
        // cleared by `room-refresh` after an owner rename are reclassified here;
        // a curator room left intentionally unclassified stays curator-managed.
        let needs_reclassify = e.opt_in_room && !e.has_class;
        if !needs_reclassify && cfg.min_interval_secs > 0 {
            if let Some(last_at) = monitor.last_checked_at(&e.locator) {
                if now.saturating_sub(last_at) < cfg.min_interval_secs {
                    summary.interval_skipped += 1;
                    continue;
                }
            }
        }

        let (
            inspected_name,
            text,
            messages,
            message_authors,
            inspected_sid,
            inspected_ver,
            truncated,
        ) = match inspect_room(owner) {
            Ok(RoomInspectJson::Eligible {
                name,
                text,
                messages,
                message_authors,
                subject_id,
                index_version,
                truncated,
                ..
            }) => (
                name,
                text,
                messages,
                message_authors,
                subject_id,
                index_version,
                truncated,
            ),
            Ok(RoomInspectJson::Excluded { reason }) => {
                eprintln!(
                    "  room monitor: {} currently excluded ({}); stopping link vouching",
                    e.locator,
                    redact_secrets(&reason)
                );
                monitor.record_attempted(&e.locator, now);
                summary.excluded += 1;
                continue;
            }
            Ok(
                RoomInspectJson::InvalidOwner { reason } | RoomInspectJson::Collision { reason },
            ) => {
                eprintln!(
                    "  room monitor: {} skipped ({})",
                    e.locator,
                    redact_secrets(&reason)
                );
                monitor.record_attempted(&e.locator, now);
                summary.inconclusive += 1;
                continue;
            }
            Ok(RoomInspectJson::AlreadyIndexed { .. }) => {
                eprintln!(
                    "  room monitor: {} returned unexpected AlreadyIndexed",
                    e.locator
                );
                monitor.record_attempted(&e.locator, now);
                summary.inconclusive += 1;
                continue;
            }
            Err(err) => {
                eprintln!(
                    "  room monitor: {} inspect failed (inconclusive): {err:#}",
                    e.locator
                );
                monitor.record_attempted(&e.locator, now);
                summary.inconclusive += 1;
                continue;
            }
        };

        if inspected_sid
            .as_deref()
            .is_some_and(|sid| sid != e.subject_id)
            || inspected_ver.is_some_and(|ver| ver != e.version)
        {
            eprintln!(
                "  room monitor: {} index entry changed between show ({}@v{}) and \
                 room-inspect ({:?}@v{:?}); deferring to next pass",
                e.locator, e.subject_id, e.version, inspected_sid, inspected_ver
            );
            monitor.record_attempted(&e.locator, now);
            summary.inconclusive += 1;
            continue;
        }

        let clean_text = redact_secrets(&text);
        let current_fp = room_fingerprint(&clean_text);
        if monitor.flagged_print(&e.locator) == Some(current_fp.as_str()) {
            // Already flagged for curator review on this exact snapshot (e.g.,
            // removal cap tripped, flag-only mode, or truncated snapshot): do
            // not re-bill, do not duplicate decision log lines, and do not
            // vouch links until content changes or a curator intervenes.
            summary.flagged += 1;
            continue;
        }

        if !needs_reclassify
            && !truncated
            && monitor.last_print(&e.locator) == Some(current_fp.as_str())
        {
            monitor.touch_checked_at(&e.locator, now);
            summary.quiet_skipped += 1;
        } else {
            if let Some(fail) = monitor.content_failure(&e.locator, &current_fp) {
                if fail.count >= MAX_ROOM_CONTENT_FAILURES {
                    // Already failed MAX_ROOM_CONTENT_FAILURES times on this
                    // exact snapshot: stop billing and stop vouching links
                    // until the room's content changes.
                    summary.flagged += 1;
                    continue;
                }
                let wait_until = fail
                    .last_failed_at
                    .saturating_add(room_content_failure_backoff_secs(fail.count));
                if now < wait_until {
                    summary.inconclusive += 1;
                    continue;
                }
            }
            let chunks = room_safety_chunks(&clean_text, LLM_TEXT_CHARS);
            let start_chunk = monitor.chunk_progress(&e.locator, &current_fp);
            if start_chunk < chunks.len() {
                if api_key.is_none() {
                    eprintln!(
                        "  room monitor: {} has new/unchecked content but OPENAI_API_KEY is unset; \
                         skipping safety check and link vouching",
                        e.locator
                    );
                    summary.skipped_no_key += 1;
                    continue;
                }
                if llm_unavailable {
                    summary.inconclusive += 1;
                    continue;
                }
            }
            let mut room_safe = true;
            for (chunk_idx, chunk) in chunks.iter().enumerate().skip(start_chunk) {
                let take_res = if chunk_idx == start_chunk {
                    budget.try_take(&e.locator)
                } else {
                    budget.try_take_extra_chunk()
                };
                if take_res.is_err() {
                    eprintln!(
                        "  room monitor: {} budget exhausted ({}) at chunk {}/{}; skipping safety \
                         recheck and link vouching",
                        e.locator,
                        budget.why_exhausted(),
                        chunk_idx + 1,
                        chunks.len()
                    );
                    if chunk_idx > start_chunk {
                        // Rotate behind unattempted rooms on the next pass only
                        // when this room actually consumed budget here.
                        monitor.record_attempted(&e.locator, now);
                    }
                    summary.skipped_no_budget += 1;
                    room_safe = false;
                    break;
                }
                let mut usage: Option<Usage> = None;
                let res = classify_room(&e.locator, chunk, &mut usage);
                budget.settle(usage.map(|u| prices.cost(&u)));
                let desc = match res {
                    Ok(d) => d,
                    Err(err) => {
                        match classify_llm_failure(&err) {
                            LlmFailure::Ours => {
                                eprintln!(
                                    "  room monitor: {} safety recheck failed transiently: {err:#} (pausing model calls for this pass)",
                                    e.locator
                                );
                                llm_unavailable = true;
                                monitor.record_attempted(&e.locator, now);
                                summary.inconclusive += 1;
                            }
                            LlmFailure::AboutText | LlmFailure::Unsure => {
                                let count =
                                    monitor.record_content_failure(&e.locator, &current_fp, now);
                                monitor.save();
                                if count >= MAX_ROOM_CONTENT_FAILURES {
                                    let reason = format!(
                                        "room safety check failed {count} times on unchanged \
                                         content ({err:#}); stopped retrying until content changes"
                                    );
                                    eprintln!("warn: room monitor: {}: {reason}", e.locator);
                                    let _ = decisions.record(
                                        &e.locator,
                                        Outcome::FlaggedOnRecheck,
                                        &reason,
                                        now,
                                    );
                                    summary.flagged += 1;
                                } else {
                                    eprintln!(
                                        "  room monitor: {} safety recheck failed ({count}/{}, \
                                         backing off): {err:#}",
                                        e.locator, MAX_ROOM_CONTENT_FAILURES
                                    );
                                    summary.inconclusive += 1;
                                }
                            }
                        }
                        room_safe = false;
                        break;
                    }
                };
                summary.checked_llm += 1;
                let Some(a) = desc.assessment.as_ref() else {
                    let count = monitor.record_content_failure(&e.locator, &current_fp, now);
                    monitor.save();
                    if count >= MAX_ROOM_CONTENT_FAILURES {
                        let reason = format!(
                            "room safety check returned no assessment {count} times on unchanged \
                             content; stopped retrying until content changes"
                        );
                        eprintln!("warn: room monitor: {}: {reason}", e.locator);
                        let _ =
                            decisions.record(&e.locator, Outcome::FlaggedOnRecheck, &reason, now);
                        summary.flagged += 1;
                    } else {
                        eprintln!(
                            "  room monitor: {} missing safety assessment ({count}/{}, \
                             backing off); leaving unverified",
                            e.locator, MAX_ROOM_CONTENT_FAILURES
                        );
                        summary.inconclusive += 1;
                    }
                    room_safe = false;
                    break;
                };
                if let Admission::Refuse(outcome) = a.admit() {
                    let evidence = a.evidence_for(outcome);
                    let reason = if evidence.is_empty() {
                        "delisted on room recheck".to_string()
                    } else {
                        format!("delisted on room recheck: {evidence}")
                    };
                    try_delist(
                        e,
                        &current_fp,
                        outcome,
                        &reason,
                        &mut summary,
                        monitor,
                        pending,
                        quarantine,
                        decisions,
                        suppressed_discovered,
                        &mut clear_seen,
                    );
                    room_safe = false;
                    break;
                }
                // Checkpoint this chunk so a later budget exhaustion or
                // transient `reclassify_room` error does not re-bill it.
                monitor.record_chunk_progress(&e.locator, &current_fp, chunk_idx + 1, now);
                monitor.save();
            }
            if !room_safe {
                // Never vouch links from a room that failed or could not complete
                // the full-snapshot safety check.
                continue;
            }
            if truncated {
                // Every inspected message passed safety, but older visible
                // messages were dropped by the inspection window: never vouch
                // links or auto-reclassify an incomplete room snapshot.
                let reason =
                    "room snapshot truncated (more visible messages than inspection window); \
                     skipping link vouching and auto-reclassification";
                eprintln!("warn: room monitor: {}: {reason}", e.locator);
                if !decisions.broken {
                    let _ = decisions.record(&e.locator, Outcome::FlaggedOnRecheck, reason, now);
                }
                monitor.clear_content_failure(&e.locator);
                monitor.record_flagged(&e.locator, &current_fp);
                monitor.record_attempted(&e.locator, now);
                monitor.save();
                summary.flagged += 1;
                continue;
            }
            if needs_reclassify {
                // Rename TOCTOU guard: only re-stamp `class` when the name the
                // safety model just checked still matches the title published
                // on the live index entry (otherwise the room renamed again
                // between `room-refresh` and `room-inspect`).
                if e.title.as_deref() != Some(inspected_name.as_str()) {
                    eprintln!(
                        "  room monitor: {} title changed between room-refresh ({:?}) and \
                         room-inspect ({:?}); deferring reclassification to next pass",
                        e.locator, e.title, inspected_name
                    );
                    monitor.record_attempted(&e.locator, now);
                    summary.inconclusive += 1;
                    continue;
                }
                if let Err(err) = reclassify_room(&e.subject_id, e.version) {
                    eprintln!(
                        "  room monitor: {} passed safety recheck after rename but atlasctl \
                         update failed: {err:#} (will retry next pass without re-billing)",
                        e.locator
                    );
                    monitor.record_attempted(&e.locator, now);
                    summary.inconclusive += 1;
                    continue;
                }
            }
            monitor.clear_content_failure(&e.locator);
            monitor.record_checked(&e.locator, current_fp, now);
            monitor.save();
        }

        // Healthy indexed room (every visible message in the room verified):
        // extract `?room=` and `open#` links in per-member round-robin order
        // under the per-room rolling 24h cap.
        let author_key = format!("room:{owner}");
        let mut added_here: Vec<String> = Vec::new();
        for (loc, kind) in room_candidates_fair_order(&messages, &message_authors, registry) {
            if loc == e.locator
                || live_locators.contains(&loc)
                || suppressed_discovered.contains(&loc)
                || monitor.is_refused(&loc, now)
                || pending.contains(&loc)
            {
                continue;
            }
            if !monitor.can_accept_candidate(owner, now, cfg.daily_cap) {
                summary.links_capped += 1;
                continue;
            }
            if pending.add(&loc, kind, &author_key) {
                monitor.stage_candidate(owner, now);
                added_here.push(loc);
            }
        }
        if !added_here.is_empty() {
            if pending.save() {
                monitor.commit_staged_caps(now);
                monitor.save();
                summary.links_captured += added_here.len();
            } else {
                for loc in &added_here {
                    pending.remove(loc);
                }
                monitor.discard_staged_caps();
                eprintln!(
                    "warn: room monitor: pending queue unwritable after scanning {}; \
                     discarding {} uncommitted link(s) without burning discovery cap",
                    e.locator,
                    added_here.len()
                );
            }
        }
    }
    let _ = monitor.save();
    summary
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_standalone_room_monitor(
    cli: &Cli,
    seen_path: &Path,
    pending_path: &Path,
    quarantine_path: &Path,
    decisions_path: &Path,
    fingerprints_path: &Path,
    duplicates_path: &Path,
    room_monitor_path: &Path,
    budget: &mut Budget,
    prices: &Prices,
    now: u64,
    crawler_service_active: &dyn Fn() -> bool,
) -> Result<()> {
    if crawler_service_active() {
        bail!(
            "{CRAWLER_SERVICE} is active; stop it before running --room-monitor \
             so two processes do not race on crawler state files"
        );
    }
    let mut seen = load_seen(seen_path);
    let mut pending = Pending::load(pending_path);
    let (mut quarantine, released, decided) = Quarantine::load(quarantine_path, now, &seen);
    let mut decisions = DecisionLog::open(decisions_path);
    retire_decided_quarantine(&decided, seen_path, &mut seen, &mut decisions, now);
    let (requeued, held_back) =
        requeue_released(released, &seen, &mut pending, &mut quarantine, now);
    if requeued > 0 {
        eprintln!("released {requeued} locator(s) from quarantine for retry");
    }
    if held_back > 0 {
        eprintln!("warn: {held_back} released locator(s) did not fit the queue: kept quarantined");
    }
    let dedup = DedupState::new(fingerprints_path, duplicates_path);
    let mut room_monitor = RoomMonitorState::load(room_monitor_path, now)?;
    let mut suppressed_discovered = capture_filter(&seen, &quarantine);
    for refused_loc in room_monitor.active_refusals(now) {
        suppressed_discovered.insert(refused_loc);
    }
    suppressed_discovered.extend(dedup.held_locators());

    let rm_interval = effective_room_monitor_interval(cli);
    if room_monitor.refresh_due(now, rm_interval) {
        match run_room_refresh(cli) {
            Ok(out) => {
                room_monitor.record_refresh(now);
                room_monitor.save();
                let trimmed = out.trim();
                if !trimmed.is_empty() {
                    for line in trimmed.lines() {
                        eprintln!("room-refresh: {}", redact_secrets(line));
                    }
                }
            }
            Err(e) => {
                eprintln!("warn: room-refresh failed (continuing with monitor pass): {e:#}");
            }
        }
    }
    let registry = AppRegistryView::load(cli);
    let live = fetch_live_index(cli)?;
    let key = std::env::var("OPENAI_API_KEY")
        .ok()
        .filter(|k| !k.is_empty());
    let model = std::env::var("ATLAS_LLM_MODEL")
        .ok()
        .filter(|m| !m.is_empty())
        .unwrap_or_else(|| DEFAULT_LLM_MODEL.to_string());
    let client = http_client()?;

    let summary = monitor_indexed_rooms(
        cli,
        &live,
        &registry,
        &client,
        key.as_deref(),
        &model,
        now,
        seen_path,
        &mut seen,
        &mut suppressed_discovered,
        &mut pending,
        &mut quarantine,
        &mut decisions,
        &mut room_monitor,
        budget,
        prices,
    );
    if !pending.save() {
        bail!("pending queue could not be persisted after room monitor pass");
    }
    if !quarantine.save() {
        eprintln!("warn: quarantine could not be persisted after room monitor pass");
    }
    if !room_monitor.save() {
        eprintln!("warn: room monitor state could not be persisted after room monitor pass");
    }
    eprintln!(
        "room monitor complete: {} room(s) ({} quiet, {} interval, {} checked, {} delisted, \
         {} flagged, {} excluded, {} inconclusive, {} skipped no-key, {} skipped budget): \
         {} link(s) captured, {} capped",
        summary.rooms_seen,
        summary.quiet_skipped,
        summary.interval_skipped,
        summary.checked_llm,
        summary.delisted,
        summary.flagged,
        summary.excluded,
        summary.inconclusive,
        summary.skipped_no_key,
        summary.skipped_no_budget,
        summary.links_captured,
        summary.links_capped,
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_registry() -> AppRegistryView {
        let cid = "raAqMhMG7KUpXBU2SxgCQ3Vh4PYjttxdSWd9ftV7RLv".to_string();
        AppRegistryView {
            apps: vec![AppView {
                slug: "river".to_string(),
                contract_id: cid.clone(),
                prefix: "/?room=".to_string(),
            }],
            all_named_containers: HashSet::from([cid]),
        }
    }

    fn test_prices() -> Prices {
        Prices::from_cli(0.40, 1.60).unwrap()
    }

    fn test_live_room(owner: &str, subject_id: &str, version: u64) -> LiveEntry {
        LiveEntry {
            subject_id: subject_id.to_string(),
            version,
            locator: format!("app:river/{owner}"),
            kind: Some("Room".to_string()),
            title: Some("Test Room".to_string()),
            verified_status: None,
            added_at: Some(1_000),
            landing_not_general: false,
            has_adult_sections: false,
            has_class: true,
            opt_in_room: true,
        }
    }

    fn described_with(landing: &str, adult_sections: bool) -> Described {
        Described {
            title: "Test Room".to_string(),
            snippet: "Public chat room".to_string(),
            tags: vec!["chat".to_string()],
            assessment: Some(Assessment {
                suitable: landing == "general" && !adult_sections,
                volatility: Volatility::Feed,
                redistribution: RedistributionSigns::default(),
            }),
        }
    }

    #[test]
    fn room_monitor_quiet_room_spends_zero_tokens_and_nsfw_recheck_delists_with_cooldown() {
        let dir = tempfile::tempdir().unwrap();
        let monitor_path = dir.path().join("crawler-room-monitor.txt");
        let pending_path = dir.path().join("crawler-pending.txt");
        let quarantine_path = dir.path().join("crawler-quarantine.txt");
        let decisions_path = dir.path().join("crawler-decisions.txt");
        let seen_path = dir.path().join("crawler-seen.txt");

        let owner = "9Y8SCSHK8mAGfGmcWA8yBrJgDbP7hWJmZ2T7A3J1B9xK";
        let room_loc = format!("app:river/{owner}");
        fs::write(&seen_path, format!("{room_loc}\n")).unwrap();

        let reg = test_registry();
        let prices = test_prices();
        let live = vec![test_live_room(owner, "sub_room_1", 3)];
        let cfg = RoomMonitorConfig {
            daily_cap: 8,
            cooldown_secs: 30 * 86_400,
            max_removals: Some(5),
            min_interval_secs: 0,
        };

        let safe_text = "River public chat room\nRoom name: Test Room\nRecent messages:\n- Hello";
        let mut seen = load_seen(&seen_path);
        let mut suppressed = HashSet::new();
        let mut pending = Pending::load(&pending_path);
        let (mut quarantine, _, _) = Quarantine::load(&quarantine_path, 10_000, &seen);
        let mut decisions = DecisionLog::open(&decisions_path);
        let mut monitor = RoomMonitorState::load(&monitor_path, 10_000).unwrap();

        // Pass 1: initial safety check runs the LLM (1 call) and records the fingerprint.
        let mut ledger = SpendLedger::load(&dir.path().join("spend.txt"), 10_000);
        let mut budget = Budget::new(&mut ledger, 10, 100, 10, 5_000_000, &prices);
        let mut llm_calls = 0usize;
        let s1 = monitor_indexed_rooms_with(
            &live,
            &reg,
            Some("test-key"),
            cfg,
            10_000,
            &mut suppressed,
            &mut pending,
            &mut quarantine,
            &mut decisions,
            &mut monitor,
            &mut budget,
            &prices,
            |_| {
                Ok(RoomInspectJson::Eligible {
                    name: "Test Room".to_string(),
                    configuration_version: Some(1),
                    text: safe_text.to_string(),
                    messages: vec!["Hello".to_string()],
                    message_authors: vec![Some(1)],
                    subject_id: Some("sub_room_1".to_string()),
                    index_version: Some(3),
                    truncated: false,
                })
            },
            |_, _, usage| {
                llm_calls += 1;
                *usage = Some(Usage {
                    prompt_tokens: 100,
                    completion_tokens: 20,
                });
                Ok(described_with("general", false))
            },
            |_, _| panic!("safe room must not be removed"),
            |_, _| panic!("classified room must not be reclassified"),
            |_| {},
        );
        assert_eq!(llm_calls, 1);
        assert_eq!(s1.checked_llm, 1);
        assert_eq!(s1.delisted, 0);

        // Pass 2: unchanged content (quiet room) skips the LLM at zero token cost.
        let mut ledger2 = SpendLedger::load(&dir.path().join("spend2.txt"), 10_100);
        let mut budget2 = Budget::new(&mut ledger2, 10, 100, 10, 5_000_000, &prices);
        let mut llm_calls2 = 0usize;
        let s2 = monitor_indexed_rooms_with(
            &live,
            &reg,
            Some("test-key"),
            cfg,
            10_100,
            &mut suppressed,
            &mut pending,
            &mut quarantine,
            &mut decisions,
            &mut monitor,
            &mut budget2,
            &prices,
            |_| {
                Ok(RoomInspectJson::Eligible {
                    name: "Test Room".to_string(),
                    configuration_version: Some(1),
                    text: safe_text.to_string(),
                    messages: vec!["Hello".to_string()],
                    message_authors: vec![Some(1)],
                    subject_id: Some("sub_room_1".to_string()),
                    index_version: Some(3),
                    truncated: false,
                })
            },
            |_, _, _| {
                llm_calls2 += 1;
                Ok(described_with("general", false))
            },
            |_, _| panic!("quiet room must not be removed"),
            |_, _| panic!("quiet room must not be reclassified"),
            |_| {},
        );
        assert_eq!(llm_calls2, 0);
        assert_eq!(s2.quiet_skipped, 1);
        assert_eq!(s2.checked_llm, 0);

        // Pass 3: NSFW message arrives -> LLM flags non-general -> immediate tombstone,
        // refusal cooldown persisted, and `seen` cleared so cooldown governs re-admission.
        let nsfw_text =
            "River public chat room\nRoom name: Test Room\nRecent messages:\n- NSFW spam";
        let mut removed: Vec<(String, u64)> = Vec::new();
        let mut cleared_seen: Vec<String> = Vec::new();
        let s3 = monitor_indexed_rooms_with(
            &live,
            &reg,
            Some("test-key"),
            cfg,
            10_200,
            &mut suppressed,
            &mut pending,
            &mut quarantine,
            &mut decisions,
            &mut monitor,
            &mut budget2,
            &prices,
            |_| {
                Ok(RoomInspectJson::Eligible {
                    name: "Test Room".to_string(),
                    configuration_version: Some(1),
                    text: nsfw_text.to_string(),
                    messages: vec!["NSFW spam".to_string()],
                    message_authors: vec![Some(2)],
                    subject_id: Some("sub_room_1".to_string()),
                    index_version: Some(3),
                    truncated: false,
                })
            },
            |_, _, _| Ok(described_with("adult", false)),
            |sid, ver| {
                removed.push((sid.to_string(), ver));
                Ok(())
            },
            |_, _| panic!("delisted room must not be reclassified"),
            |loc| {
                cleared_seen.push(loc.to_string());
                let _ = remove_from_seen(&seen_path, &mut seen, loc, &reg);
            },
        );
        assert_eq!(removed, vec![("sub_room_1".to_string(), 3)]);
        assert_eq!(s3.delisted, 1);
        assert!(monitor.is_refused(&room_loc, 10_201));
        assert!(suppressed.contains(&room_loc));
        assert_eq!(cleared_seen, vec![room_loc.clone()]);
        assert!(!seen.contains(&room_loc));
        let dec_body = fs::read_to_string(&decisions_path).unwrap();
        assert!(dec_body.contains("not-suitable"), "{dec_body}");
    }

    #[test]
    fn room_monitor_discovery_enforces_daily_cap_per_member_fairness_and_refusal_cache() {
        let dir = tempfile::tempdir().unwrap();
        let monitor_path = dir.path().join("crawler-room-monitor.txt");
        let pending_path = dir.path().join("crawler-pending.txt");
        let quarantine_path = dir.path().join("crawler-quarantine.txt");
        let decisions_path = dir.path().join("crawler-decisions.txt");

        let source_owner = "9Y8SCSHK8mAGfGmcWA8yBrJgDbP7hWJmZ2T7A3J1B9xK";
        let refused_owner = "4x6T2m1N8qR5vW9yZ3cB7dF2hJ6kL8nP4qS9tV1wX5zY";
        let member1_room = "5a7U3n2P9rS6wX2zA4dC8eG3jK7mM9pQ5rT2uW2yY6aZ";
        let member2_room = "6b8V4p3Q2sT7xY1aB5eD9fH4kL8nN2qR6sU1vX3zZ7bA";
        let member1_extra = "7c9W5q4R1tU8yZ2bC6fE2gJ5mM9pP1rS7tV2wY4aA8cB";

        let reg = test_registry();
        let prices = test_prices();
        let live = vec![test_live_room(source_owner, "sub_src", 1)];
        let cfg = RoomMonitorConfig {
            daily_cap: 2,
            cooldown_secs: 30 * 86_400,
            max_removals: Some(5),
            min_interval_secs: 0,
        };

        let mut monitor = RoomMonitorState::load(&monitor_path, 20_000).unwrap();
        monitor.record_refusal(&format!("app:river/{refused_owner}"), 20_000 + 86_400);
        monitor.save();

        let mut suppressed = HashSet::new();
        let mut pending = Pending::load(&pending_path);
        let (mut quarantine, _, _) = Quarantine::load(&quarantine_path, 20_000, &HashSet::new());
        let mut decisions = DecisionLog::open(&decisions_path);
        let mut ledger = SpendLedger::load(&dir.path().join("spend.txt"), 20_000);
        let mut budget = Budget::new(&mut ledger, 10, 100, 10, 5_000_000, &prices);

        let msgs = vec![
            format!("Check https://freenet.org/open#raAqMhMG7KUpXBU2SxgCQ3Vh4PYjttxdSWd9ftV7RLv/?room={refused_owner}"),
            format!("Try http://127.0.0.1:7509/v1/contract/web/raAqMhMG7KUpXBU2SxgCQ3Vh4PYjttxdSWd9ftV7RLv/?room={member1_room} and https://freenet.org/open#raAqMhMG7KUpXBU2SxgCQ3Vh4PYjttxdSWd9ftV7RLv/?room={member1_extra}"),
            format!("Also https://freenet.org/open#raAqMhMG7KUpXBU2SxgCQ3Vh4PYjttxdSWd9ftV7RLv/?room={member2_room}"),
        ];
        let authors = vec![Some(1), Some(1), Some(2)];
        let text = format!(
            "River public chat room\nRoom name: Hub\nRecent messages:\n- {}",
            msgs.join("\n- ")
        );

        let summary = monitor_indexed_rooms_with(
            &live,
            &reg,
            Some("test-key"),
            cfg,
            20_000,
            &mut suppressed,
            &mut pending,
            &mut quarantine,
            &mut decisions,
            &mut monitor,
            &mut budget,
            &prices,
            |_| {
                Ok(RoomInspectJson::Eligible {
                    name: "Hub".to_string(),
                    configuration_version: Some(1),
                    text: text.clone(),
                    messages: msgs.clone(),
                    message_authors: authors.clone(),
                    subject_id: Some("sub_src".to_string()),
                    index_version: Some(1),
                    truncated: false,
                })
            },
            |_, _, _| Ok(described_with("general", false)),
            |_, _| Ok(()),
            |_, _| Ok(()),
            |_| {},
        );

        assert_eq!(summary.links_captured, 2);
        assert_eq!(summary.links_capped, 1);
        assert!(pending.contains(&format!("app:river/{member1_room}")));
        assert!(pending.contains(&format!("app:river/{member2_room}")));
        assert!(!pending.contains(&format!("app:river/{refused_owner}")));
        assert!(!pending.contains(&format!("app:river/{member1_extra}")));
    }

    #[test]
    fn room_safety_chunks_covers_long_snapshot_beyond_llm_text_chars() {
        let header = "River public chat room\nRoom name: Long Room\nOwner description: Safe";
        let filler = "- benign chatter message\n".repeat(450);
        let tail = "- explicit nsfw marker at the very end";
        let full = format!("{header}\nRecent messages:\n{filler}{tail}");
        assert!(full.chars().count() > LLM_TEXT_CHARS);

        let chunks = room_safety_chunks(&full, LLM_TEXT_CHARS);
        assert!(chunks.len() >= 2);
        for c in &chunks {
            assert!(c.chars().count() <= LLM_TEXT_CHARS);
            assert!(c.contains("Room name: Long Room"), "{c}");
        }
        assert!(chunks
            .iter()
            .any(|c| c.contains("explicit nsfw marker at the very end")));
    }

    #[test]
    fn index_room_locator_with_records_checked_refusal_cooldown_and_expected_config_version() {
        let dir = tempfile::tempdir().unwrap();
        let owner = "9Y8SCSHK8mAGfGmcWA8yBrJgDbP7hWJmZ2T7A3J1B9xK";
        let canon = format!("app:river/{owner}");
        let decisions_path = dir.path().join("decisions.txt");
        let monitor_path = dir.path().join("monitor.txt");

        let mut decisions = DecisionLog::open(&decisions_path);
        let mut rm = RoomMonitorState::load(&monitor_path, 50_000).unwrap();
        let filler = "- normal room discussion message\n".repeat(360);
        let full_text = format!(
            "River public chat room\nRoom name: Big Safe Room\nRecent messages:\n{filler}- final safe message"
        );
        let chunks = room_safety_chunks(&full_text, LLM_TEXT_CHARS);
        assert!(chunks.len() >= 2);

        // First call runs out of chunk budget after chunk 0 -> RoomBudgetDeferred, progress=1 saved.
        let mut usage = None;
        let mut reserve_calls = 0usize;
        let err = index_room_locator_with(
            30 * 86_400,
            Some("test-key"),
            &canon,
            owner,
            &mut usage,
            &mut decisions,
            Some(&mut rm),
            50_000,
            |_| {
                Ok(RoomInspectJson::Eligible {
                    name: "Big Safe Room".to_string(),
                    configuration_version: Some(7),
                    text: full_text.clone(),
                    messages: Vec::new(),
                    message_authors: Vec::new(),
                    subject_id: None,
                    index_version: None,
                    truncated: false,
                })
            },
            |_| {
                reserve_calls += 1;
                Err(Denied::Exhausted)
            },
            |_, _, _| Ok(described_with("general", false)),
            |_, _, _, _| panic!("must not add before all chunks pass"),
        )
        .unwrap_err();
        assert!(err.downcast_ref::<RoomBudgetDeferred>().is_some());
        assert_eq!(reserve_calls, 1);

        // Second call resumes from chunk 1, passes, and binds --expected-config-version=7.
        let mut seen_cv = None;
        let mut chunks_classified = 0usize;
        let verdict = index_room_locator_with(
            30 * 86_400,
            Some("test-key"),
            &canon,
            owner,
            &mut usage,
            &mut decisions,
            Some(&mut rm),
            50_010,
            |_| {
                Ok(RoomInspectJson::Eligible {
                    name: "Big Safe Room".to_string(),
                    configuration_version: Some(7),
                    text: full_text.clone(),
                    messages: Vec::new(),
                    message_authors: Vec::new(),
                    subject_id: None,
                    index_version: None,
                    truncated: false,
                })
            },
            |_| Ok(()),
            |_, _, _| {
                chunks_classified += 1;
                Ok(described_with("general", false))
            },
            |_, _, _, cv| {
                seen_cv = cv;
                Ok(())
            },
        )
        .unwrap();
        assert!(matches!(verdict, Verdict::Indexed));
        assert_eq!(seen_cv, Some(7));
        assert_eq!(chunks_classified, chunks.len() - 1);
    }

    #[test]
    fn standalone_room_monitor_refuses_when_crawler_service_active() {
        let dir = tempfile::tempdir().unwrap();
        let prices = test_prices();
        let mut ledger = SpendLedger::load(&dir.path().join("spend.txt"), 10_000);
        let mut budget = Budget::new(&mut ledger, 10, 100, 10, 5_000_000, &prices);
        let cli = Cli::parse_from(["atlas-crawler", "--room-monitor"]);
        let err = run_standalone_room_monitor(
            &cli,
            &dir.path().join("seen.txt"),
            &dir.path().join("pending.txt"),
            &dir.path().join("quarantine.txt"),
            &dir.path().join("decisions.txt"),
            &dir.path().join("fingerprints.txt"),
            &dir.path().join("duplicates.txt"),
            &dir.path().join("room-monitor.txt"),
            &mut budget,
            &prices,
            10_000,
            &|| true,
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains(CRAWLER_SERVICE));
    }

    #[test]
    fn room_inspect_json_deserializes_real_fields() {
        let json = r#"{
            "status": "eligible",
            "name": "River Room",
            "configuration_version": 4,
            "text": "River public chat room\nRoom name: River Room\nRecent messages:\n- hi",
            "messages": ["first", "second", "third"],
            "message_authors": [42, null, -9001],
            "subject_id": "sub_real",
            "index_version": 12,
            "truncated": true
        }"#;
        let parsed: RoomInspectJson =
            serde_json::from_str(json).expect("must deserialize real JSON");
        match parsed {
            RoomInspectJson::Eligible {
                name,
                configuration_version,
                messages,
                message_authors,
                subject_id,
                index_version,
                truncated,
                ..
            } => {
                assert_eq!(name, "River Room");
                assert_eq!(configuration_version, Some(4));
                assert_eq!(messages.len(), 3);
                assert_eq!(message_authors, vec![Some(42), None, Some(-9001)]);
                assert_eq!(subject_id.as_deref(), Some("sub_real"));
                assert_eq!(index_version, Some(12));
                assert!(truncated);
            }
            other => panic!("expected Eligible, got {other:?}"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn inspect_room_via_atlasctl_parses_real_subprocess_json() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("fake-atlasctl");
        fs::write(
            &fake,
            r#"#!/bin/sh
cat <<'JSON'
{"status":"eligible","name":"Sub Room","configuration_version":9,"text":"River public chat room\nRoom name: Sub Room","messages":["hello"],"message_authors":[77],"subject_id":"sub_42","index_version":5,"truncated":false}
JSON
"#,
        )
        .unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
        let cli = Cli::parse_from([
            "atlas-crawler",
            "--sources",
            "/dev/null",
            "--atlasctl",
            fake.to_str().unwrap(),
        ]);
        let out = inspect_room_via_atlasctl_with_options(&cli, "owner123", true).unwrap();
        match out {
            RoomInspectJson::Eligible {
                name,
                configuration_version,
                message_authors,
                subject_id,
                index_version,
                truncated,
                ..
            } => {
                assert_eq!(name, "Sub Room");
                assert_eq!(configuration_version, Some(9));
                assert_eq!(message_authors, vec![Some(77)]);
                assert_eq!(subject_id.as_deref(), Some("sub_42"));
                assert_eq!(index_version, Some(5));
                assert!(!truncated);
            }
            other => panic!("expected Eligible, got {other:?}"),
        }
    }

    #[test]
    fn room_safety_chunks_covers_long_header_completely() {
        let long_desc = format!(
            "HEAD_START {} HEAD_MIDDLE {} HEAD_TAIL",
            "d".repeat(200),
            "e".repeat(200)
        );
        let text = format!(
            "River public chat room\nRoom name: LongDesc\nRoom description: {long_desc}\nRecent messages:\n- msg1\n- msg2"
        );
        let chunks = room_safety_chunks(&text, 120);
        assert!(chunks.len() >= 4);
        assert!(chunks.iter().all(|c| c.chars().count() <= 120));
        assert!(chunks.iter().any(|c| c.contains("HEAD_START")));
        assert!(chunks.iter().any(|c| c.contains("HEAD_MIDDLE")));
        assert!(chunks.iter().any(|c| c.contains("HEAD_TAIL")));
        assert!(chunks.iter().any(|c| c.contains("- msg1")));
        assert!(chunks.iter().any(|c| c.contains("- msg2")));
    }

    #[test]
    fn effective_room_monitor_interval_defaults_by_mode() {
        let daemon_cli = Cli::parse_from(["atlas-crawler", "--sources", "/dev/null"]);
        assert_eq!(
            effective_room_monitor_interval(&daemon_cli),
            DEFAULT_ROOM_MONITOR_INTERVAL_SECS
        );
        let standalone_cli = Cli::parse_from(["atlas-crawler", "--room-monitor"]);
        assert_eq!(effective_room_monitor_interval(&standalone_cli), 0);
        let override_cli = Cli::parse_from([
            "atlas-crawler",
            "--room-monitor",
            "--room-monitor-interval=120",
        ]);
        assert_eq!(effective_room_monitor_interval(&override_cli), 120);
    }

    #[test]
    fn state_lock_serializes_concurrent_writers() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join("crawler.lock");
        let first = StateLock::try_acquire(&lock_path).expect("first lock succeeds");
        let err = StateLock::try_acquire(&lock_path)
            .err()
            .expect("second concurrent lock must fail");
        assert!(format!("{err:#}").contains("another atlas-crawler process holds"));
        drop(first);
        let _reacquired =
            StateLock::try_acquire(&lock_path).expect("lock succeeds after first is released");
    }

    #[test]
    fn room_monitor_state_load_propagates_non_not_found_errors() {
        let dir = tempfile::tempdir().unwrap();
        let err = RoomMonitorState::load(dir.path(), 1_000)
            .err()
            .expect("unreadable path must error rather than silently resetting state");
        assert!(format!("{err:#}").contains("reading room monitor state"));
    }

    #[test]
    fn room_monitor_run_once_wiring_saves_captures_first_and_respects_kill_switch() {
        let src = include_str!("main.rs");
        let start = src.find("fn run_once(").expect("run_once present");
        let end = src[start..]
            .find("fn run_recheck_pass(")
            .map(|o| start + o)
            .expect("run_recheck_pass after run_once");
        let body = &src[start..end];
        let p1_save = body
            .find("if !pending.save()")
            .expect("Phase 1 pending.save present");
        let kill_switch = body
            .find("if !cli.no_room_monitor")
            .expect("--no-room-monitor guard present");
        let refresh = body
            .find("run_room_refresh(cli)")
            .expect("run_room_refresh scheduled in run_once");
        let monitor = body
            .find("monitor_indexed_rooms(")
            .expect("monitor_indexed_rooms wired in run_once");
        assert!(
            p1_save < kill_switch && kill_switch < refresh && refresh < monitor,
            "Phase 1 captures must be persisted before --no-room-monitor -> run_room_refresh -> monitor_indexed_rooms"
        );
    }

    #[test]
    fn room_inspect_json_deserializes_real_atlasctl_numeric_message_authors_and_metadata() {
        let json = r#"{
            "status": "eligible",
            "name": "River Room",
            "configuration_version": 9,
            "text": "River public chat room\nRoom name: River Room\nRecent messages:\n- hi",
            "messages": ["first", "second", "third"],
            "message_authors": [42, null, -9001],
            "subject_id": "sub_real",
            "index_version": 12,
            "truncated": true
        }"#;
        let parsed: RoomInspectJson = serde_json::from_str(json).unwrap();
        match parsed {
            RoomInspectJson::Eligible {
                name,
                configuration_version,
                messages,
                message_authors,
                subject_id,
                index_version,
                truncated,
                ..
            } => {
                assert_eq!(name, "River Room");
                assert_eq!(configuration_version, Some(9));
                assert_eq!(messages, vec!["first", "second", "third"]);
                assert_eq!(message_authors, vec![Some(42), None, Some(-9001)]);
                assert_eq!(subject_id.as_deref(), Some("sub_real"));
                assert_eq!(index_version, Some(12));
                assert!(truncated);
            }
            other => panic!("unexpected variant: {other:?}"),
        }
    }

    #[test]
    fn room_monitor_reclassifies_renamed_opt_in_room_after_safe_recheck() {
        let dir = tempfile::tempdir().unwrap();
        let monitor_path = dir.path().join("crawler-room-monitor.txt");
        let pending_path = dir.path().join("crawler-pending.txt");
        let quarantine_path = dir.path().join("crawler-quarantine.txt");
        let decisions_path = dir.path().join("crawler-decisions.txt");

        let owner = "9Y8SCSHK8mAGfGmcWA8yBrJgDbP7hWJmZ2T7A3J1B9xK";
        let reg = test_registry();
        let prices = test_prices();
        let mut live_room = test_live_room(owner, "sub_renamed", 4);
        live_room.title = Some("Renamed Room".to_string());
        live_room.has_class = false;
        live_room.opt_in_room = true;
        let live = vec![live_room];
        let cfg = RoomMonitorConfig {
            daily_cap: 8,
            cooldown_secs: 30 * 86_400,
            max_removals: Some(5),
            min_interval_secs: 3_600,
        };

        let mut suppressed = HashSet::new();
        let mut pending = Pending::load(&pending_path);
        let (mut quarantine, _, _) = Quarantine::load(&quarantine_path, 30_000, &HashSet::new());
        let mut decisions = DecisionLog::open(&decisions_path);
        let mut monitor = RoomMonitorState::load(&monitor_path, 30_000).unwrap();
        let text = "River public chat room\nRoom name: Renamed Room\nRecent messages:\n- hello";
        monitor.record_checked(
            &format!("app:river/{owner}"),
            room_fingerprint(text),
            29_900,
        );

        let mut ledger = SpendLedger::load(&dir.path().join("spend.txt"), 30_000);
        let mut budget = Budget::new(&mut ledger, 10, 100, 10, 5_000_000, &prices);
        let mut reclassified: Vec<(String, u64)> = Vec::new();
        let summary = monitor_indexed_rooms_with(
            &live,
            &reg,
            Some("k"),
            cfg,
            30_000,
            &mut suppressed,
            &mut pending,
            &mut quarantine,
            &mut decisions,
            &mut monitor,
            &mut budget,
            &prices,
            |_| {
                Ok(RoomInspectJson::Eligible {
                    name: "Renamed Room".to_string(),
                    configuration_version: Some(2),
                    text: text.to_string(),
                    messages: vec!["hello".to_string()],
                    message_authors: vec![Some(1)],
                    subject_id: Some("sub_renamed".to_string()),
                    index_version: Some(4),
                    truncated: false,
                })
            },
            |_, _, _| Ok(described_with("general", false)),
            |_, _| panic!("safe renamed room must not be removed"),
            |sid, ver| {
                reclassified.push((sid.to_string(), ver));
                Ok(())
            },
            |_| {},
        );
        assert_eq!(summary.interval_skipped, 0);
        assert_eq!(summary.checked_llm, 1);
        assert_eq!(reclassified, vec![("sub_renamed".to_string(), 4)]);
    }

    #[test]
    fn room_monitor_flag_only_and_content_failure_circuit_breaker() {
        let dir = tempfile::tempdir().unwrap();
        let monitor_path = dir.path().join("crawler-room-monitor.txt");
        let pending_path = dir.path().join("crawler-pending.txt");
        let quarantine_path = dir.path().join("crawler-quarantine.txt");
        let decisions_path = dir.path().join("crawler-decisions.txt");

        let owner = "9Y8SCSHK8mAGfGmcWA8yBrJgDbP7hWJmZ2T7A3J1B9xK";
        let reg = test_registry();
        let prices = test_prices();
        let live = vec![test_live_room(owner, "sub_1", 1)];
        let cfg = RoomMonitorConfig {
            daily_cap: 8,
            cooldown_secs: 86_400,
            max_removals: Some(0),
            min_interval_secs: 0,
        };
        let mut suppressed = HashSet::new();
        let mut pending = Pending::load(&pending_path);
        let (mut quarantine, _, _) = Quarantine::load(&quarantine_path, 1_000, &HashSet::new());
        let mut decisions = DecisionLog::open(&decisions_path);
        let mut monitor = RoomMonitorState::load(&monitor_path, 1_000).unwrap();
        let mut ledger = SpendLedger::load(&dir.path().join("spend.txt"), 1_000);
        let mut budget = Budget::new(&mut ledger, 10, 100, 10, 5_000_000, &prices);

        let text = "River public chat room\nRoom name: Bad\nRecent messages:\n- bad";
        let s1 = monitor_indexed_rooms_with(
            &live,
            &reg,
            Some("k"),
            cfg,
            1_000,
            &mut suppressed,
            &mut pending,
            &mut quarantine,
            &mut decisions,
            &mut monitor,
            &mut budget,
            &prices,
            |_| {
                Ok(RoomInspectJson::Eligible {
                    name: "Bad".to_string(),
                    configuration_version: Some(1),
                    text: text.to_string(),
                    messages: vec![],
                    message_authors: vec![],
                    subject_id: Some("sub_1".to_string()),
                    index_version: Some(1),
                    truncated: false,
                })
            },
            |_, _, _| Ok(described_with("adult", false)),
            |_, _| panic!("flag-only cap=0 must not remove"),
            |_, _| Ok(()),
            |_| {},
        );
        assert_eq!(s1.flagged, 1);
        assert_eq!(s1.delisted, 0);

        let mut llm_calls = 0usize;
        let s2 = monitor_indexed_rooms_with(
            &live,
            &reg,
            Some("k"),
            cfg,
            2_000,
            &mut suppressed,
            &mut pending,
            &mut quarantine,
            &mut decisions,
            &mut monitor,
            &mut budget,
            &prices,
            |_| {
                Ok(RoomInspectJson::Eligible {
                    name: "Bad".to_string(),
                    configuration_version: Some(1),
                    text: text.to_string(),
                    messages: vec![],
                    message_authors: vec![],
                    subject_id: Some("sub_1".to_string()),
                    index_version: Some(1),
                    truncated: false,
                })
            },
            |_, _, _| {
                llm_calls += 1;
                Ok(described_with("adult", false))
            },
            |_, _| panic!("must not remove"),
            |_, _| Ok(()),
            |_| {},
        );
        assert_eq!(s2.flagged, 1);
        assert_eq!(llm_calls, 0);
    }

    #[test]
    fn forget_clears_room_refusal_cooldown_even_when_not_in_seen() {
        let dir = tempfile::tempdir().unwrap();
        let seen = dir.path().join("seen.txt");
        let pending = dir.path().join("pending.txt");
        let quarantine = dir.path().join("quarantine.txt");
        let decisions = dir.path().join("decisions.txt");
        let room_monitor = dir.path().join("room-monitor.txt");

        let owner = "9Y8SCSHK8mAGfGmcWA8yBrJgDbP7hWJmZ2T7A3J1B9xK";
        let loc = format!("app:river/{owner}");
        let mut rm = RoomMonitorState::load(&room_monitor, 1_000).unwrap();
        rm.record_refusal(&loc, now_secs().saturating_add(86_400));
        assert!(rm.save());

        forget_locators(
            &AppRegistryView::default(),
            &HashSet::new(),
            std::slice::from_ref(&loc),
            &ForgetPaths {
                seen: &seen,
                pending: &pending,
                quarantine: &quarantine,
                decisions: &decisions,
                room_monitor: Some(&room_monitor),
            },
        )
        .unwrap();

        let reloaded = RoomMonitorState::load(&room_monitor, now_secs()).unwrap();
        assert!(
            !reloaded.is_refused(&loc, now_secs()),
            "--forget must clear active room refusal cooldown"
        );
        let q = Pending::load(&pending);
        assert!(q.contains(&loc), "--forget must queue the forgotten room");
    }

    #[test]
    fn phase2_rejects_truncated_room_snapshot_without_billing() {
        let dir = tempfile::tempdir().unwrap();
        let owner = "9Y8SCSHK8mAGfGmcWA8yBrJgDbP7hWJmZ2T7A3J1B9xK";
        let loc = format!("app:river/{owner}");
        let mut dec = DecisionLog::open(&dir.path().join("dec.txt"));
        let mut rm = RoomMonitorState::load(&dir.path().join("rm.txt"), 1_000).unwrap();
        let mut usage: Option<Usage> = None;
        let err = index_room_locator_with(
            86_400,
            Some("k"),
            &loc,
            owner,
            &mut usage,
            &mut dec,
            Some(&mut rm),
            1_000,
            |_| {
                Ok(RoomInspectJson::Eligible {
                    name: "Huge".into(),
                    configuration_version: Some(1),
                    text: "River public chat room\nRoom name: Huge\nRecent messages:\n- hi".into(),
                    messages: vec!["hi".into()],
                    message_authors: vec![Some(1)],
                    subject_id: None,
                    index_version: None,
                    truncated: true,
                })
            },
            |_| Ok(()),
            |_, _, _| panic!("truncated room must fail before billing LLM"),
            |_, _, _, _| panic!("truncated room must not be added"),
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("truncated"));
    }

    #[test]
    fn room_monitor_per_pass_removal_cap_flags_excess_and_covers_non_general_rooms() {
        let dir = tempfile::tempdir().unwrap();
        let owners = [
            "1111111111111111111111111111111111111111111",
            "2222222222222222222222222222222222222222222",
            "3333333333333333333333333333333333333333333",
            "4444444444444444444444444444444444444444444",
            "5555555555555555555555555555555555555555555",
            "6666666666666666666666666666666666666666666",
        ];
        // 6 indexed rooms -> default cap = max(1, 6/5) = 1 removal per pass.
        assert_eq!(room_monitor_removal_cap(6, None), 1);
        let mut live: Vec<LiveEntry> = owners
            .iter()
            .enumerate()
            .map(|(i, o)| test_live_room(o, &format!("sub_{i}"), 1))
            .collect();
        live[0].landing_not_general = true;

        let mut monitor = RoomMonitorState::load(&dir.path().join("rm.txt"), 1_000).unwrap();
        let mut pending = Pending::load(&dir.path().join("pending.txt"));
        let (mut quarantine, _, _) =
            Quarantine::load(&dir.path().join("q.txt"), 1_000, &HashSet::new());
        let decisions_path = dir.path().join("dec.txt");
        let mut decisions = DecisionLog::open(&decisions_path);
        let prices = test_prices();
        let mut ledger = SpendLedger::load(&dir.path().join("spend.txt"), 1_000);
        let mut budget = Budget::new(&mut ledger, 20, 100, 20, 5_000_000, &prices);
        let mut suppressed = HashSet::new();

        let mut removed = Vec::new();
        let mut inspected = Vec::new();
        let summary = monitor_indexed_rooms_with(
            &live,
            &AppRegistryView::default(),
            Some("k"),
            RoomMonitorConfig {
                daily_cap: 8,
                cooldown_secs: 86_400,
                max_removals: None,
                min_interval_secs: 0,
            },
            1_000,
            &mut suppressed,
            &mut pending,
            &mut quarantine,
            &mut decisions,
            &mut monitor,
            &mut budget,
            &prices,
            |owner| {
                inspected.push(owner.to_string());
                Ok(RoomInspectJson::Eligible {
                    name: "Test Room".into(),
                    configuration_version: Some(1),
                    text: format!(
                        "River public chat room\nRoom name: {owner}\nRecent messages:\n- hi"
                    ),
                    messages: vec!["freenet:4uNUKFzZQCnzo4K2ecZ16cMsYEEfoaRS35z6exEsbvm4/".into()],
                    message_authors: vec![Some(1)],
                    subject_id: None,
                    index_version: None,
                    truncated: false,
                })
            },
            |loc, _text, usage| {
                *usage = Some(Usage {
                    prompt_tokens: 40,
                    completion_tokens: 10,
                });
                if loc.ends_with(owners[1]) || loc.ends_with(owners[2]) {
                    Ok(described_with("adult", false))
                } else {
                    Ok(described_with("general", false))
                }
            },
            |sid, ver| {
                removed.push((sid.to_string(), ver));
                Ok(())
            },
            |_, _| Ok(()),
            |_| {},
        );

        assert!(!inspected.contains(&owners[0].to_string()));
        assert_eq!(removed, vec![("sub_1".to_string(), 1)]);
        assert_eq!(summary.delisted, 1);
        assert_eq!(summary.flagged, 2);
        assert!(!monitor.is_refused(&format!("app:river/{}", owners[0]), 2_000));
        assert!(monitor.is_refused(&format!("app:river/{}", owners[1]), 2_000));
        assert!(!monitor.is_refused(&format!("app:river/{}", owners[2]), 2_000));
        let dec_body = fs::read_to_string(&decisions_path).unwrap();
        assert!(dec_body.contains("flagged-on-recheck"));
        assert!(dec_body.contains("published as not general"));
    }

    #[test]
    fn room_monitor_rename_toctou_blocks_reclassify_when_title_mismatches() {
        let dir = tempfile::tempdir().unwrap();
        let owner = "9Y8SCSHK8mAGfGmcWA8yBrJgDbP7hWJmZ2T7A3J1B9xK";
        let mut entry = test_live_room(owner, "sub_r", 5);
        entry.title = Some("Old Title In Index".to_string());
        entry.has_class = false;
        entry.opt_in_room = true;
        let mut monitor = RoomMonitorState::load(&dir.path().join("rm.txt"), 1_000).unwrap();
        let mut pending = Pending::load(&dir.path().join("pending.txt"));
        let (mut q, _, _) = Quarantine::load(&dir.path().join("q.txt"), 1_000, &HashSet::new());
        let mut dec = DecisionLog::open(&dir.path().join("dec.txt"));
        let prices = test_prices();
        let mut ledger = SpendLedger::load(&dir.path().join("spend.txt"), 1_000);
        let mut budget = Budget::new(&mut ledger, 10, 100, 10, 5_000_000, &prices);
        let mut sup = HashSet::new();
        let mut reclassified = 0usize;
        let s = monitor_indexed_rooms_with(
            &[entry],
            &AppRegistryView::default(),
            Some("k"),
            RoomMonitorConfig {
                daily_cap: 8,
                cooldown_secs: 86_400,
                max_removals: None,
                min_interval_secs: 0,
            },
            1_000,
            &mut sup,
            &mut pending,
            &mut q,
            &mut dec,
            &mut monitor,
            &mut budget,
            &prices,
            |_| {
                Ok(RoomInspectJson::Eligible {
                    name: "Newer Title After Refresh".into(),
                    configuration_version: Some(2),
                    text: "River public chat room\nRoom name: Newer Title After Refresh".into(),
                    messages: vec![],
                    message_authors: vec![],
                    subject_id: Some("sub_r".into()),
                    index_version: None,
                    truncated: false,
                })
            },
            |_, _, _| Ok(described_with("general", false)),
            |_, _| Ok(()),
            |_, _| {
                reclassified += 1;
                Ok(())
            },
            |_| {},
        );
        assert_eq!(reclassified, 0);
        assert_eq!(s.inconclusive, 1);
    }

    #[test]
    fn room_monitor_failure_branches_never_vouch_links_or_record_checked() {
        let dir = tempfile::tempdir().unwrap();
        let owner = "9Y8SCSHK8mAGfGmcWA8yBrJgDbP7hWJmZ2T7A3J1B9xK";
        let loc = format!("app:river/{owner}");
        let site = "freenet:4uNUKFzZQCnzo4K2ecZ16cMsYEEfoaRS35z6exEsbvm4/";
        let cfg = RoomMonitorConfig {
            daily_cap: 8,
            cooldown_secs: 86_400,
            max_removals: None,
            min_interval_secs: 0,
        };
        let prices = test_prices();
        let text = "River public chat room\nRoom name: Test Room\nRecent messages:\n- hi";

        // 1. No API key
        {
            let mut monitor = RoomMonitorState::load(&dir.path().join("rm1.txt"), 1_000).unwrap();
            let mut pending = Pending::load(&dir.path().join("p1.txt"));
            let (mut q, _, _) =
                Quarantine::load(&dir.path().join("q1.txt"), 1_000, &HashSet::new());
            let mut dec = DecisionLog::open(&dir.path().join("d1.txt"));
            let mut ledger = SpendLedger::load(&dir.path().join("s1.txt"), 1_000);
            let mut budget = Budget::new(&mut ledger, 10, 100, 10, 5_000_000, &prices);
            let mut sup = HashSet::new();
            let s = monitor_indexed_rooms_with(
                &[test_live_room(owner, "s1", 1)],
                &AppRegistryView::default(),
                None,
                cfg,
                1_000,
                &mut sup,
                &mut pending,
                &mut q,
                &mut dec,
                &mut monitor,
                &mut budget,
                &prices,
                |_| {
                    Ok(RoomInspectJson::Eligible {
                        name: "Test Room".into(),
                        configuration_version: Some(1),
                        text: text.into(),
                        messages: vec![site.into()],
                        message_authors: vec![Some(1)],
                        subject_id: None,
                        index_version: None,
                        truncated: false,
                    })
                },
                |_, _, _| unreachable!(),
                |_, _| Ok(()),
                |_, _| Ok(()),
                |_| {},
            );
            assert_eq!(s.skipped_no_key, 1);
            assert_eq!(s.links_captured, 0);
            assert!(monitor.last_print(&loc).is_none());
        }

        // 2. Budget exhausted (max=0)
        {
            let mut monitor = RoomMonitorState::load(&dir.path().join("rm2.txt"), 1_000).unwrap();
            let mut pending = Pending::load(&dir.path().join("p2.txt"));
            let (mut q, _, _) =
                Quarantine::load(&dir.path().join("q2.txt"), 1_000, &HashSet::new());
            let mut dec = DecisionLog::open(&dir.path().join("d2.txt"));
            let mut ledger = SpendLedger::load(&dir.path().join("s2.txt"), 1_000);
            let mut budget = Budget::new(&mut ledger, 0, 100, 10, 5_000_000, &prices);
            let mut sup = HashSet::new();
            let s = monitor_indexed_rooms_with(
                &[test_live_room(owner, "s2", 1)],
                &AppRegistryView::default(),
                Some("k"),
                cfg,
                1_000,
                &mut sup,
                &mut pending,
                &mut q,
                &mut dec,
                &mut monitor,
                &mut budget,
                &prices,
                |_| {
                    Ok(RoomInspectJson::Eligible {
                        name: "Test Room".into(),
                        configuration_version: Some(1),
                        text: text.into(),
                        messages: vec![site.into()],
                        message_authors: vec![Some(1)],
                        subject_id: None,
                        index_version: None,
                        truncated: false,
                    })
                },
                |_, _, _| unreachable!(),
                |_, _| Ok(()),
                |_, _| Ok(()),
                |_| {},
            );
            assert_eq!(s.skipped_no_budget, 1);
            assert_eq!(s.links_captured, 0);
            assert!(monitor.last_print(&loc).is_none());
        }

        // 3. Removal failed on NSFW -> inconclusive, no cooldown, no links, not checked
        {
            let mut monitor = RoomMonitorState::load(&dir.path().join("rm3.txt"), 1_000).unwrap();
            let mut pending = Pending::load(&dir.path().join("p3.txt"));
            let (mut q, _, _) =
                Quarantine::load(&dir.path().join("q3.txt"), 1_000, &HashSet::new());
            let mut dec = DecisionLog::open(&dir.path().join("d3.txt"));
            let mut ledger = SpendLedger::load(&dir.path().join("s3.txt"), 1_000);
            let mut budget = Budget::new(&mut ledger, 10, 100, 10, 5_000_000, &prices);
            let mut sup = HashSet::new();
            let s = monitor_indexed_rooms_with(
                &[test_live_room(owner, "s3", 1)],
                &AppRegistryView::default(),
                Some("k"),
                cfg,
                1_000,
                &mut sup,
                &mut pending,
                &mut q,
                &mut dec,
                &mut monitor,
                &mut budget,
                &prices,
                |_| {
                    Ok(RoomInspectJson::Eligible {
                        name: "Test Room".into(),
                        configuration_version: Some(1),
                        text: text.into(),
                        messages: vec![site.into()],
                        message_authors: vec![Some(1)],
                        subject_id: None,
                        index_version: None,
                        truncated: false,
                    })
                },
                |_, _, _| Ok(described_with("adult", false)),
                |_, _| bail!("node unreachable"),
                |_, _| Ok(()),
                |_| {},
            );
            assert_eq!(s.delisted, 0);
            assert_eq!(s.inconclusive, 1);
            assert_eq!(s.links_captured, 0);
            assert!(!monitor.is_refused(&loc, 2_000));
            assert!(monitor.last_print(&loc).is_none());
        }

        // 4. Reclassify failed -> inconclusive, not recorded checked, no links
        {
            let mut monitor = RoomMonitorState::load(&dir.path().join("rm4.txt"), 1_000).unwrap();
            let mut pending = Pending::load(&dir.path().join("p4.txt"));
            let (mut q, _, _) =
                Quarantine::load(&dir.path().join("q4.txt"), 1_000, &HashSet::new());
            let mut dec = DecisionLog::open(&dir.path().join("d4.txt"));
            let mut ledger = SpendLedger::load(&dir.path().join("s4.txt"), 1_000);
            let mut budget = Budget::new(&mut ledger, 10, 100, 10, 5_000_000, &prices);
            let mut sup = HashSet::new();
            let mut entry = test_live_room(owner, "s4", 1);
            entry.opt_in_room = true;
            entry.has_class = false;
            let s = monitor_indexed_rooms_with(
                &[entry],
                &AppRegistryView::default(),
                Some("k"),
                cfg,
                1_000,
                &mut sup,
                &mut pending,
                &mut q,
                &mut dec,
                &mut monitor,
                &mut budget,
                &prices,
                |_| {
                    Ok(RoomInspectJson::Eligible {
                        name: "Test Room".into(),
                        configuration_version: Some(1),
                        text: text.into(),
                        messages: vec![site.into()],
                        message_authors: vec![Some(1)],
                        subject_id: None,
                        index_version: None,
                        truncated: false,
                    })
                },
                |_, _, _| Ok(described_with("general", false)),
                |_, _| Ok(()),
                |_, _| bail!("update failed"),
                |_| {},
            );
            assert_eq!(s.inconclusive, 1);
            assert_eq!(s.links_captured, 0);
            assert!(monitor.last_print(&loc).is_none());
        }

        // 5. Inspect Excluded / InvalidOwner / Collision / AlreadyIndexed / Err
        for outcome in [
            Ok(RoomInspectJson::Excluded {
                reason: "private".into(),
            }),
            Ok(RoomInspectJson::InvalidOwner {
                reason: "bad".into(),
            }),
            Ok(RoomInspectJson::Collision {
                reason: "dup".into(),
            }),
            Ok(RoomInspectJson::AlreadyIndexed {
                subject_id: "x".into(),
            }),
            Err(anyhow!("stale config version")),
        ] {
            let mut monitor = RoomMonitorState::load(&dir.path().join("rm5.txt"), 1_000).unwrap();
            let mut pending = Pending::load(&dir.path().join("p5.txt"));
            let (mut q, _, _) =
                Quarantine::load(&dir.path().join("q5.txt"), 1_000, &HashSet::new());
            let mut dec = DecisionLog::open(&dir.path().join("d5.txt"));
            let mut ledger = SpendLedger::load(&dir.path().join("s5.txt"), 1_000);
            let mut budget = Budget::new(&mut ledger, 10, 100, 10, 5_000_000, &prices);
            let mut sup = HashSet::new();
            let mut slot = Some(outcome);
            let s = monitor_indexed_rooms_with(
                &[test_live_room(owner, "s5", 1)],
                &AppRegistryView::default(),
                Some("k"),
                cfg,
                1_000,
                &mut sup,
                &mut pending,
                &mut q,
                &mut dec,
                &mut monitor,
                &mut budget,
                &prices,
                |_| slot.take().unwrap(),
                |_, _, _| unreachable!(),
                |_, _| Ok(()),
                |_, _| Ok(()),
                |_| {},
            );
            assert_eq!(s.links_captured, 0);
            assert_eq!(s.excluded + s.inconclusive, 1);
        }
    }

    #[test]
    fn room_monitor_dedups_flags_rotates_after_budget_short_and_resumes_chunks() {
        let dir = tempfile::tempdir().unwrap();
        let owner_a = "1111111111111111111111111111111111111111111";
        let owner_b = "2222222222222222222222222222222222222222222";
        let loc_a = format!("app:river/{owner_a}");
        let loc_b = format!("app:river/{owner_b}");

        let mut lines_a = vec![
            "River public chat room".to_string(),
            "Room name: A".to_string(),
            "Recent messages:".to_string(),
        ];
        for i in 0..16 {
            lines_a.push(format!("- a{i:02} {}", "x".repeat(470)));
        }
        let text_a = lines_a.join("\n");
        let chunks_a = room_safety_chunks(&text_a, LLM_TEXT_CHARS).len();
        assert_eq!(chunks_a, 2);
        let text_b = "River public chat room\nRoom name: B\nRecent messages:\n- hello from B";

        let live = vec![
            test_live_room(owner_a, "sub_a", 1),
            test_live_room(owner_b, "sub_b", 1),
        ];
        let rm_path = dir.path().join("rm.txt");
        let mut monitor = RoomMonitorState::load(&rm_path, 1_000).unwrap();
        let mut pending = Pending::load(&dir.path().join("pending.txt"));
        let (mut q, _, _) = Quarantine::load(&dir.path().join("q.txt"), 1_000, &HashSet::new());
        let mut dec = DecisionLog::open(&dir.path().join("dec.txt"));
        let prices = test_prices();
        let mut sup = HashSet::new();
        let cfg = RoomMonitorConfig {
            daily_cap: 8,
            cooldown_secs: 86_400,
            max_removals: None,
            min_interval_secs: 0,
        };

        // Pass 1 (budget = 1): room A runs chunk 0, hits budget on chunk 1, checkpoints chunk 1.
        let mut ledger1 = SpendLedger::load(&dir.path().join("spend1.txt"), 1_000);
        let mut budget1 = Budget::new(&mut ledger1, 1, 100, 10, 5_000_000, &prices);
        let mut pass1_locs = Vec::new();
        let s1 = monitor_indexed_rooms_with(
            &live,
            &AppRegistryView::default(),
            Some("k"),
            cfg,
            1_000,
            &mut sup,
            &mut pending,
            &mut q,
            &mut dec,
            &mut monitor,
            &mut budget1,
            &prices,
            |o| {
                let txt = if o == owner_a {
                    text_a.clone()
                } else {
                    text_b.to_string()
                };
                let sid = if o == owner_a { "sub_a" } else { "sub_b" };
                Ok(RoomInspectJson::Eligible {
                    name: o.into(),
                    configuration_version: Some(1),
                    text: txt,
                    messages: vec![],
                    message_authors: vec![],
                    subject_id: Some(sid.into()),
                    index_version: Some(1),
                    truncated: false,
                })
            },
            |loc, _, u| {
                pass1_locs.push(loc.to_string());
                *u = Some(Usage {
                    prompt_tokens: 50,
                    completion_tokens: 10,
                });
                Ok(described_with("general", false))
            },
            |_, _| Ok(()),
            |_, _| Ok(()),
            |_| {},
        );
        assert_eq!(pass1_locs, vec![loc_a.clone()]);
        assert_eq!(s1.checked_llm, 1);

        // Pass 2 (budget = 1, t = 2000): B goes first (no starvation of unattempted room).
        let mut monitor = RoomMonitorState::load(&rm_path, 2_000).unwrap();
        let mut ledger2 = SpendLedger::load(&dir.path().join("spend2.txt"), 2_000);
        let mut budget2 = Budget::new(&mut ledger2, 1, 100, 10, 5_000_000, &prices);
        let mut pass2_locs = Vec::new();
        let _s2 = monitor_indexed_rooms_with(
            &live,
            &AppRegistryView::default(),
            Some("k"),
            cfg,
            2_000,
            &mut sup,
            &mut pending,
            &mut q,
            &mut dec,
            &mut monitor,
            &mut budget2,
            &prices,
            |o| {
                let txt = if o == owner_a {
                    text_a.clone()
                } else {
                    text_b.to_string()
                };
                let sid = if o == owner_a { "sub_a" } else { "sub_b" };
                Ok(RoomInspectJson::Eligible {
                    name: o.into(),
                    configuration_version: Some(1),
                    text: txt,
                    messages: vec![],
                    message_authors: vec![],
                    subject_id: Some(sid.into()),
                    index_version: Some(1),
                    truncated: false,
                })
            },
            |loc, _, u| {
                pass2_locs.push(loc.to_string());
                *u = Some(Usage {
                    prompt_tokens: 50,
                    completion_tokens: 10,
                });
                Ok(described_with("general", false))
            },
            |_, _| Ok(()),
            |_, _| Ok(()),
            |_| {},
        );
        assert_eq!(pass2_locs, vec![loc_b.clone()]);

        // Pass 3 (budget = 1, t = 3000): room A resumes at chunk 1 (only 1 LLM call to finish).
        let mut monitor = RoomMonitorState::load(&rm_path, 3_000).unwrap();
        let mut ledger3 = SpendLedger::load(&dir.path().join("spend3.txt"), 3_000);
        let mut budget3 = Budget::new(&mut ledger3, 1, 100, 10, 5_000_000, &prices);
        let mut pass3_locs = Vec::new();
        let s3 = monitor_indexed_rooms_with(
            &live,
            &AppRegistryView::default(),
            Some("k"),
            cfg,
            3_000,
            &mut sup,
            &mut pending,
            &mut q,
            &mut dec,
            &mut monitor,
            &mut budget3,
            &prices,
            |o| {
                let txt = if o == owner_a {
                    text_a.clone()
                } else {
                    text_b.to_string()
                };
                let sid = if o == owner_a { "sub_a" } else { "sub_b" };
                Ok(RoomInspectJson::Eligible {
                    name: o.into(),
                    configuration_version: Some(1),
                    text: txt,
                    messages: vec![],
                    message_authors: vec![],
                    subject_id: Some(sid.into()),
                    index_version: Some(1),
                    truncated: false,
                })
            },
            |loc, _, u| {
                pass3_locs.push(loc.to_string());
                *u = Some(Usage {
                    prompt_tokens: 50,
                    completion_tokens: 10,
                });
                Ok(described_with("general", false))
            },
            |_, _| Ok(()),
            |_, _| Ok(()),
            |_| {},
        );
        assert_eq!(pass3_locs, vec![loc_a.clone()]);
        assert_eq!(s3.checked_llm, 1);
        assert_eq!(
            monitor.last_print(&loc_a),
            Some(room_fingerprint(&text_a).as_str())
        );
    }

    #[test]
    fn room_monitor_version_mismatch_truncated_and_non_general_flag_dedup() {
        let dir = tempfile::tempdir().unwrap();
        let owner_ng = "1111111111111111111111111111111111111111111";
        let owner_ver = "2222222222222222222222222222222222222222222";
        let owner_trunc = "3333333333333333333333333333333333333333333";
        let mut e_ng = test_live_room(owner_ng, "sub_ng", 1);
        e_ng.landing_not_general = true;
        let e_ver = test_live_room(owner_ver, "sub_ver", 5);
        let e_trunc = test_live_room(owner_trunc, "sub_trunc", 2);
        let live = vec![e_ng, e_ver, e_trunc];

        let rm_path = dir.path().join("rm.txt");
        let dec_path = dir.path().join("dec.txt");
        let mut monitor = RoomMonitorState::load(&rm_path, 1_000).unwrap();
        let mut pending = Pending::load(&dir.path().join("pending.txt"));
        let (mut q, _, _) = Quarantine::load(&dir.path().join("q.txt"), 1_000, &HashSet::new());
        let mut dec = DecisionLog::open(&dec_path);
        let prices = test_prices();
        let mut ledger = SpendLedger::load(&dir.path().join("spend.txt"), 1_000);
        let mut budget = Budget::new(&mut ledger, 20, 100, 20, 5_000_000, &prices);
        let mut sup = HashSet::new();
        let cfg = RoomMonitorConfig {
            daily_cap: 8,
            cooldown_secs: 86_400,
            max_removals: None,
            min_interval_secs: 0,
        };
        let site = "freenet:4uNUKFzZQCnzo4K2ecZ16cMsYEEfoaRS35z6exEsbvm4/";
        let mut llm_calls = 0usize;

        for pass_now in [1_000_u64, 2_000_u64] {
            let s = monitor_indexed_rooms_with(
                &live,
                &AppRegistryView::default(),
                Some("k"),
                cfg,
                pass_now,
                &mut sup,
                &mut pending,
                &mut q,
                &mut dec,
                &mut monitor,
                &mut budget,
                &prices,
                |o| {
                    if o == owner_ver {
                        Ok(RoomInspectJson::Eligible {
                            name: "Test Room".into(),
                            configuration_version: Some(1),
                            text: "River public chat room\nRoom name: Ver".into(),
                            messages: vec![format!("link {site}")],
                            message_authors: vec![Some(1)],
                            subject_id: Some("sub_ver".into()),
                            index_version: Some(6),
                            truncated: false,
                        })
                    } else {
                        Ok(RoomInspectJson::Eligible {
                            name: "Test Room".into(),
                            configuration_version: Some(1),
                            text:
                                "River public chat room\nRoom name: Trunc\nRecent messages:\n- hi"
                                    .into(),
                            messages: vec![format!("link {site}")],
                            message_authors: vec![Some(1)],
                            subject_id: Some("sub_trunc".into()),
                            index_version: Some(2),
                            truncated: true,
                        })
                    }
                },
                |_, _, u| {
                    llm_calls += 1;
                    *u = Some(Usage {
                        prompt_tokens: 30,
                        completion_tokens: 10,
                    });
                    Ok(described_with("general", false))
                },
                |_, _| panic!("none of these rooms should be auto-removed"),
                |_, _| panic!("truncated room must not auto-reclassify"),
                |_| {},
            );
            assert_eq!(s.flagged, 2, "ng + trunc both flagged");
            assert_eq!(s.inconclusive, 1, "version mismatch must be inconclusive");
            assert_eq!(s.links_captured, 0, "none of these rooms may vouch links");
        }
        assert_eq!(
            llm_calls, 1,
            "pass 2 must not re-bill already-flagged truncated snapshot"
        );
        let dec_lines: Vec<_> = fs::read_to_string(&dec_path)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(
            dec_lines.len(),
            2,
            "pass 2 must not duplicate FlaggedOnRecheck lines: {dec_lines:?}"
        );
    }

    #[test]
    fn room_monitor_unwritable_pending_queue_does_not_burn_discovery_cap() {
        let dir = tempfile::tempdir().unwrap();
        let owner = "2222222222222222222222222222222222222222222";
        let cand = "3333333333333333333333333333333333333333333";
        let live = vec![test_live_room(owner, "sub_src", 1)];
        let registry = AppRegistryView::default();
        let bad_pending_path = dir.path().join("pending_is_dir");
        fs::create_dir_all(&bad_pending_path).unwrap();
        let mut pending = Pending::load(&bad_pending_path);
        let (mut quarantine, _, _) =
            Quarantine::load(&dir.path().join("quarantine.txt"), 1_000, &HashSet::new());
        let mut decisions = DecisionLog::open(&dir.path().join("decisions.log"));
        let monitor_path = dir.path().join("room-monitor.txt");
        let mut monitor = RoomMonitorState::load(&monitor_path, 1_000).unwrap();
        let mut ledger = SpendLedger::load(&dir.path().join("spend.log"), 1_000);
        let prices = test_prices();
        let mut budget = Budget::new(&mut ledger, 10, 50, 10, 10_000_000, &prices);
        let mut suppressed = HashSet::new();

        let summary = monitor_indexed_rooms_with(
            &live,
            &registry,
            Some("k"),
            RoomMonitorConfig {
                daily_cap: 1,
                cooldown_secs: 86_400,
                max_removals: None,
                min_interval_secs: 0,
            },
            1_000,
            &mut suppressed,
            &mut pending,
            &mut quarantine,
            &mut decisions,
            &mut monitor,
            &mut budget,
            &prices,
            |_| {
                Ok(RoomInspectJson::Eligible {
                    name: "Test Room".into(),
                    configuration_version: Some(1),
                    text: format!("Room: Lobby\nRecent messages:\n- freenet:{cand}/"),
                    messages: vec![format!("freenet:{cand}/")],
                    message_authors: vec![Some(1)],
                    subject_id: Some("sub_src".into()),
                    index_version: Some(1),
                    truncated: false,
                })
            },
            |_, _, _| Ok(described_with("general", false)),
            |_, _| panic!("healthy"),
            |_, _| panic!("classified"),
            |_| {},
        );
        assert_eq!(summary.links_captured, 0);
        assert!(!pending.contains(&format!("freenet:{cand}/")));
        let reloaded = RoomMonitorState::load(&monitor_path, 1_001).unwrap();
        assert!(
            reloaded.can_accept_candidate(owner, 1_001, 1),
            "failed pending.save() must not burn the room's discovery cap on disk"
        );
    }

    #[test]
    fn remove_from_seen_clears_delisted_room_after_cooldown_saved() {
        let dir = tempfile::tempdir().unwrap();
        let seen_path = dir.path().join("seen.txt");
        let owner = "9Y8SCSHK8mAGfGmcWA8yBrJgDbP7hWJmZ2T7A3J1B9xK";
        let loc = format!("app:river/{owner}");
        let other = "freenet:4uNUKFzZQCnzo4K2ecZ16cMsYEEfoaRS35z6exEsbvm4/";
        fs::write(&seen_path, format!("{loc}\n{other}\n")).unwrap();
        let mut seen = load_seen(&seen_path);
        assert!(seen.contains(&loc));
        let dropped =
            remove_from_seen(&seen_path, &mut seen, &loc, &AppRegistryView::default()).unwrap();
        assert_eq!(dropped, 1);
        assert!(!seen.contains(&loc));
        assert!(seen.contains(other));
        let reloaded = load_seen(&seen_path);
        assert!(!reloaded.contains(&loc));
        assert!(reloaded.contains(other));
    }
}
