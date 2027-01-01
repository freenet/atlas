//! `atlasctl room-add`, `room-refresh` and `rooms`: curator-side indexing of
//! public River rooms. The decisions live in the `atlas-rooms` crate; this file
//! is the node I/O and the command wiring.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use atlas_common::{IndexState, RecordBody, SignedRecord};
use atlas_rooms::contract::room_instance_id;
use atlas_rooms::eligibility::{
    evaluate_at, inspect_for_crawler_with_submission, owner_b58, owner_of_locator, owner_withdrew,
    parse_owner, room_locator, Decision, Exclusion,
};
use atlas_rooms::entry::{
    looks_like_outage, requires_listed_opt_in, stored_config_version, FailedReads,
    EXT_SUBMISSION_BASIS, ROOM_KIND, SUBMISSION_OPT_IN,
};
use atlas_rooms::entry::{Characterization, TextSource};
use atlas_rooms::reconcile::{plan, plan_unreachable, plan_with_promotion, Action, MintOptions};
use atlas_rooms::search::{find_room, search, RoomFilter, RoomHit};
use clap::ValueEnum;
use ed25519_dalek::VerifyingKey;
use freenet_migrate::pointer::{
    resolve_app_pointer, PointerFetch, PointerFloor, PointerIo, PointerOutcome, ResolvedPointer,
};
use freenet_stdlib::prelude::ContractInstanceId;
use serde::{Deserialize, Serialize};

use crate::api::NodeClient;
use crate::{
    fetch_state, index_params, load_key, next_class, next_ext, now_secs, send_delta,
    signed_live_record, split_tags, ClassArgs, Cli, IndexRead,
};

/// The `app_id` River publishes the room-contract pointer under.
pub const ROOM_CONTRACT_APP_ID: &[u8] = b"river.room-contract";

/// River's author verifying key, spelled as in River's `FREENET.md`. The whole
/// trust anchor for the pointer: a record is accepted only if it verifies
/// against this key. Pinned by `author_key_derives_the_documented_pointer`.
pub const RIVER_AUTHOR_VK: &str = "9Ebskq4y7NvJpTQTrF1FAxU8g6bR4Rhe4TRikXba55EJ";

/// The pointer's documented fixed address, used only by a test.
#[cfg(test)]
const ROOM_CONTRACT_POINTER_KEY: &str = "Ai4VLoC2jGdhpcB2UU8VPo3efUoxjm1Ju9VKXqRC63Az";

/// File in the key directory holding the anti-rollback floor for River's
/// room-contract pointer.
const FLOOR_FILE: &str = "river_room_pointer_floor.json";

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum CharSource {
    Curator,
    Llm,
}

impl From<CharSource> for TextSource {
    fn from(c: CharSource) -> Self {
        match c {
            CharSource::Curator => TextSource::Curator,
            CharSource::Llm => TextSource::Llm,
        }
    }
}

fn river_author_vk() -> Result<VerifyingKey> {
    parse_owner(RIVER_AUTHOR_VK).map_err(|e| anyhow!("RIVER_AUTHOR_VK: {e}"))
}

// ---------------------------------------------------------------------------
// Pointer floor persistence
// ---------------------------------------------------------------------------

/// On-disk form of a [`PointerFloor`]. `withdrawn` is its own column rather than
/// an inference from a zeroed hash, so one bad row cannot read as a withdrawal.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct StoredFloor {
    version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    code_hash: Option<String>,
    #[serde(default)]
    withdrawn: bool,
}

impl StoredFloor {
    fn from_floor(f: &PointerFloor) -> Self {
        if f.is_withdrawn() {
            return Self {
                version: f.version(),
                code_hash: None,
                withdrawn: true,
            };
        }
        Self {
            version: f.version(),
            code_hash: f.code_hash().map(|h| bs58::encode(h).into_string()),
            withdrawn: false,
        }
    }

    /// Every failure is an error, never `never_resolved()`: that is the state in
    /// which a replayed older pointer would be accepted again.
    fn to_floor(&self) -> Result<PointerFloor> {
        if self.withdrawn {
            return PointerFloor::withdrawn_at(self.version)
                .map_err(|e| anyhow!("stored floor records an unusable withdrawal: {e}"));
        }
        let enc = self
            .code_hash
            .as_deref()
            .ok_or_else(|| anyhow!("stored floor has no code hash and is not a withdrawal"))?;
        let bytes = bs58::decode(enc)
            .into_vec()
            .map_err(|e| anyhow!("stored floor code hash is not base58: {e}"))?;
        let hash: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("stored floor code hash is not 32 bytes"))?;
        PointerFloor::at(self.version, hash).map_err(|e| anyhow!("stored floor unusable: {e}"))
    }
}

fn load_floor(dir: &Path) -> Result<PointerFloor> {
    let path = dir.join(FLOOR_FILE);
    match std::fs::read_to_string(&path) {
        Ok(text) => serde_json::from_str::<StoredFloor>(&text)
            .map_err(|e| anyhow!("{}: {e}", path.display()))
            .and_then(|s| s.to_floor())
            .with_context(|| {
                format!(
                    "the pointer floor is unreadable. atlasctl will not treat that as \"never \
                     resolved\", because that would accept a replayed older pointer. Inspect or \
                     delete {} to continue",
                    path.display()
                )
            }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(PointerFloor::never_resolved()),
        Err(e) => Err(anyhow!("reading {}: {e}", path.display())),
    }
}

/// True when `existing` strictly beats `candidate` under `freenet-migrate`'s
/// total pointer order: higher version wins; at equal version, a withdrawal
/// beats a live record and a lower `code_hash` wins the tiebreak.
fn floor_supersedes(existing: &PointerFloor, candidate: &PointerFloor) -> bool {
    if !existing.has_ever_resolved() {
        return false;
    }
    if !candidate.has_ever_resolved() {
        return true;
    }
    match existing.version().cmp(&candidate.version()) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => {
            if existing.is_withdrawn() {
                !candidate.is_withdrawn()
            } else if candidate.is_withdrawn() {
                false
            } else {
                match (existing.code_hash(), candidate.code_hash()) {
                    (Some(eh), Some(ch)) => eh < ch,
                    _ => false,
                }
            }
        }
    }
}

fn lock_floor_file(dir: &Path) -> Result<std::fs::File> {
    let lock_path = dir.join(format!("{FLOOR_FILE}.lock"));
    let lock_file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .with_context(|| format!("opening floor lock {}", lock_path.display()))?;
    lock_file
        .lock()
        .with_context(|| format!("locking {}", lock_path.display()))?;
    Ok(lock_file)
}

/// Check under `<dir>/river_room_pointer_floor.json.lock` that no strictly
/// newer, withdrawn, or lower-hash same-version floor has superseded `floor`.
fn floor_is_current(dir: &Path, floor: &PointerFloor) -> Result<bool> {
    let _lock = lock_floor_file(dir)?;
    let existing = load_floor(dir)?;
    Ok(!floor_supersedes(&existing, floor))
}

/// Atomically persist `floor` under an exclusive advisory lock on
/// `<dir>/river_room_pointer_floor.json.lock`.
///
/// Returns `Ok(true)` when `floor` is current and persisted, or `Ok(false)`
/// when a strictly newer (or same-version withdrawn / lower-hash) floor
/// already existed on disk (without overwriting it). Propagates errors if the
/// existing floor file is corrupt or cannot be read/written.
fn save_floor_checked(dir: &Path, floor: &PointerFloor) -> Result<bool> {
    let _lock = lock_floor_file(dir)?;

    // Refuse to overwrite a corrupt floor file (propagate load_floor errors)
    // and never regress a newer, withdrawn, or lower-hash equal-version floor.
    let existing = load_floor(dir)?;
    if floor_supersedes(&existing, floor) {
        return Ok(false);
    }
    write_atomically(
        dir,
        FLOOR_FILE,
        &serde_json::to_string_pretty(&StoredFloor::from_floor(floor))?,
    )?;
    Ok(true)
}

/// Replace `<dir>/<name>` durably, never leaving a partial file.
fn write_atomically(dir: &Path, name: &str, text: &str) -> Result<()> {
    let path = dir.join(name);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = dir.join(format!("{name}.{}.{nanos}.tmp", std::process::id()));
    let write = || -> Result<()> {
        use std::io::Write;
        let mut f =
            std::fs::File::create(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, &path).with_context(|| format!("writing {}", path.display()))?;
        // Make the rename itself durable.
        std::fs::File::open(dir)?.sync_all()?;
        Ok(())
    };
    let r = write();
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

/// Runs of failed room reads by owner key, kept between sweeps in
/// `<dir>/river_room_failed_reads.json`. Local bookkeeping, never published.
/// Losing it only delays a mark, so no problem with the file fails a sweep.
const FAILED_READS_FILE: &str = "river_room_failed_reads.json";

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct StoredFailedReads {
    reads: u32,
    first_at: u64,
}

fn load_failed_reads(dir: &Path) -> BTreeMap<String, FailedReads> {
    let path = dir.join(FAILED_READS_FILE);
    let parsed = match std::fs::read_to_string(&path) {
        Ok(text) => serde_json::from_str::<BTreeMap<String, StoredFailedReads>>(&text)
            .map_err(anyhow::Error::from),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return BTreeMap::new(),
        Err(e) => Err(e.into()),
    };
    match parsed {
        Ok(m) => m
            .into_iter()
            .map(|(k, StoredFailedReads { reads, first_at })| (k, FailedReads { reads, first_at }))
            .collect(),
        Err(e) => {
            eprintln!(
                "warn: {}: {e:#}; counting failed room reads afresh",
                path.display()
            );
            BTreeMap::new()
        }
    }
}

fn save_failed_reads(dir: &Path, runs: &BTreeMap<String, FailedReads>) {
    let stored: BTreeMap<&str, StoredFailedReads> = runs
        .iter()
        .map(|(k, &FailedReads { reads, first_at })| {
            (k.as_str(), StoredFailedReads { reads, first_at })
        })
        .collect();
    let saved = serde_json::to_string_pretty(&stored)
        .map_err(anyhow::Error::from)
        .and_then(|text| write_atomically(dir, FAILED_READS_FILE, &text));
    if let Err(e) = saved {
        eprintln!("warn: could not save the failed room reads: {e:#}");
    }
}

#[cfg(test)]
fn save_floor(dir: &Path, floor: &PointerFloor) -> Result<()> {
    save_floor_checked(dir, floor).map(|_| ())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RoomInspectReport {
    InvalidOwner {
        reason: String,
    },
    AlreadyIndexed {
        owner: String,
        subject_id: String,
    },
    Collision {
        owner: String,
        reason: String,
    },
    Excluded {
        owner: String,
        reason: String,
        configuration_version: Option<u32>,
    },
    Eligible {
        owner: String,
        name: String,
        configuration_version: u32,
        text: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        messages: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        message_authors: Vec<Option<i64>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        subject_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        index_version: Option<u64>,
        truncated: bool,
    },
}

#[cfg(test)]
pub fn inspect_room_state_for_crawler(
    index: &IndexState,
    owner_raw: &str,
    room_state: &[u8],
) -> Result<RoomInspectReport> {
    inspect_room_state_for_crawler_with_options(index, owner_raw, room_state, false)
}

pub fn inspect_room_state_for_crawler_with_options(
    index: &IndexState,
    owner_raw: &str,
    room_state: &[u8],
    include_indexed: bool,
) -> Result<RoomInspectReport> {
    let owner = match parse_owner(owner_raw) {
        Ok(vk) => vk,
        Err(reason) => return Ok(RoomInspectReport::InvalidOwner { reason }),
    };
    let canonical_owner = owner_b58(&owner);
    let key = room_locator(&owner).dedup_key();
    let existing_room = find_room(
        index,
        &canonical_owner,
        &RoomFilter {
            safe_search: false,
            ..Default::default()
        },
    );
    let (submitted, stored_cv, existing_subject_id, existing_index_version) =
        if let Some(hit) = existing_room {
            if !include_indexed {
                return Ok(RoomInspectReport::AlreadyIndexed {
                    owner: canonical_owner,
                    subject_id: hit.subject_id,
                });
            }
            let max_stored_cv = index
                .live_entries()
                .filter(|e| e.kind.as_str() == ROOM_KIND && e.locator.dedup_key() == key)
                .filter_map(stored_config_version)
                .max();
            let index_ver = index
                .live_entries()
                .find(|e| e.subject_id.as_str() == hit.subject_id)
                .map(|e| e.version);
            (
                entry_is_curator_submitted(index, &owner),
                max_stored_cv,
                Some(hit.subject_id),
                index_ver,
            )
        } else {
            if let Some(conflict) = index
                .live_entries()
                .find(|e| e.locator.dedup_key() == key && e.kind.as_str() != ROOM_KIND)
            {
                return Ok(RoomInspectReport::Collision {
                    owner: canonical_owner,
                    reason: format!(
                        "locator {} is already used by subject {} of kind {}",
                        conflict.locator.to_uri(),
                        conflict.subject_id.as_str(),
                        conflict.kind.as_str()
                    ),
                });
            }
            (false, None, None, None)
        };
    match inspect_for_crawler_with_submission(&owner, room_state, submitted) {
        (Decision::Eligible(desc), opt_snap) => {
            if let Some(prev_cv) = stored_cv {
                if desc.configuration_version < prev_cv {
                    bail!(
                        "stale room state for {canonical_owner}: configuration_version {} < stored {prev_cv}",
                        desc.configuration_version
                    );
                }
            }
            let (text, messages, message_authors, truncated) = match opt_snap {
                Some(snap) => (
                    snap.text,
                    snap.messages,
                    snap.message_authors,
                    snap.truncated,
                ),
                None => (
                    atlas_rooms::text::redact_invitation_secrets(&format!(
                        "River public chat room\nRoom name: {}",
                        desc.name
                    )),
                    Vec::new(),
                    Vec::new(),
                    false,
                ),
            };
            Ok(RoomInspectReport::Eligible {
                owner: canonical_owner,
                name: desc.name,
                configuration_version: desc.configuration_version,
                text,
                messages,
                message_authors,
                subject_id: existing_subject_id,
                index_version: existing_index_version,
                truncated,
            })
        }
        (Decision::Excluded(Exclusion::Unverifiable(why), _), _) => {
            bail!("could not verify room state: {why}")
        }
        (Decision::Excluded(why, cv), _) => {
            if let (Some(prev_cv), Some(cur_cv)) = (stored_cv, cv) {
                if cur_cv < prev_cv {
                    bail!(
                        "stale room state for {canonical_owner}: configuration_version {cur_cv} < stored {prev_cv}"
                    );
                }
            }
            Ok(RoomInspectReport::Excluded {
                owner: canonical_owner,
                reason: why.to_string(),
                configuration_version: cv,
            })
        }
    }
}

// ---------------------------------------------------------------------------
// Reading rooms
// ---------------------------------------------------------------------------

/// [`PointerIo`] over `atlasctl`'s node connection. Every transport condition is
/// `Unreachable`, never `Absent`: a `NotFound` on the live network is mostly a
/// routing dead-end for a contract that exists, and `Absent` is the one answer
/// that licenses falling back to a baked-in key. We have none, so reporting it
/// would only be a downgrade primitive.
struct NodePointerIo<'a> {
    client: &'a mut NodeClient,
}

impl PointerIo for NodePointerIo<'_> {
    type Error = std::convert::Infallible;

    async fn get_pointer(&mut self, id: ContractInstanceId) -> Result<PointerFetch, Self::Error> {
        // A plain GET. The node may serve a copy it already holds, so this is not
        // proof of the network's current state; the persisted floor is what stops
        // a rollback.
        Ok(match self.client.get_instance_optional(id, false).await {
            Ok(Some(bytes)) => PointerFetch::State(bytes),
            Ok(None) | Err(_) => PointerFetch::Unreachable,
        })
    }
}

fn outcome_name(o: &PointerOutcome) -> &'static str {
    match o {
        PointerOutcome::Resolved(_) => "resolved",
        PointerOutcome::Unchanged(_) => "unchanged",
        PointerOutcome::CompetingRecord { .. } => "competing record",
        PointerOutcome::Unavailable => "unavailable",
        PointerOutcome::NeverPublished => "never published",
        PointerOutcome::Withdrawn { .. } => "withdrawn",
        _ => "no usable record",
    }
}

/// Reads room states from a node. Built ONCE per command: the pointer is
/// resolved a single time, so a failure aborts the whole command before any
/// record is signed instead of turning into one failed read per room.
/// Persist any floor advance from `outcome` (including a signed `Withdrawn`)
/// BEFORE checking whether a live record resolved, and always verify under the
/// floor lock that the resolved record has not been concurrently superseded.
fn resolve_and_persist_floor(
    dir: &Path,
    outcome: &PointerOutcome,
) -> Result<(ResolvedPointer, PointerFloor)> {
    let saved_current = match outcome.next_floor() {
        Some(next) => Some(save_floor_checked(dir, &next)?),
        None => None,
    };
    let Some(resolved) = outcome.resolved() else {
        bail!(
            "River's room-contract pointer did not resolve to a verified record ({}); \
             refusing to guess a room contract. Retry, or pass --state-file with a room \
             state you fetched yourself.",
            outcome_name(outcome)
        );
    };
    let resolved_floor = PointerFloor::at(resolved.version(), resolved.code_hash())
        .map_err(|e| anyhow!("constructing resolved pointer floor: {e}"))?;
    let floor_current = match saved_current {
        Some(ok) => ok,
        None => floor_is_current(dir, &resolved_floor)?,
    };
    if !floor_current {
        bail!(
            "River's room-contract pointer floor advanced concurrently on disk while \
             resolving; retry so we do not read a superseded room contract."
        );
    }
    Ok((*resolved, resolved_floor))
}

struct RoomReader {
    client: NodeClient,
    code_hash: [u8; 32],
    resolved_floor: PointerFloor,
}

impl RoomReader {
    /// Resolve River's room-contract pointer against the persisted floor and
    /// save the advanced floor. Fails, rather than falling back to anything, on
    /// every outcome without a verified record: indexing against a guessed room
    /// contract would read the wrong address and then mark every room
    /// unreachable.
    async fn connect(cli: &Cli, dir: &Path) -> Result<Self> {
        let mut client = NodeClient::connect(&cli.node).await?;
        let author = river_author_vk()?;
        let floor = load_floor(dir)?;
        let mut io = NodePointerIo {
            client: &mut client,
        };
        let outcome = resolve_app_pointer(&mut io, &author, ROOM_CONTRACT_APP_ID, floor)
            .await
            .map_err(|e| anyhow!("resolving River's room-contract pointer: {e:?}"))?;
        let (resolved, resolved_floor) = resolve_and_persist_floor(dir, &outcome)?;
        let code_hash = resolved.code_hash();
        Ok(Self {
            client,
            code_hash,
            resolved_floor,
        })
    }

    /// A plain GET of the room. The node may serve an older copy it already
    /// holds, so a FIRST `Add` has no stored configuration version to compare
    /// against; this is a limit of the privacy gate (FREENET.md). A read that
    /// hangs ends with the client's 60 s roundtrip timeout, which is an `Err`
    /// and is counted in `failures` by `room_refresh`.
    ///
    /// `None` is "could not read it", NOT evidence the room is gone.
    async fn read(&mut self, owner: &VerifyingKey) -> Result<Option<Vec<u8>>> {
        let id = ContractInstanceId::new(room_instance_id(owner, &self.code_hash));
        self.client.get_instance_optional(id, false).await
    }
}

fn read_state_file(p: &Path) -> Result<Vec<u8>> {
    std::fs::read(p).with_context(|| format!("reading {}", p.display()))
}

fn decision_for_submission(
    owner: &VerifyingKey,
    state: Option<Vec<u8>>,
    submitted: bool,
    now: u64,
) -> Decision {
    match state {
        Some(bytes) => evaluate_at(owner, &bytes, submitted, now),
        None => Decision::Excluded(
            Exclusion::Unverifiable("the node could not find the room contract".into()),
            None,
        ),
    }
}

#[cfg(test)]
fn decision_for(owner: &VerifyingKey, state: Option<Vec<u8>>) -> Decision {
    decision_for_submission(owner, state, true, now_secs())
}

fn verify_fetched_index(dir: &Path, slug: &str, s: IndexState) -> Result<IndexState> {
    let params = index_params(dir, slug)?;
    s.verify(&params)
        .map_err(|e| anyhow!("live index state failed verification: {e}"))?;
    Ok(s)
}

async fn require_index(cli: &Cli, dir: &Path) -> Result<IndexState> {
    // `fresh = true`: this is a write path, and a stale read is how a refresh
    // would republish or tombstone against a copy that lags the network.
    match fetch_state(cli, dir, true).await? {
        IndexRead::Present(s) => verify_fetched_index(dir, &cli.slug, *s),
        IndexRead::Empty => bail!("the index exists but was never initialized"),
        IndexRead::Unfindable => bail!(
            "the node could not find the index; refusing to plan against an unknown state \
             (a duplicate check against nothing would mint a second listing)"
        ),
    }
}

fn sign_actions(dir: &Path, p: atlas_rooms::reconcile::Plan) -> Result<Vec<SignedRecord>> {
    let online = load_key(&dir.join("online.key"))?;
    p.actions
        .into_iter()
        .map(|a| match a {
            Action::Add(e) | Action::Update(e) => signed_live_record(*e, &online),
            Action::Tombstone(t) => {
                let body = RecordBody::Tomb(t);
                body.check_structure()
                    .map_err(|e| anyhow!("tombstone would be rejected by the contract: {e}"))?;
                Ok(SignedRecord {
                    sig: atlas_common::sign(&body, &online),
                    by: online.verifying_key(),
                    body,
                })
            }
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn sync_one_with_policy(
    dir: &Path,
    state: &IndexState,
    owner: &VerifyingKey,
    room_state: Option<Vec<u8>>,
    submitted: bool,
    promote_opt_in: bool,
    ch: Option<&Characterization>,
    mint: &MintOptions,
    now: u64,
) -> Result<(Vec<SignedRecord>, Vec<String>, String)> {
    let decision = decision_for_submission(owner, room_state, submitted, now);
    let read = describe_read(&decision);
    let p = plan_with_promotion(state, owner, &decision, ch, mint, promote_opt_in, now)
        .map_err(|e| anyhow!("{e}"))?;
    let notes = p.notes.clone();
    Ok((sign_actions(dir, p)?, notes, read))
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn sync_one_with_submission(
    dir: &Path,
    state: &IndexState,
    owner: &VerifyingKey,
    room_state: Option<Vec<u8>>,
    submitted: bool,
    ch: Option<&Characterization>,
    mint: &MintOptions,
    now: u64,
) -> Result<(Vec<SignedRecord>, Vec<String>, String)> {
    sync_one_with_policy(
        dir, state, owner, room_state, submitted, false, ch, mint, now,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn sync_one(
    dir: &Path,
    state: &IndexState,
    owner: &VerifyingKey,
    room_state: Option<Vec<u8>>,
    ch: Option<&Characterization>,
    mint: &MintOptions,
    now: u64,
) -> Result<(Vec<SignedRecord>, Vec<String>, String)> {
    sync_one_with_submission(dir, state, owner, room_state, true, ch, mint, now)
}

/// One `room-refresh` output line. `atlas-crawler` reads delistings from these.
fn owner_line(owner: &VerifyingKey, note: &str) -> String {
    format!("{}: {note}", owner_b58(owner))
}

/// Returned by `room_refresh` when the sweep completed and published valid
/// updates, but some (not all) individual rooms failed to read, or it held back
/// delistings over [`delist_cap`]. Callers such as `atlas-crawler` can advance
/// the refresh interval timer rather than retrying the whole sweep on every
/// daemon tick.
#[derive(Debug)]
pub struct PartialRoomRefreshError {
    pub failures: usize,
    /// What was held back and why, if anything was.
    pub held_back: Option<String>,
}

impl std::fmt::Display for PartialRoomRefreshError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.failures > 0 {
            write!(
                f,
                "{} room read(s) failed (a failed read never delists, and an entry is marked unreachable only after a day of failed reads while most other rooms could be read)",
                self.failures
            )?;
        }
        if let Some(held) = &self.held_back {
            let sep = if self.failures > 0 { "; " } else { "" };
            write!(f, "{sep}{held}")?;
        }
        Ok(())
    }
}

impl std::error::Error for PartialRoomRefreshError {}

/// What the read established, for the curator to compare against the room.
fn describe_read(d: &Decision) -> String {
    match d {
        Decision::Eligible(desc) => format!(
            "read: owner-signed configuration version {}, privacy mode Public",
            desc.configuration_version
        ),
        Decision::Excluded(Exclusion::Private, Some(v)) => {
            format!("read: owner-signed configuration version {v}, privacy mode Private")
        }
        Decision::Excluded(why, Some(v)) => {
            format!("read: owner-signed configuration version {v} ({why})")
        }
        Decision::Excluded(why, None) => format!("read: nothing verified ({why})"),
    }
}

/// Most entries one sweep may delist without `--force-delist` for a reason other
/// than the owner's clear word ([`owner_withdrew`]): a fifth of the swept rooms,
/// and never fewer than 3. A River configuration reshape that this reader cannot
/// parse would otherwise tombstone every listed room in one run.
fn delist_cap(rooms: usize) -> usize {
    (rooms / 5).max(3)
}

/// Flags that only shape a NEW entry. On a room that is already listed they would
/// be silently dropped, so they are refused: `atlasctl update` edits an existing
/// entry.
fn refuse_new_entry_flags_on_existing(
    existing: Option<&RoomHit>,
    tags: &str,
    featured: bool,
    class: &ClassArgs,
) -> Result<()> {
    if let Some(h) = existing {
        if !split_tags(tags).is_empty() || featured || !class.is_empty() {
            bail!(
                "room {} is already indexed as subject {}; --tags, --featured and the \
                 classification/--ext flags only apply when a room is first added. Use \
                 `atlasctl update --subject {} --cur-version <n> ...` to change them.",
                h.owner_key,
                h.subject_id,
                h.subject_id
            );
        }
    }
    Ok(())
}

/// Resolve `(submitted, promote_opt_in)` and stamp `ext.sb = "o"` for `room-add`.
///
/// `--require-listed` is strictly for minting a brand-new opt-in entry: running
/// it against an already-indexed room (for instance, a curator-submitted room
/// whose owner never set `public_admission`) would evaluate with
/// `submitted = false` and tombstone the curator's listing.
fn prepare_room_add_policy(
    require_listed: bool,
    existing: Option<&RoomHit>,
    ext: &mut Option<std::collections::BTreeMap<String, String>>,
) -> Result<(bool, bool)> {
    if require_listed {
        if let Some(hit) = existing {
            bail!(
                "room {} is already indexed at {}; --require-listed only mints new opt-in entries",
                hit.owner_key,
                hit.subject_id
            );
        }
        ext.get_or_insert_with(Default::default).insert(
            EXT_SUBMISSION_BASIS.to_string(),
            SUBMISSION_OPT_IN.to_string(),
        );
        Ok((false, false))
    } else {
        Ok((true, true))
    }
}

fn check_expected_config_version(
    owner: &VerifyingKey,
    room: Option<&Vec<u8>>,
    submitted: bool,
    expected_cv: u32,
) -> Result<()> {
    match decision_for_submission(owner, room.cloned(), submitted, now_secs()) {
        Decision::Eligible(ref desc) if desc.configuration_version == expected_cv => Ok(()),
        Decision::Eligible(ref desc) => bail!(
            "room {} configuration_version changed since inspection (expected {}, got {}); \
             refusing to publish unrated metadata",
            owner_b58(owner),
            expected_cv,
            desc.configuration_version
        ),
        Decision::Excluded(why, cv) => bail!(
            "room {} is no longer eligible ({why}, config version {:?}); refusing to add",
            owner_b58(owner),
            cv
        ),
    }
}

async fn publish_room_add_records<FSend, FutSend>(
    dir: &Path,
    resolved_floor: Option<&PointerFloor>,
    records: Vec<SignedRecord>,
    dry_run: bool,
    owner: &VerifyingKey,
    send_recs: FSend,
) -> Result<()>
where
    FSend: FnOnce(Vec<SignedRecord>) -> FutSend,
    FutSend: std::future::Future<Output = Result<()>>,
{
    if dry_run {
        println!("dry run: {} record(s) not sent", records.len());
        return Ok(());
    }
    if let Some(floor) = resolved_floor {
        if !floor_is_current(dir, floor)? {
            bail!(
                "River's room-contract pointer floor advanced or was withdrawn while \
                 room-add was running; refusing to publish records planned against a \
                 superseded room contract."
            );
        }
    }
    let n = records.len();
    send_recs(records).await?;
    println!("published {n} record(s) for room {}", owner_b58(owner));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn room_add(
    cli: &Cli,
    dir: &Path,
    owner: &str,
    state_file: Option<&PathBuf>,
    characterization: Option<&str>,
    source: CharSource,
    tags: &str,
    featured: bool,
    require_listed: bool,
    expected_config_version: Option<u32>,
    dry_run: bool,
    class: &ClassArgs,
) -> Result<()> {
    let owner = parse_owner(owner).map_err(|e| anyhow!("{e}"))?;
    let now = now_secs();
    let ch = characterization
        .map(|t| Characterization::new(t, source.into()))
        .transpose()
        .map_err(|e| anyhow!("{e}"))?;
    let mut ext = next_ext(None, class)?;
    let index = require_index(cli, dir).await?;
    let existing = find_room(
        &index,
        &owner_b58(&owner),
        &RoomFilter {
            safe_search: false,
            ..Default::default()
        },
    );
    refuse_new_entry_flags_on_existing(existing.as_ref(), tags, featured, class)?;
    let (submitted, promote_opt_in) =
        prepare_room_add_policy(require_listed, existing.as_ref(), &mut ext)?;
    let mint = MintOptions {
        tags: split_tags(tags),
        featured,
        class: next_class(None, class, now)?,
        ext,
    };
    let (room, resolved_floor) = match state_file {
        Some(p) => (Some(read_state_file(p)?), None),
        None => {
            let mut reader = RoomReader::connect(cli, dir).await?;
            let floor = reader.resolved_floor;
            (reader.read(&owner).await?, Some(floor))
        }
    };
    if let Some(expected_cv) = expected_config_version {
        check_expected_config_version(&owner, room.as_ref(), submitted, expected_cv)?;
    }
    let (records, notes, read) = sync_one_with_policy(
        dir,
        &index,
        &owner,
        room,
        submitted,
        promote_opt_in,
        ch.as_ref(),
        &mint,
        now,
    )?;
    if existing.is_none() && mint.class.is_none() && !records.is_empty() {
        eprintln!(
            "note: no --landing classification given; this room will stay hidden while safe search is on (pass --landing general after reviewing it)"
        );
    } else if existing.is_some()
        && records
            .iter()
            .any(|r| matches!(&r.body, atlas_common::RecordBody::Live(e) if e.class.is_none()))
    {
        eprintln!(
            "note: this room has no classification and stays hidden while safe search is on (use `atlasctl update --subject <id> --cur-version <v> --landing general` after reviewing it)"
        );
    }
    // Printed so the curator can compare it with the room before it is published;
    // this is the only check a first add gets against a stale read.
    println!("{read}");
    for n in &notes {
        println!("{n}");
    }
    if records.is_empty() {
        if notes.iter().any(|n| n.starts_with("not indexed")) {
            bail!("room {} was not added", owner_b58(&owner));
        }
        return Ok(());
    }
    publish_room_add_records(
        dir,
        resolved_floor.as_ref(),
        records,
        dry_run,
        &owner,
        |recs| send_delta(cli, dir, recs),
    )
    .await
}

pub async fn room_inspect(
    cli: &Cli,
    dir: &Path,
    owner_raw: &str,
    state_file: Option<&PathBuf>,
    include_indexed: bool,
    json: bool,
) -> Result<()> {
    let print_report = |rep: &RoomInspectReport| -> Result<()> {
        if json {
            println!("{}", serde_json::to_string(rep)?);
        } else {
            println!("{rep:?}");
        }
        Ok(())
    };
    let owner = match parse_owner(owner_raw) {
        Ok(vk) => vk,
        Err(reason) => {
            return print_report(&RoomInspectReport::InvalidOwner { reason });
        }
    };
    let canonical_owner = owner_b58(&owner);
    let index = require_index(cli, dir).await?;
    if !include_indexed {
        if let Some(hit) = find_room(
            &index,
            &canonical_owner,
            &RoomFilter {
                safe_search: false,
                ..Default::default()
            },
        ) {
            return print_report(&RoomInspectReport::AlreadyIndexed {
                owner: canonical_owner,
                subject_id: hit.subject_id,
            });
        }
    }
    let room_bytes = match state_file {
        Some(p) => read_state_file(p)?,
        None => RoomReader::connect(cli, dir)
            .await?
            .read(&owner)
            .await?
            .ok_or_else(|| {
                anyhow!("the node could not find the room contract for {canonical_owner}")
            })?,
    };
    let rep = inspect_room_state_for_crawler_with_options(
        &index,
        &canonical_owner,
        &room_bytes,
        include_indexed,
    )?;
    print_report(&rep)
}

/// True unless every live `Room` entry for `owner` records that it entered
/// solely on the owner's `listed == true` opt-in (`ext.sb == "o"`).
///
/// Curator-added rooms (`"sb"` absent) keep `submitted = true` on refresh so a
/// pre-policy room such as River Lobby stays listed until its owner explicitly
/// sets `listed = false` or goes `Private`. Crawler-added rooms (`"sb" == "o"`)
/// refresh with `submitted = false`, so clearing `public_admission` (`listed == None`)
/// delists them too.
fn entry_is_curator_submitted(index: &IndexState, owner: &VerifyingKey) -> bool {
    let key = room_locator(owner).dedup_key();
    let mut saw_room = false;
    for e in index.live_entries() {
        if e.kind.as_str() == ROOM_KIND && e.locator.dedup_key() == key {
            saw_room = true;
            if !requires_listed_opt_in(e) {
                return true;
            }
        }
    }
    !saw_room
}

#[allow(clippy::too_many_arguments)]
async fn room_refresh_with<FRead, FutRead, FSend, FutSend>(
    dir: &Path,
    index: &IndexState,
    owners: &[VerifyingKey],
    resolved_floor: Option<&PointerFloor>,
    dry_run: bool,
    force_delist: bool,
    now: u64,
    mut read_room: FRead,
    send_recs: FSend,
) -> Result<()>
where
    FRead: FnMut(VerifyingKey) -> FutRead,
    FutRead: std::future::Future<Output = Result<Option<Vec<u8>>>>,
    FSend: FnOnce(Vec<SignedRecord>) -> FutSend,
    FutSend: std::future::Future<Output = Result<()>>,
{
    if owners.is_empty() {
        println!("0 room(s) checked, nothing to publish");
        return Ok(());
    }
    let mut all: Vec<SignedRecord> = Vec::new();
    // Delistings that a change in River's format could have caused, and their rooms.
    let mut doubtful: Vec<SignedRecord> = Vec::new();
    let mut doubtful_rooms: Vec<String> = Vec::new();
    let mut doubtful_notes: Vec<String> = Vec::new();
    let mut failures = 0usize;
    let mut proved_nothing: Vec<&VerifyingKey> = Vec::new();
    let mut failed_reads = load_failed_reads(dir);
    for o in owners {
        let room = match read_room(*o).await {
            Ok(s) => s,
            Err(e) => {
                eprintln!("{}: read failed: {e:#}", owner_b58(o));
                failures += 1;
                None
            }
        };
        let submitted = entry_is_curator_submitted(index, o);
        let withdrew = room.as_deref().is_some_and(|s| owner_withdrew(o, s));
        let decision = decision_for_submission(o, room, submitted, now);
        if matches!(decision, Decision::Excluded(Exclusion::Unverifiable(_), _)) {
            proved_nothing.push(o);
        } else {
            failed_reads.remove(&owner_b58(o));
        }
        let p = plan(index, o, &decision, None, &MintOptions::default(), now)
            .map_err(|e| anyhow!("{e}"))?;
        let notes: Vec<String> = p.notes.iter().map(|n| owner_line(o, n)).collect();
        let recs = sign_actions(dir, p)?;
        // An excluded room's only records are its delistings.
        if matches!(decision, Decision::Excluded(..)) && !withdrew && !recs.is_empty() {
            doubtful.extend(recs);
            doubtful_rooms.push(owner_b58(o));
            doubtful_notes.extend(notes);
        } else {
            for n in notes {
                println!("{n}");
            }
            all.extend(recs);
        }
    }
    // Only now is it known whether the failures are the rooms' or our own.
    if looks_like_outage(proved_nothing.len(), owners.len()) {
        eprintln!(
            "{} of {} room read(s) proved nothing, which looks like an outage here: not \
             counted against any room",
            proved_nothing.len(),
            owners.len()
        );
    } else {
        for o in proved_nothing {
            let key = owner_b58(o);
            let run = FailedReads::after_failure(failed_reads.get(&key).copied(), now);
            let p = plan_unreachable(index, o, &run, now).map_err(|e| anyhow!("{e}"))?;
            for n in &p.notes {
                println!("{}", owner_line(o, n));
            }
            all.extend(sign_actions(dir, p)?);
            failed_reads.insert(key, run);
        }
    }
    if !dry_run {
        let listed: BTreeSet<String> = index
            .live_entries()
            .filter_map(|e| owner_of_locator(&e.locator))
            .map(|o| owner_b58(&o))
            .collect();
        failed_reads.retain(|k, _| listed.contains(k));
        save_failed_reads(dir, &failed_reads);
    }
    let cap = delist_cap(owners.len());
    let mut held_back = None;
    let over_cap = doubtful.len() > cap && !force_delist;
    for n in doubtful_notes {
        println!("{}{n}", if over_cap { "held back: " } else { "" });
    }
    if over_cap {
        // All of them, not just the excess: if River's format changed, none is real.
        let held = format!(
            "{} delisting(s) held back, more than the {cap} allowed without --force-delist \
             when the owner did not clearly ask for them. A change in River's configuration \
             format that this reader cannot parse looks exactly like this; check a room's \
             state, then re-run with --force-delist if the delistings are real. Rooms: {}",
            doubtful.len(),
            doubtful_rooms.join(", ")
        );
        if dry_run {
            println!("dry run: a real run would report: {held}");
        } else {
            held_back = Some(held);
        }
    } else {
        all.extend(doubtful);
    }
    if all.is_empty() {
        println!("{} room(s) checked, nothing to publish", owners.len());
    } else if dry_run {
        println!("dry run: {} record(s) not sent", all.len());
    } else {
        if let Some(floor) = resolved_floor {
            if !floor_is_current(dir, floor)? {
                bail!(
                    "River's room-contract pointer floor advanced or was withdrawn while \
                     room-refresh was running; refusing to publish records planned against \
                     a superseded room contract."
                );
            }
        }
        let n = all.len();
        send_recs(all).await?;
        println!("published {n} record(s) across {} room(s)", owners.len());
    }
    if failures == owners.len() {
        bail!("all {} room read(s) failed; aborting sweep", failures);
    }
    if failures > 0 || held_back.is_some() {
        return Err(PartialRoomRefreshError {
            failures,
            held_back,
        }
        .into());
    }
    Ok(())
}

pub async fn room_refresh(
    cli: &Cli,
    dir: &Path,
    owner: Option<&str>,
    state_file: Option<&PathBuf>,
    dry_run: bool,
    force_delist: bool,
) -> Result<()> {
    let now = now_secs();
    let index = require_index(cli, dir).await?;
    let owners: Vec<VerifyingKey> = match owner {
        Some(o) => vec![parse_owner(o).map_err(|e| anyhow!("{e}"))?],
        None => {
            if state_file.is_some() {
                bail!("--state-file needs a single owner key");
            }
            let mut v: Vec<VerifyingKey> = index
                .live_entries()
                .filter_map(|e| owner_of_locator(&e.locator))
                .collect();
            v.sort_by_key(|k| k.to_bytes());
            v.dedup();
            v
        }
    };
    // Resolve the pointer ONCE before planning so an unresolvable pointer aborts cleanly.
    let reader = match (owners.is_empty(), state_file) {
        (true, _) | (false, Some(_)) => None,
        (false, None) => Some(RoomReader::connect(cli, dir).await?),
    };
    let state_file_bytes = state_file.map(|p| read_state_file(p)).transpose()?;
    let resolved_floor = reader.as_ref().map(|r| r.resolved_floor);
    let reader = tokio::sync::Mutex::new(reader);
    room_refresh_with(
        dir,
        &index,
        &owners,
        resolved_floor.as_ref(),
        dry_run,
        force_delist,
        now,
        |o| {
            let reader = &reader;
            let state_file_bytes = state_file_bytes.clone();
            async move {
                if let Some(bytes) = state_file_bytes {
                    Ok(Some(bytes))
                } else {
                    let mut guard = reader.lock().await;
                    let r = guard
                        .as_mut()
                        .expect("a reader exists whenever there is no state file");
                    r.read(&o).await
                }
            }
        },
        |recs| send_delta(cli, dir, recs),
    )
    .await
}

fn hit_json(h: &RoomHit, now: u64) -> serde_json::Value {
    serde_json::json!({
        "owner_key": h.owner_key,
        "subject_id": h.subject_id,
        "title": h.title,
        "snippet": h.snippet,
        "snippet_source": match h.snippet_source {
            Some(TextSource::Curator) => "curator",
            Some(TextSource::Llm) => "llm",
            Some(TextSource::Owner) | None => "none",
        },
        "tags": h.tags,
        "featured": h.featured,
        "added_at": h.added_at,
        "availability": format!("{:?}", h.availability).to_lowercase(),
        "last_verified_at": h.last_verified_at,
        "config_version": h.config_version,
        "activity": h.activity.and_then(|a| a.label(now)),
    })
}

pub async fn rooms(
    cli: &Cli,
    dir: &Path,
    query: Option<&str>,
    tags: &[String],
    all: bool,
    only_live: bool,
    json: bool,
) -> Result<()> {
    let index = match fetch_state(cli, dir, false).await? {
        IndexRead::Present(s) => *s,
        IndexRead::Empty | IndexRead::Unfindable => bail!("the node could not read the index"),
    };
    let now = now_secs();
    let hits = search(
        &index,
        &RoomFilter {
            query: query.map(str::to_string),
            tags: tags.to_vec(),
            safe_search: !all,
            only_live,
            stale_after_secs: Some(atlas_rooms::entry::REVERIFY_AFTER_SECS * 2),
            now,
        },
    );
    if json {
        let v: Vec<_> = hits.iter().map(|h| hit_json(h, now)).collect();
        println!("{}", serde_json::to_string_pretty(&v)?);
    } else {
        for h in &hits {
            println!(
                "{}  {}  [{} / {:?}]\n    {}",
                h.owner_key,
                h.title,
                match h.snippet_source {
                    Some(TextSource::Curator) => "curator text",
                    Some(TextSource::Llm) => "llm text",
                    Some(TextSource::Owner) | None => "no description",
                },
                h.availability,
                h.snippet
            );
        }
        println!("{} room(s)", hits.len());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use atlas_common::{sign, IndexDelta, IndexParams, KeyAuth, KeyAuthBody};
    use ed25519_dalek::SigningKey;
    use freenet_migrate::pointer::PointerResolver;
    use freenet_migrate::Step;

    /// The trust anchor and the app id must derive the address River documents.
    /// A typo in either would resolve somebody else's pointer, or nothing.
    #[test]
    fn author_key_derives_the_documented_pointer() {
        let author = river_author_vk().unwrap();
        let mut r = PointerResolver::new(
            &author,
            ROOM_CONTRACT_APP_ID,
            PointerFloor::never_resolved(),
        )
        .unwrap();
        match r.next_action() {
            Step::Get(id) => assert_eq!(id.to_string(), ROOM_CONTRACT_POINTER_KEY),
            other => panic!("expected a GET, got {other:?}"),
        }
    }

    #[test]
    fn a_refresh_line_starts_with_the_owner_key_the_crawler_reads() {
        let key = "AcZWTTxzxjh3NQPYUgUhsqZ4Mcr2JCE9gXiGRY8nQ1qA";
        let owner = parse_owner(key).unwrap();
        assert_eq!(owner_line(&owner, "delist x"), format!("{key}: delist x"));
    }

    #[test]
    fn a_missing_room_is_unverifiable_not_gone() {
        let sk = SigningKey::from_bytes(&[3u8; 32]);
        let d = decision_for(&sk.verifying_key(), None);
        match d {
            Decision::Excluded(e, _) => assert!(!e.delists()),
            other => panic!("{other:?}"),
        }
    }

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("atlasctl-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn the_pointer_floor_round_trips_and_a_corrupt_one_is_an_error() {
        let dir = tmpdir("floor");
        // Missing file: never resolved.
        assert_eq!(load_floor(&dir).unwrap(), PointerFloor::never_resolved());
        let floor = PointerFloor::at(7, [9u8; 32]).unwrap();
        save_floor(&dir, &floor).unwrap();
        assert_eq!(load_floor(&dir).unwrap(), floor);
        let w = PointerFloor::withdrawn_at(8).unwrap();
        save_floor(&dir, &w).unwrap();
        assert_eq!(load_floor(&dir).unwrap(), w);
        // A corrupt file must NOT silently reset to never_resolved.
        std::fs::write(dir.join(FLOOR_FILE), "{not json").unwrap();
        assert!(load_floor(&dir).is_err());
        std::fs::write(
            dir.join(FLOOR_FILE),
            r#"{"version":3,"code_hash":"zzz","withdrawn":false}"#,
        )
        .unwrap();
        assert!(load_floor(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // -- the wiring from a room state through `sync_one` to signed records --

    // A minimal signed room state: only the fields the reader needs.
    #[derive(Serialize)]
    struct Cfg {
        configuration_version: u32,
        privacy_mode: &'static str,
        display: Disp,
    }
    #[derive(Serialize)]
    struct Disp {
        name: Name,
    }
    #[derive(Serialize)]
    enum Name {
        Public { value: Vec<u8> },
    }
    #[derive(Serialize)]
    struct Auth {
        configuration: Cfg,
        signature: ed25519_dalek::Signature,
    }
    #[derive(Serialize)]
    struct St {
        configuration: Auth,
    }

    fn room_state(sk: &SigningKey, v: u32, mode: &'static str, name: &str) -> Vec<u8> {
        use ed25519_dalek::Signer;
        let c = Cfg {
            configuration_version: v,
            privacy_mode: mode,
            display: Disp {
                name: Name::Public {
                    value: name.as_bytes().to_vec(),
                },
            },
        };
        let mut signed = Vec::new();
        ciborium::ser::into_writer(&c, &mut signed).unwrap();
        let st = St {
            configuration: Auth {
                configuration: c,
                signature: sk.sign(&signed),
            },
        };
        let mut out = Vec::new();
        ciborium::ser::into_writer(&st, &mut out).unwrap();
        out
    }

    fn index_with_keys(dir: &Path) -> (IndexState, IndexParams) {
        let root = SigningKey::from_bytes(&[1u8; 32]);
        let online = SigningKey::from_bytes(&[2u8; 32]);
        std::fs::write(dir.join("online.key"), online.to_bytes()).ok();
        let body = KeyAuthBody {
            version: 1,
            authorized: vec![online.verifying_key()],
        };
        let ka = KeyAuth {
            sig: sign(&body, &root),
            body,
        };
        (
            IndexState::initialized(ka),
            IndexParams {
                root_vk: root.verifying_key(),
                slug: "t".into(),
            },
        )
    }

    /// `room-add` submits the room (`submitted = true`), so a public room with no
    /// policy is signed, added, and accepted by the contract's own verification;
    /// then a refresh against a now-private state signs a tombstone for it.
    #[test]
    fn sync_one_adds_a_public_room_and_a_refresh_delists_it_when_private() {
        let dir = tmpdir("sync");
        let (mut state, params) = index_with_keys(&dir);
        let sk = SigningKey::from_bytes(&[5u8; 32]);
        let vk = sk.verifying_key();
        let st = room_state(&sk, 1, "Public", "Rust Chat");
        let (recs, notes, _read) = sync_one(
            &dir,
            &state,
            &vk,
            Some(st),
            None,
            &MintOptions::default(),
            100,
        )
        .unwrap();
        assert_eq!(recs.len(), 1, "{notes:?}");
        state
            .apply_delta(
                &IndexDelta {
                    key_auth: None,
                    records: recs,
                    apps: None,
                },
                &params,
            )
            .unwrap();
        assert_eq!(state.live_entries().count(), 1);

        let private = room_state(&sk, 2, "Private", "Rust Chat");
        let (recs, _, _) = sync_one(
            &dir,
            &state,
            &vk,
            Some(private),
            None,
            &MintOptions::default(),
            200,
        )
        .unwrap();
        assert_eq!(recs.len(), 1);
        state
            .apply_delta(
                &IndexDelta {
                    key_auth: None,
                    records: recs,
                    apps: None,
                },
                &params,
            )
            .unwrap();
        assert_eq!(state.live_entries().count(), 0);

        // A failed read (no state) changes nothing authoritative.
        let (recs, _, _) =
            sync_one(&dir, &state, &vk, None, None, &MintOptions::default(), 300).unwrap();
        assert!(recs.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_delist_cap_scales_with_the_sweep_and_has_a_floor() {
        assert_eq!(delist_cap(1), 3);
        assert_eq!(delist_cap(14), 3);
        assert_eq!(delist_cap(100), 20);
    }

    #[test]
    fn describe_read_reports_version_and_privacy_mode() {
        let sk = SigningKey::from_bytes(&[8u8; 32]);
        let vk = sk.verifying_key();
        let public = decision_for(&vk, Some(room_state(&sk, 7, "Public", "R")));
        assert_eq!(
            describe_read(&public),
            "read: owner-signed configuration version 7, privacy mode Public"
        );
        let private = decision_for(&vk, Some(room_state(&sk, 9, "Private", "R")));
        assert_eq!(
            describe_read(&private),
            "read: owner-signed configuration version 9, privacy mode Private"
        );
        assert!(describe_read(&decision_for(&vk, None)).starts_with("read: nothing verified"));
    }

    #[test]
    fn existing_rooms_refuse_flags_that_only_shape_a_new_entry() {
        let hit = RoomHit {
            owner_key: "k".into(),
            subject_id: "s".into(),
            title: "t".into(),
            snippet: String::new(),
            snippet_source: None,
            tags: vec![],
            featured: false,
            added_at: 0,
            availability: atlas_rooms::search::Availability::Live,
            last_verified_at: None,
            class: None,
            config_version: None,
            activity: None,
        };
        let none = ClassArgs::default();
        assert!(refuse_new_entry_flags_on_existing(Some(&hit), "", false, &none).is_ok());
        assert!(refuse_new_entry_flags_on_existing(Some(&hit), "a", false, &none).is_err());
        assert!(refuse_new_entry_flags_on_existing(Some(&hit), "", true, &none).is_err());
        let ext = ClassArgs {
            ext: vec!["a=b".into()],
            ..Default::default()
        };
        assert!(refuse_new_entry_flags_on_existing(Some(&hit), "", false, &ext).is_err());
        // A new room accepts all of them.
        assert!(refuse_new_entry_flags_on_existing(None, "a", true, &ext).is_ok());
    }

    #[test]
    fn inspect_room_state_for_crawler_enforces_listed_true_and_dedups_existing() {
        let dir = tmpdir("inspect-crawler");
        let (mut state, params) = index_with_keys(&dir);
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let vk = sk.verifying_key();
        let owner_str = owner_b58(&vk);

        // 1. Short handle (16 bytes) is rejected as InvalidOwner.
        let short_handle = bs58::encode([3u8; 16]).into_string();
        let rep = inspect_room_state_for_crawler(&state, &short_handle, &[]).unwrap();
        assert!(
            matches!(rep, RoomInspectReport::InvalidOwner { .. }),
            "{rep:?}"
        );

        // 2. Unlisted public room (listed == None) is Excluded.
        let unlisted = room_state(&sk, 1, "Public", "Unlisted Chat");
        let rep = inspect_room_state_for_crawler(&state, &owner_str, &unlisted).unwrap();
        assert!(
            matches!(rep, RoomInspectReport::Excluded { ref reason, .. } if reason.contains("not listed")),
            "{rep:?}"
        );

        // 3. Public room with listed == true is Eligible and carries public text.
        #[derive(Serialize)]
        struct Policy {
            listed: bool,
        }
        #[derive(Serialize)]
        struct ListedCfg {
            configuration_version: u32,
            privacy_mode: &'static str,
            display: Disp,
            public_admission: Policy,
        }
        #[derive(Serialize)]
        struct ListedAuth {
            configuration: ListedCfg,
            signature: ed25519_dalek::Signature,
        }
        #[derive(Serialize)]
        struct ListedSt {
            configuration: ListedAuth,
        }
        let make_listed = |listed: bool| -> Vec<u8> {
            use ed25519_dalek::Signer;
            let c = ListedCfg {
                configuration_version: 2,
                privacy_mode: "Public",
                display: Disp {
                    name: Name::Public {
                        value: b"Listed Rust Room".to_vec(),
                    },
                },
                public_admission: Policy { listed },
            };
            let mut signed = Vec::new();
            ciborium::ser::into_writer(&c, &mut signed).unwrap();
            let st = ListedSt {
                configuration: ListedAuth {
                    configuration: c,
                    signature: sk.sign(&signed),
                },
            };
            let mut out = Vec::new();
            ciborium::ser::into_writer(&st, &mut out).unwrap();
            out
        };

        let listed_false = make_listed(false);
        let rep = inspect_room_state_for_crawler(&state, &owner_str, &listed_false).unwrap();
        assert!(matches!(rep, RoomInspectReport::Excluded { .. }), "{rep:?}");

        let listed_true = make_listed(true);
        let rep = inspect_room_state_for_crawler(&state, &owner_str, &listed_true).unwrap();
        match rep {
            RoomInspectReport::Eligible {
                ref owner,
                ref name,
                configuration_version,
                ref text,
                ..
            } => {
                assert_eq!(owner, &owner_str);
                assert_eq!(name, "Listed Rust Room");
                assert_eq!(configuration_version, 2);
                assert!(text.contains("Listed Rust Room"), "{text}");
            }
            other => panic!("expected Eligible, got {other:?}"),
        }

        // 4. Once added with a general safe-search rating, safe search shows it
        // and subsequent crawler inspection sees AlreadyIndexed.
        let ch =
            Characterization::new("Discussion room for Rust developers.", TextSource::Llm).unwrap();
        let mint = MintOptions {
            tags: vec!["rust".into()],
            featured: false,
            class: Some(atlas_common::Classification {
                landing: atlas_common::Audience::new(atlas_common::Audience::GENERAL),
                has_adult_sections: false,
                volatility: atlas_common::Volatility::new(atlas_common::Volatility::FEED),
                classifier: 5,
                classified_at: 500,
            }),
            ext: None,
        };
        let (recs, _, _) = sync_one(
            &dir,
            &state,
            &vk,
            Some(listed_true.clone()),
            Some(&ch),
            &mint,
            500,
        )
        .unwrap();
        state
            .apply_delta(
                &atlas_common::IndexDelta {
                    key_auth: None,
                    records: recs,
                    apps: None,
                },
                &params,
            )
            .unwrap();
        let hits = search(&state, &RoomFilter::default());
        assert_eq!(
            hits.len(),
            1,
            "classified room must be visible under safe search"
        );
        assert_eq!(hits[0].title, "Listed Rust Room");

        let rep = inspect_room_state_for_crawler(&state, &owner_str, &listed_true).unwrap();
        assert!(
            matches!(rep, RoomInspectReport::AlreadyIndexed { .. }),
            "{rep:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn crawler_added_rooms_enforce_listed_at_add_and_delist_when_policy_is_cleared_on_refresh() {
        #[derive(Serialize)]
        struct Policy {
            listed: bool,
        }
        #[derive(Serialize)]
        struct ListedCfg {
            configuration_version: u32,
            privacy_mode: &'static str,
            display: Disp,
            #[serde(skip_serializing_if = "Option::is_none")]
            public_admission: Option<Policy>,
        }
        #[derive(Serialize)]
        struct ListedAuth {
            configuration: ListedCfg,
            signature: ed25519_dalek::Signature,
        }
        #[derive(Serialize)]
        struct ListedSt {
            configuration: ListedAuth,
        }
        let make_state = |sk: &SigningKey, cv: u32, listed: Option<bool>| -> Vec<u8> {
            use ed25519_dalek::Signer;
            let c = ListedCfg {
                configuration_version: cv,
                privacy_mode: "Public",
                display: Disp {
                    name: Name::Public {
                        value: b"Opt-In Room".to_vec(),
                    },
                },
                public_admission: listed.map(|l| Policy { listed: l }),
            };
            let mut signed = Vec::new();
            ciborium::ser::into_writer(&c, &mut signed).unwrap();
            let st = ListedSt {
                configuration: ListedAuth {
                    configuration: c,
                    signature: sk.sign(&signed),
                },
            };
            let mut out = Vec::new();
            ciborium::ser::into_writer(&st, &mut out).unwrap();
            out
        };

        let dir = tmpdir("opt-in-refresh");
        let (mut state, params) = index_with_keys(&dir);
        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let vk = sk.verifying_key();

        // 1. Add-time re-check (`submitted = false`, i.e. `--require-listed`):
        // refuses both `listed == None` and `listed == Some(false)`.
        let opt_in_mint = MintOptions {
            ext: Some(std::collections::BTreeMap::from([(
                EXT_SUBMISSION_BASIS.to_string(),
                SUBMISSION_OPT_IN.to_string(),
            )])),
            ..Default::default()
        };
        let (recs, notes, _) = sync_one_with_submission(
            &dir,
            &state,
            &vk,
            Some(make_state(&sk, 1, None)),
            false,
            None,
            &opt_in_mint,
            100,
        )
        .unwrap();
        assert!(
            recs.is_empty(),
            "listed=None must be refused at add time: {notes:?}"
        );
        assert!(notes.iter().any(|n| n.starts_with("not indexed")));

        let (recs, notes, _) = sync_one_with_submission(
            &dir,
            &state,
            &vk,
            Some(make_state(&sk, 1, Some(false))),
            false,
            None,
            &opt_in_mint,
            100,
        )
        .unwrap();
        assert!(
            recs.is_empty(),
            "listed=false must be refused at add time: {notes:?}"
        );

        // 2. Mints when `listed == Some(true)` and records `"sb": "o"`.
        let (recs, _, _) = sync_one_with_submission(
            &dir,
            &state,
            &vk,
            Some(make_state(&sk, 2, Some(true))),
            false,
            None,
            &opt_in_mint,
            100,
        )
        .unwrap();
        assert_eq!(recs.len(), 1);
        state
            .apply_delta(
                &atlas_common::IndexDelta {
                    key_auth: None,
                    records: recs,
                    apps: None,
                },
                &params,
            )
            .unwrap();
        assert_eq!(state.live_entries().count(), 1);
        assert!(
            !entry_is_curator_submitted(&state, &vk),
            "crawler-added room must be marked as opt-in only"
        );

        // 3. A rename while still `listed = true` updates the entry and preserves `"sb": "o"`.
        let make_named = |sk: &SigningKey, cv: u32, name: &[u8], listed: Option<bool>| -> Vec<u8> {
            use ed25519_dalek::Signer;
            let c = ListedCfg {
                configuration_version: cv,
                privacy_mode: "Public",
                display: Disp {
                    name: Name::Public {
                        value: name.to_vec(),
                    },
                },
                public_admission: listed.map(|l| Policy { listed: l }),
            };
            let mut signed = Vec::new();
            ciborium::ser::into_writer(&c, &mut signed).unwrap();
            let st = ListedSt {
                configuration: ListedAuth {
                    configuration: c,
                    signature: sk.sign(&signed),
                },
            };
            let mut out = Vec::new();
            ciborium::ser::into_writer(&st, &mut out).unwrap();
            out
        };
        let submitted = entry_is_curator_submitted(&state, &vk);
        assert!(!submitted);
        let (recs, _, _) = sync_one_with_submission(
            &dir,
            &state,
            &vk,
            Some(make_named(&sk, 3, b"Renamed Opt-In Room", Some(true))),
            submitted,
            None,
            &MintOptions::default(),
            150,
        )
        .unwrap();
        assert_eq!(recs.len(), 1);
        state
            .apply_delta(
                &atlas_common::IndexDelta {
                    key_auth: None,
                    records: recs,
                    apps: None,
                },
                &params,
            )
            .unwrap();
        assert!(
            !entry_is_curator_submitted(&state, &vk),
            "opt-in provenance must survive a rename refresh"
        );

        // 4. Owner later turns off open admission in River (`public_admission = None`,
        // so `listed == None` at version 4). Refresh uses `entry_is_curator_submitted`
        // (`false`) and delists the room!
        let submitted = entry_is_curator_submitted(&state, &vk);
        let (recs, notes, _) = sync_one_with_submission(
            &dir,
            &state,
            &vk,
            Some(make_named(&sk, 4, b"Renamed Opt-In Room", None)),
            submitted,
            None,
            &MintOptions::default(),
            200,
        )
        .unwrap();
        assert_eq!(
            recs.len(),
            1,
            "clearing public_admission must delist: {notes:?}"
        );
        state
            .apply_delta(
                &atlas_common::IndexDelta {
                    key_auth: None,
                    records: recs,
                    apps: None,
                },
                &params,
            )
            .unwrap();
        assert_eq!(state.live_entries().count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn room_add_policy_guards_existing_curator_rooms_and_rename_clears_opt_in_rating() {
        use ed25519_dalek::{Signer, SigningKey};

        #[derive(serde::Serialize)]
        struct Policy {
            listed: bool,
        }
        #[derive(serde::Serialize)]
        struct PubVal {
            #[serde(rename = "Public")]
            pub_val: Val,
        }
        #[derive(serde::Serialize)]
        struct Val {
            value: Vec<u8>,
        }
        #[derive(serde::Serialize)]
        struct Disp {
            name: PubVal,
        }
        #[derive(serde::Serialize)]
        struct ListedCfg {
            owner_member_id: u64,
            configuration_version: u32,
            privacy_mode: &'static str,
            display: Disp,
            public_admission: Option<Policy>,
        }
        #[derive(serde::Serialize)]
        struct ListedAuth {
            configuration: ListedCfg,
            signature: ed25519_dalek::Signature,
        }
        #[derive(serde::Serialize)]
        struct ListedSt {
            configuration: ListedAuth,
        }

        let make_listed = |sk: &SigningKey, cv: u32, name: &[u8], listed: Option<bool>| {
            let c = ListedCfg {
                owner_member_id: 1,
                configuration_version: cv,
                privacy_mode: "Public",
                display: Disp {
                    name: PubVal {
                        pub_val: Val {
                            value: name.to_vec(),
                        },
                    },
                },
                public_admission: listed.map(|l| Policy { listed: l }),
            };
            let mut signed = Vec::new();
            ciborium::ser::into_writer(&c, &mut signed).unwrap();
            let st = ListedSt {
                configuration: ListedAuth {
                    configuration: c,
                    signature: sk.sign(&signed),
                },
            };
            let mut out = Vec::new();
            ciborium::ser::into_writer(&st, &mut out).unwrap();
            out
        };

        let dir = tmpdir("policy-and-rename");
        let (mut state, params) = index_with_keys(&dir);
        let sk = SigningKey::from_bytes(&[23u8; 32]);
        let vk = sk.verifying_key();

        // 1. Empty index defaults to curator-submitted (`!saw_room`).
        assert!(entry_is_curator_submitted(&state, &vk));

        // 2. Curator adds a pre-policy room (`listed == None`, e.g. River Lobby) with `general` class.
        let general_class = atlas_common::Classification {
            landing: atlas_common::Audience::new(atlas_common::Audience::GENERAL),
            has_adult_sections: false,
            volatility: atlas_common::Volatility::new(atlas_common::Volatility::FEED),
            classifier: 0,
            classified_at: 100,
        };
        let mut curator_ext = None;
        let (sub_flag, prom_flag) = prepare_room_add_policy(false, None, &mut curator_ext).unwrap();
        assert_eq!((sub_flag, prom_flag), (true, true));
        assert!(curator_ext.is_none());

        let curator_mint = MintOptions {
            class: Some(general_class.clone()),
            ext: curator_ext,
            ..Default::default()
        };
        let (recs, _, _) = sync_one_with_policy(
            &dir,
            &state,
            &vk,
            Some(room_state(&sk, 1, "Public", "Curator Lobby")),
            sub_flag,
            prom_flag,
            None,
            &curator_mint,
            100,
        )
        .unwrap();
        assert_eq!(recs.len(), 1);
        state
            .apply_delta(
                &atlas_common::IndexDelta {
                    key_auth: None,
                    records: recs,
                    apps: None,
                },
                &params,
            )
            .unwrap();

        // Curator room has `entry_is_curator_submitted == true`, does NOT delist on refresh with `listed == None`,
        // and keeps its `general` class across an owner rename.
        assert!(entry_is_curator_submitted(&state, &vk));
        let (refresh_recs, _, _) = sync_one_with_submission(
            &dir,
            &state,
            &vk,
            Some(room_state(&sk, 1, "Public", "Curator Lobby")),
            entry_is_curator_submitted(&state, &vk),
            None,
            &MintOptions::default(),
            110,
        )
        .unwrap();
        assert!(
            refresh_recs.is_empty(),
            "curator room with listed=None must not delist on refresh"
        );
        let (rename_recs, _, _) = sync_one_with_submission(
            &dir,
            &state,
            &vk,
            Some(room_state(&sk, 2, "Public", "Curator Lobby v2")),
            entry_is_curator_submitted(&state, &vk),
            None,
            &MintOptions::default(),
            120,
        )
        .unwrap();
        assert_eq!(rename_recs.len(), 1);
        state
            .apply_delta(
                &atlas_common::IndexDelta {
                    key_auth: None,
                    records: rename_recs,
                    apps: None,
                },
                &params,
            )
            .unwrap();
        let existing_hit = find_room(&state, &owner_b58(&vk), &RoomFilter::default()).unwrap();
        assert!(
            existing_hit.class.is_some(),
            "renamed curator room must keep its classification"
        );
        assert!(
            search(&state, &RoomFilter::default())
                .iter()
                .any(|h| h.owner_key == owner_b58(&vk)),
            "renamed curator room must remain visible in safe-search room discovery"
        );

        // 3. `prepare_room_add_policy` refuses `--require-listed` when an entry already exists!
        let mut ext = None;
        let err = prepare_room_add_policy(true, Some(&existing_hit), &mut ext)
            .expect_err("--require-listed on an existing room must be refused");
        assert!(err.to_string().contains("already indexed"), "{err}");

        // 4. Opt-in crawler-added room (`--require-listed`):
        //    - Non-renaming config bump keeps `class: Some(general)`.
        //    - Owner rename clears `class` to `None` (hidden under safe search!).
        //    - Explicit curator `room-add` (`promote_opt_in = true`) promotes it to curator-submitted.
        let sk2 = SigningKey::from_bytes(&[24u8; 32]);
        let vk2 = sk2.verifying_key();
        let mut opt_ext = None;
        let (opt_sub, opt_prom) = prepare_room_add_policy(true, None, &mut opt_ext).unwrap();
        assert_eq!((opt_sub, opt_prom), (false, false));
        let opt_mint = MintOptions {
            class: Some(general_class),
            ext: opt_ext,
            ..Default::default()
        };
        let (recs, _, _) = sync_one_with_policy(
            &dir,
            &state,
            &vk2,
            Some(make_listed(&sk2, 1, b"Safe Name", Some(true))),
            opt_sub,
            opt_prom,
            None,
            &opt_mint,
            200,
        )
        .unwrap();
        assert_eq!(recs.len(), 1);
        state
            .apply_delta(
                &atlas_common::IndexDelta {
                    key_auth: None,
                    records: recs,
                    apps: None,
                },
                &params,
            )
            .unwrap();
        assert!(
            search(&state, &RoomFilter::default())
                .iter()
                .any(|h| h.owner_key == owner_b58(&vk2)),
            "rated opt-in room must appear in safe-search discovery"
        );

        // Non-renaming cv bump (1 -> 2, same title "Safe Name") keeps `class` and safe-search visibility.
        let (recs, _, _) = sync_one_with_submission(
            &dir,
            &state,
            &vk2,
            Some(make_listed(&sk2, 2, b"Safe Name", Some(true))),
            entry_is_curator_submitted(&state, &vk2),
            None,
            &MintOptions::default(),
            210,
        )
        .unwrap();
        assert_eq!(recs.len(), 1);
        state
            .apply_delta(
                &atlas_common::IndexDelta {
                    key_auth: None,
                    records: recs,
                    apps: None,
                },
                &params,
            )
            .unwrap();
        assert!(
            search(&state, &RoomFilter::default())
                .iter()
                .any(|h| h.owner_key == owner_b58(&vk2)),
            "non-renaming refresh must keep opt-in room visible in safe-search discovery"
        );

        // Owner rename ("Safe Name" -> "Unrated New Name") clears `class` to `None`, hiding it under safe search!
        let (recs, _, _) = sync_one_with_submission(
            &dir,
            &state,
            &vk2,
            Some(make_listed(&sk2, 3, b"Unrated New Name", Some(true))),
            entry_is_curator_submitted(&state, &vk2),
            None,
            &MintOptions::default(),
            220,
        )
        .unwrap();
        assert_eq!(recs.len(), 1);
        state
            .apply_delta(
                &atlas_common::IndexDelta {
                    key_auth: None,
                    records: recs,
                    apps: None,
                },
                &params,
            )
            .unwrap();
        let renamed_hit = find_room(&state, &owner_b58(&vk2), &RoomFilter::default()).unwrap();
        assert!(
            renamed_hit.class.is_none(),
            "renaming an opt-in room must clear its one-time classification"
        );
        assert!(
            !search(&state, &RoomFilter::default())
                .iter()
                .any(|h| h.owner_key == owner_b58(&vk2)),
            "renaming an opt-in room must hide it under safe-search discovery"
        );

        // Curator explicitly runs `room-add` (`!require_listed`) -> promotes room out of `sb=o`!
        let hit2 = find_room(
            &state,
            &owner_b58(&vk2),
            &RoomFilter {
                safe_search: false,
                ..Default::default()
            },
        )
        .unwrap();
        let mut p_ext = None;
        let (p_sub, p_prom) = prepare_room_add_policy(false, Some(&hit2), &mut p_ext).unwrap();
        assert_eq!((p_sub, p_prom), (true, true));
        let (recs, _, _) = sync_one_with_policy(
            &dir,
            &state,
            &vk2,
            Some(make_listed(&sk2, 3, b"Unrated New Name", None)),
            p_sub,
            p_prom,
            None,
            &MintOptions::default(),
            230,
        )
        .unwrap();
        assert_eq!(recs.len(), 1);
        state
            .apply_delta(
                &atlas_common::IndexDelta {
                    key_auth: None,
                    records: recs,
                    apps: None,
                },
                &params,
            )
            .unwrap();
        assert!(
            entry_is_curator_submitted(&state, &vk2),
            "curator room-add must promote an opt-in room to curator-submitted"
        );

        // 5. `inspect_room_state_for_crawler` reports `RoomInspectReport::Collision` when a non-Room
        //    entry already occupies `app:river/<owner>`.
        let sk3 = SigningKey::from_bytes(&[25u8; 32]);
        let vk3 = sk3.verifying_key();
        let online_bytes: [u8; 32] = std::fs::read(dir.join("online.key"))
            .unwrap()
            .try_into()
            .unwrap();
        let online = SigningKey::from_bytes(&online_bytes);
        let conflict_entry = atlas_common::IndexEntry {
            subject_id: atlas_common::SubjectId::random(),
            version: 1,
            locator: atlas_rooms::eligibility::room_locator(&vk3),
            kind: atlas_common::Kind::new("Site"),
            title: "Conflicting Site".into(),
            snippet: "Not a room.".into(),
            tags: vec![],
            featured: false,
            added_at: 300,
            class: None,
            verified: None,
            ext: None,
        };
        let conflict_body = atlas_common::RecordBody::Live(conflict_entry);
        let conflict_rec = SignedRecord {
            sig: atlas_common::sign(&conflict_body, &online),
            by: online.verifying_key(),
            body: conflict_body,
        };
        state
            .apply_delta(
                &atlas_common::IndexDelta {
                    key_auth: None,
                    records: vec![conflict_rec],
                    apps: None,
                },
                &params,
            )
            .unwrap();
        let report = inspect_room_state_for_crawler(
            &state,
            &owner_b58(&vk3),
            &make_listed(&sk3, 1, b"Valid Listed Room", Some(true)),
        )
        .unwrap();
        assert!(
            matches!(report, RoomInspectReport::Collision { .. }),
            "expected Collision, got {report:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn inspect_room_state_for_crawler_with_options_include_indexed_and_stale_guard() {
        use ed25519_dalek::Signer;
        let dir = tmpdir("room-inspect-indexed");
        let (mut state, params) = index_with_keys(&dir);

        let make_room = |sk: &SigningKey, cv: u32, name: &[u8], listed: Option<bool>| {
            #[derive(Serialize)]
            struct Policy {
                listed: bool,
            }
            #[derive(Serialize)]
            enum Sealed {
                Public { value: Vec<u8> },
            }
            #[derive(Serialize)]
            enum Privacy {
                Public,
            }
            #[derive(Serialize)]
            struct Display {
                name: Sealed,
            }
            #[derive(Serialize)]
            struct Cfg {
                configuration_version: u32,
                privacy_mode: Privacy,
                display: Display,
                #[serde(skip_serializing_if = "Option::is_none")]
                public_admission: Option<Policy>,
            }
            #[derive(Serialize)]
            struct AuthCfg {
                configuration: ciborium::Value,
                signature: ed25519_dalek::Signature,
            }
            #[derive(Serialize)]
            struct State {
                configuration: AuthCfg,
            }
            let cfg = Cfg {
                configuration_version: cv,
                privacy_mode: Privacy::Public,
                display: Display {
                    name: Sealed::Public {
                        value: name.to_vec(),
                    },
                },
                public_admission: listed.map(|l| Policy { listed: l }),
            };
            let val = ciborium::Value::serialized(&cfg).unwrap();
            let mut signed = Vec::new();
            ciborium::ser::into_writer(&val, &mut signed).unwrap();
            let sig = sk.sign(&signed);
            let mut out = Vec::new();
            ciborium::ser::into_writer(
                &State {
                    configuration: AuthCfg {
                        configuration: val,
                        signature: sig,
                    },
                },
                &mut out,
            )
            .unwrap();
            out
        };

        // Curator-submitted room (no ext.sb="o") at cv=3 with listed=None
        let sk_cur = SigningKey::from_bytes(&[31u8; 32]);
        let vk_cur = sk_cur.verifying_key();
        let cur_bytes_v3 = make_room(&sk_cur, 3, b"Curator Lobby", None);
        let (recs, _, _) = sync_one_with_submission(
            &dir,
            &state,
            &vk_cur,
            Some(cur_bytes_v3.clone()),
            true,
            None,
            &MintOptions::default(),
            100,
        )
        .unwrap();
        state
            .apply_delta(
                &atlas_common::IndexDelta {
                    key_auth: None,
                    records: recs,
                    apps: None,
                },
                &params,
            )
            .unwrap();

        // Default (include_indexed=false) still returns AlreadyIndexed.
        let rep_default = inspect_room_state_for_crawler_with_options(
            &state,
            &owner_b58(&vk_cur),
            &cur_bytes_v3,
            false,
        )
        .unwrap();
        assert!(matches!(
            rep_default,
            RoomInspectReport::AlreadyIndexed { .. }
        ));

        // With include_indexed=true, curator room with listed=None is Eligible and carries subject_id.
        let rep_inc = inspect_room_state_for_crawler_with_options(
            &state,
            &owner_b58(&vk_cur),
            &cur_bytes_v3,
            true,
        )
        .unwrap();
        assert!(
            matches!(
                rep_inc,
                RoomInspectReport::Eligible {
                    configuration_version: 3,
                    subject_id: Some(_),
                    ..
                }
            ),
            "expected Eligible with subject_id, got {rep_inc:?}"
        );

        // Stale read (cv=2 < stored cv=3) must fail as an error on BOTH Excluded and Eligible paths.
        let cur_bytes_v2_excl = make_room(&sk_cur, 2, b"Old Name", Some(false));
        let stale_excl = inspect_room_state_for_crawler_with_options(
            &state,
            &owner_b58(&vk_cur),
            &cur_bytes_v2_excl,
            true,
        );
        assert!(
            stale_excl.is_err(),
            "stale config version on Excluded path must error: {stale_excl:?}"
        );
        let cur_bytes_v2_elig = make_room(&sk_cur, 2, b"Old Name", None);
        let stale_elig = inspect_room_state_for_crawler_with_options(
            &state,
            &owner_b58(&vk_cur),
            &cur_bytes_v2_elig,
            true,
        );
        assert!(
            stale_elig.is_err(),
            "stale config version on Eligible path must error: {stale_elig:?}"
        );

        // Opt-in room (ext.sb="o") at cv=2: clearing public_admission (listed=None) is Excluded.
        let sk_opt = SigningKey::from_bytes(&[32u8; 32]);
        let vk_opt = sk_opt.verifying_key();
        let opt_bytes_listed = make_room(&sk_opt, 2, b"OptIn Room", Some(true));
        let mut ext = std::collections::BTreeMap::new();
        ext.insert(
            atlas_rooms::entry::EXT_SUBMISSION_BASIS.into(),
            atlas_rooms::entry::SUBMISSION_OPT_IN.into(),
        );
        let (recs2, _, _) = sync_one_with_submission(
            &dir,
            &state,
            &vk_opt,
            Some(opt_bytes_listed),
            false,
            None,
            &MintOptions {
                ext: Some(ext),
                ..Default::default()
            },
            200,
        )
        .unwrap();
        state
            .apply_delta(
                &atlas_common::IndexDelta {
                    key_auth: None,
                    records: recs2,
                    apps: None,
                },
                &params,
            )
            .unwrap();

        let opt_bytes_cleared = make_room(&sk_opt, 3, b"OptIn Room", None);
        let rep_opt = inspect_room_state_for_crawler_with_options(
            &state,
            &owner_b58(&vk_opt),
            &opt_bytes_cleared,
            true,
        )
        .unwrap();
        assert!(
            matches!(rep_opt, RoomInspectReport::Excluded { .. }),
            "opt-in room with cleared public_admission must be Excluded: {rep_opt:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn room_refresh_delists_both_curator_and_opt_in_rooms_when_listed_false() {
        use ed25519_dalek::Signer;
        let dir = tmpdir("refresh-listed-false");
        let (mut state, params) = index_with_keys(&dir);

        let make_room = |sk: &SigningKey, cv: u32, name: &[u8], listed: Option<bool>| {
            #[derive(Serialize)]
            struct Policy {
                listed: bool,
            }
            #[derive(Serialize)]
            enum Sealed {
                Public { value: Vec<u8> },
            }
            #[derive(Serialize)]
            enum Privacy {
                Public,
            }
            #[derive(Serialize)]
            struct Display {
                name: Sealed,
            }
            #[derive(Serialize)]
            struct Cfg {
                configuration_version: u32,
                privacy_mode: Privacy,
                display: Display,
                #[serde(skip_serializing_if = "Option::is_none")]
                public_admission: Option<Policy>,
            }
            #[derive(Serialize)]
            struct AuthCfg {
                configuration: ciborium::Value,
                signature: ed25519_dalek::Signature,
            }
            #[derive(Serialize)]
            struct State {
                configuration: AuthCfg,
            }
            let cfg = Cfg {
                configuration_version: cv,
                privacy_mode: Privacy::Public,
                display: Display {
                    name: Sealed::Public {
                        value: name.to_vec(),
                    },
                },
                public_admission: listed.map(|l| Policy { listed: l }),
            };
            let val = ciborium::Value::serialized(&cfg).unwrap();
            let mut signed = Vec::new();
            ciborium::ser::into_writer(&val, &mut signed).unwrap();
            let sig = sk.sign(&signed);
            let mut out = Vec::new();
            ciborium::ser::into_writer(
                &State {
                    configuration: AuthCfg {
                        configuration: val,
                        signature: sig,
                    },
                },
                &mut out,
            )
            .unwrap();
            out
        };

        // Curator-submitted room and opt-in room both start listed.
        let sk_cur = SigningKey::from_bytes(&[41u8; 32]);
        let vk_cur = sk_cur.verifying_key();
        let (recs, _, _) = sync_one_with_submission(
            &dir,
            &state,
            &vk_cur,
            Some(make_room(&sk_cur, 1, b"Curator Room", Some(true))),
            true,
            None,
            &MintOptions::default(),
            100,
        )
        .unwrap();
        state
            .apply_delta(
                &atlas_common::IndexDelta {
                    key_auth: None,
                    records: recs,
                    apps: None,
                },
                &params,
            )
            .unwrap();

        let sk_opt = SigningKey::from_bytes(&[42u8; 32]);
        let vk_opt = sk_opt.verifying_key();
        let mut ext = std::collections::BTreeMap::new();
        ext.insert(
            atlas_rooms::entry::EXT_SUBMISSION_BASIS.into(),
            atlas_rooms::entry::SUBMISSION_OPT_IN.into(),
        );
        let (recs, _, _) = sync_one_with_submission(
            &dir,
            &state,
            &vk_opt,
            Some(make_room(&sk_opt, 1, b"OptIn Room", Some(true))),
            false,
            None,
            &MintOptions {
                ext: Some(ext),
                ..Default::default()
            },
            100,
        )
        .unwrap();
        state
            .apply_delta(
                &atlas_common::IndexDelta {
                    key_auth: None,
                    records: recs,
                    apps: None,
                },
                &params,
            )
            .unwrap();

        // Both rooms flip listed=false at cv=2; room-refresh delists both.
        for (sk, vk) in [(&sk_cur, &vk_cur), (&sk_opt, &vk_opt)] {
            let sub = entry_is_curator_submitted(&state, vk);
            let (recs, _, _) = sync_one_with_submission(
                &dir,
                &state,
                vk,
                Some(make_room(sk, 2, b"Room", Some(false))),
                sub,
                None,
                &MintOptions::default(),
                200,
            )
            .unwrap();
            assert_eq!(recs.len(), 1);
            assert!(matches!(recs[0].body, RecordBody::Tomb(_)));
            state
                .apply_delta(
                    &atlas_common::IndexDelta {
                        key_auth: None,
                        records: recs,
                        apps: None,
                    },
                    &params,
                )
                .unwrap();
            assert!(
                find_room(
                    &state,
                    &owner_b58(vk),
                    &RoomFilter {
                        safe_search: false,
                        ..Default::default()
                    }
                )
                .is_none(),
                "listed=false must delist room {}",
                owner_b58(vk)
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_floor_does_not_regress_or_overwrite_corrupt_file() {
        let dir = tmpdir("floor-monotonic");
        let f8 = PointerFloor::at(8, [8u8; 32]).unwrap();
        let f7 = PointerFloor::at(7, [7u8; 32]).unwrap();
        save_floor(&dir, &f8).unwrap();
        assert_eq!(load_floor(&dir).unwrap(), f8);

        // Lower version must not overwrite a higher persisted floor and signals superseded.
        assert!(!save_floor_checked(&dir, &f7).unwrap());
        assert_eq!(load_floor(&dir).unwrap(), f8);

        // Non-withdrawn at the same version must not overwrite a withdrawn floor.
        let w9 = PointerFloor::withdrawn_at(9).unwrap();
        let f9 = PointerFloor::at(9, [9u8; 32]).unwrap();
        assert!(save_floor_checked(&dir, &w9).unwrap());
        assert!(!save_floor_checked(&dir, &f9).unwrap());
        assert_eq!(load_floor(&dir).unwrap(), w9);

        // Equal-version hash tiebreak: lower code_hash wins, matching freenet-migrate.
        let low10 = PointerFloor::at(10, [1u8; 32]).unwrap();
        let high10 = PointerFloor::at(10, [2u8; 32]).unwrap();
        assert!(save_floor_checked(&dir, &high10).unwrap());
        assert_eq!(load_floor(&dir).unwrap(), high10);
        assert!(save_floor_checked(&dir, &low10).unwrap());
        assert_eq!(load_floor(&dir).unwrap(), low10);
        assert!(!save_floor_checked(&dir, &high10).unwrap());
        assert_eq!(load_floor(&dir).unwrap(), low10);
        assert!(!floor_is_current(&dir, &high10).unwrap());
        assert!(floor_is_current(&dir, &low10).unwrap());

        // Corrupt floor file must error AND leave its bytes untouched.
        let corrupt = b"{not valid json";
        std::fs::write(dir.join(FLOOR_FILE), corrupt).unwrap();
        let f11 = PointerFloor::at(11, [11u8; 32]).unwrap();
        assert!(save_floor(&dir, &f11).is_err());
        assert_eq!(std::fs::read(dir.join(FLOOR_FILE)).unwrap(), corrupt);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_and_persist_floor_saves_withdrawal_before_error_and_catches_concurrent_advance() {
        use ed25519_dalek::Signer;
        use freenet_migrate::pointer::{pointer_params, pointer_signing_message, PointerRecord};
        let dir = tmpdir("floor-resolve-persist");
        let sk = SigningKey::from_bytes(&[73u8; 32]);
        let vk = sk.verifying_key();
        let params = pointer_params(&vk, ROOM_CONTRACT_APP_ID).unwrap();
        let sign_rec = |version: u32, code_hash: [u8; 32]| -> PointerRecord {
            let msg = pointer_signing_message(&params, version, &code_hash);
            PointerRecord {
                version,
                code_hash,
                signature: sk.sign(&msg).to_bytes(),
            }
        };

        struct FixedIo(Vec<u8>);
        impl PointerIo for FixedIo {
            type Error = std::convert::Infallible;
            async fn get_pointer(
                &mut self,
                _id: ContractInstanceId,
            ) -> std::result::Result<PointerFetch, Self::Error> {
                Ok(PointerFetch::State(self.0.clone()))
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();

        // 1. Signed withdrawal is persisted BEFORE resolve_and_persist_floor returns Err.
        let withdrawn_rec = sign_rec(5, [0u8; 32]);
        let mut io = FixedIo(withdrawn_rec.encode().to_vec());
        let outcome = rt
            .block_on(resolve_app_pointer(
                &mut io,
                &vk,
                ROOM_CONTRACT_APP_ID,
                PointerFloor::never_resolved(),
            ))
            .unwrap();
        assert!(matches!(
            outcome,
            PointerOutcome::Withdrawn { version: 5, .. }
        ));
        let err = resolve_and_persist_floor(&dir, &outcome).unwrap_err();
        assert!(err.to_string().contains("withdrawn"), "err={err:#}");
        let on_disk = load_floor(&dir).unwrap();
        assert!(on_disk.is_withdrawn());
        assert_eq!(on_disk.version(), 5);

        // 2. Unchanged resolution fails if disk floor concurrently advanced (or withdrew).
        let dir2 = tmpdir("floor-resolve-race");
        let rec6 = sign_rec(6, [20u8; 32]);
        let f6 = PointerFloor::at(6, [20u8; 32]).unwrap();
        save_floor(&dir2, &f6).unwrap();
        let mut io2 = FixedIo(rec6.encode().to_vec());
        let unchanged = rt
            .block_on(resolve_app_pointer(&mut io2, &vk, ROOM_CONTRACT_APP_ID, f6))
            .unwrap();
        assert!(matches!(unchanged, PointerOutcome::Unchanged(_)));
        let lower6 = PointerFloor::at(6, [10u8; 32]).unwrap();
        assert!(save_floor_checked(&dir2, &lower6).unwrap());
        let err2 = resolve_and_persist_floor(&dir2, &unchanged).unwrap_err();
        assert!(
            err2.to_string().contains("advanced concurrently"),
            "err2={err2:#}"
        );

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn room_inspect_json_emits_integer_message_authors_index_version_and_explicit_truncated() {
        let rep = RoomInspectReport::Eligible {
            owner: "owner-b58".into(),
            name: "Lobby".into(),
            configuration_version: 2,
            text: "River public chat room\nRoom name: Lobby".into(),
            messages: vec!["hi".into(), "anon".into()],
            message_authors: vec![Some(-42), None],
            subject_id: Some("subj-1".into()),
            index_version: Some(7),
            truncated: false,
        };
        let v: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&rep).unwrap()).unwrap();
        assert_eq!(v["status"], "eligible");
        assert_eq!(v["message_authors"], serde_json::json!([-42, null]));
        assert_eq!(v["subject_id"], "subj-1");
        assert_eq!(v["index_version"], 7);
        assert_eq!(v["truncated"], serde_json::json!(false));
    }

    #[test]
    fn check_expected_config_version_and_verify_fetched_index_guards() {
        use ed25519_dalek::Signer;
        let dir = tmpdir("ecv-verify-guards");
        let (mut state, params) = index_with_keys(&dir);
        std::fs::write(dir.join("root.key"), [1u8; 32]).unwrap();

        // 1. verify_fetched_index accepts valid state and rejects tampered/forged state.
        verify_fetched_index(&dir, "test", state.clone()).unwrap();
        let rogue_sk = SigningKey::from_bytes(&[99u8; 32]);
        let rogue_body = atlas_common::RecordBody::Live(atlas_common::IndexEntry {
            subject_id: atlas_common::SubjectId::random(),
            version: 1,
            kind: atlas_common::Kind::new(atlas_common::Kind::SITE),
            title: "Forged".into(),
            snippet: "s".into(),
            tags: vec![],
            locator: atlas_common::Locator::Freenet {
                contract_id: "1".repeat(44),
                path: String::new(),
            },
            featured: false,
            added_at: 1,
            class: None,
            verified: None,
            ext: None,
        });
        let rogue_rec = atlas_common::SignedRecord {
            sig: atlas_common::sign(&rogue_body, &rogue_sk),
            by: rogue_sk.verifying_key(),
            body: rogue_body,
        };
        state
            .records
            .insert(rogue_rec.body.subject_id().clone(), rogue_rec);
        let err = verify_fetched_index(&dir, "test", state).unwrap_err();
        assert!(format!("{err:#}").contains("verification"), "{err:#}");

        // 2. check_expected_config_version: match passes, mismatch errors, Excluded errors.
        let make_room = |sk: &SigningKey, cv: u32, listed: Option<bool>| {
            #[derive(Serialize)]
            struct Policy {
                listed: bool,
            }
            #[derive(Serialize)]
            enum Sealed {
                Public { value: Vec<u8> },
            }
            #[derive(Serialize)]
            enum Privacy {
                Public,
            }
            #[derive(Serialize)]
            struct Display {
                name: Sealed,
            }
            #[derive(Serialize)]
            struct Cfg {
                configuration_version: u32,
                privacy_mode: Privacy,
                display: Display,
                #[serde(skip_serializing_if = "Option::is_none")]
                public_admission: Option<Policy>,
            }
            #[derive(Serialize)]
            struct AuthCfg {
                configuration: ciborium::Value,
                signature: ed25519_dalek::Signature,
            }
            #[derive(Serialize)]
            struct State {
                configuration: AuthCfg,
            }
            let cfg = Cfg {
                configuration_version: cv,
                privacy_mode: Privacy::Public,
                display: Display {
                    name: Sealed::Public {
                        value: b"Room".to_vec(),
                    },
                },
                public_admission: listed.map(|l| Policy { listed: l }),
            };
            let val = ciborium::Value::serialized(&cfg).unwrap();
            let mut signed = Vec::new();
            ciborium::ser::into_writer(&val, &mut signed).unwrap();
            let sig = sk.sign(&signed);
            let mut out = Vec::new();
            ciborium::ser::into_writer(
                &State {
                    configuration: AuthCfg {
                        configuration: val,
                        signature: sig,
                    },
                },
                &mut out,
            )
            .unwrap();
            out
        };
        let sk = SigningKey::from_bytes(&[12u8; 32]);
        let vk = sk.verifying_key();
        let bytes_v5 = make_room(&sk, 5, Some(true));
        check_expected_config_version(&vk, Some(&bytes_v5), false, 5).unwrap();

        let err_mismatch =
            check_expected_config_version(&vk, Some(&bytes_v5), false, 4).unwrap_err();
        assert!(
            format!("{err_mismatch:#}").contains("configuration_version changed"),
            "{err_mismatch:#}"
        );

        let bytes_unlisted = make_room(&sk, 5, Some(false));
        let err_excl =
            check_expected_config_version(&vk, Some(&bytes_unlisted), false, 5).unwrap_err();
        assert!(
            format!("{err_excl:#}").contains("no longer eligible"),
            "{err_excl:#}"
        );
        let _ = params;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The sweep measures the rooms it reads; nothing else does.
    #[test]
    fn a_refresh_publishes_how_active_a_room_is() {
        let dir = tmpdir("refresh-activity");
        let (mut state, params) = index_with_keys(&dir);
        let sk = SigningKey::from_bytes(&[61; 32]);
        let vk = sk.verifying_key();
        let bytes = room_state(&sk, 1, "Public", "Room");
        let mint = MintOptions::default();
        let (recs, _, _) =
            sync_one(&dir, &state, &vk, Some(bytes.clone()), None, &mint, 100).unwrap();
        let delta = IndexDelta {
            key_auth: None,
            records: recs,
            apps: None,
        };
        state.apply_delta(&delta, &params).unwrap();
        let now = 100 + 2 * 86_400;
        let mut sent = Vec::new();
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(room_refresh_with(
                &dir,
                &state,
                &[vk],
                None,
                false,
                false,
                now,
                |_| {
                    let read = bytes.clone();
                    async move { Ok(Some(read)) }
                },
                |recs| {
                    sent = recs;
                    async { Ok(()) }
                },
            ))
            .unwrap();
        let [SignedRecord {
            body: RecordBody::Live(e),
            ..
        }] = sent.as_slice()
        else {
            panic!("expected one live record");
        };
        let activity = atlas_rooms::entry::stored_activity(e).expect("measured");
        // Read at `now`, not when the room was added.
        assert!(activity.encode().starts_with(&format!("{now}.")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// One bad read, or an outage of our own, must not mark a healthy room, however
    /// old its `live` stamp. A room whose reads keep failing for a day is marked.
    #[test]
    fn a_refresh_marks_a_room_only_after_a_day_of_failures_that_are_its_own() {
        use atlas_common::VerifyStatus;
        const HOUR: u64 = 3600;
        let dir = tmpdir("refresh-marks");
        let (mut state, params) = index_with_keys(&dir);
        let keys: Vec<SigningKey> = (61u8..64)
            .map(|b| SigningKey::from_bytes(&[b; 32]))
            .collect();
        let vks: Vec<VerifyingKey> = keys.iter().map(|k| k.verifying_key()).collect();
        for (sk, vk) in keys.iter().zip(&vks) {
            let bytes = room_state(sk, 1, "Public", "Room");
            let (recs, _, _) = sync_one(
                &dir,
                &state,
                vk,
                Some(bytes),
                None,
                &MintOptions::default(),
                100,
            )
            .unwrap();
            state
                .apply_delta(
                    &IndexDelta {
                        key_auth: None,
                        records: recs,
                        apps: None,
                    },
                    &params,
                )
                .unwrap();
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        // One sweep in which the rooms at `down` cannot be read. Returns how many
        // marks it published. The index itself stays as it was, so every stamp is
        // over a week old throughout.
        let sweep = |hour: u64, down: &[usize], dry_run: bool| -> usize {
            let mut sent = Vec::new();
            let _ = rt.block_on(room_refresh_with(
                &dir,
                &state,
                &vks,
                None,
                dry_run,
                false,
                10 * 86_400 + hour * HOUR,
                |o| {
                    let i = vks.iter().position(|v| *v == o).unwrap();
                    let read = match (down.contains(&i), i) {
                        (false, _) => Ok(Some(room_state(&keys[i], 1, "Public", "Room"))),
                        // Both ways a read can prove nothing.
                        (true, 0) => Ok(None),
                        (true, _) => Err(anyhow!("timeout")),
                    };
                    async move { read }
                },
                |recs| {
                    sent = recs;
                    async { Ok(()) }
                },
            ));
            sent.iter()
                .filter(|r| match &r.body {
                    RecordBody::Live(e) => e
                        .verified
                        .as_ref()
                        .is_some_and(|v| v.status.as_str() == VerifyStatus::UNREACHABLE),
                    _ => false,
                })
                .count()
        };
        let runs = || load_failed_reads(&dir);

        // An outage: all the rooms, then most of them, for two days.
        for h in [0, 6, 12, 23] {
            assert_eq!(sweep(h, &[0, 1, 2], false), 0, "hour {h}");
            assert_eq!(sweep(24 + h, &[0, 1], false), 0, "hour {}", 24 + h);
        }
        assert!(runs().is_empty(), "an outage counts against no room");

        // One room down: marked after a day of it, not before.
        for h in [100, 101, 102, 103, 104, 123] {
            assert_eq!(sweep(h, &[0], false), 0, "hour {h}");
        }
        // A dry run counts nothing.
        let before = runs();
        sweep(124, &[0], true);
        assert_eq!(runs(), before);
        assert_eq!(sweep(124, &[0], false), 1);

        // A good read ends the run; an outage does not.
        sweep(125, &[], false);
        assert!(runs().is_empty());
        sweep(200, &[1], false);
        sweep(212, &[0, 1, 2], false);
        assert_eq!(runs()[&owner_b58(&vks[1])].reads, 1);
        // Nor are a few failures far apart enough.
        for h in [224, 225, 226, 227] {
            assert_eq!(sweep(h, &[1], false), 0, "hour {h}");
        }
        assert_eq!(sweep(228, &[1], false), 1);

        // An unreadable file starts the count afresh, and does not fail the sweep.
        std::fs::write(dir.join(FAILED_READS_FILE), "{").unwrap();
        assert_eq!(sweep(229, &[1], false), 0);
        assert_eq!(runs()[&owner_b58(&vks[1])].reads, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Too many delistings the reader cannot vouch for hold back only themselves:
    /// renames and delistings the owners clearly asked for are still published.
    #[test]
    fn a_sweep_over_the_delist_cap_holds_back_only_the_doubtful_delistings() {
        let dir = tmpdir("refresh-over-cap");
        let (mut state, params) = index_with_keys(&dir);
        let keys: Vec<SigningKey> = (71u8..80)
            .map(|b| SigningKey::from_bytes(&[b; 32]))
            .collect();
        let vks: Vec<VerifyingKey> = keys.iter().map(|k| k.verifying_key()).collect();
        for (sk, vk) in keys.iter().zip(&vks) {
            let (recs, _, _) = sync_one(
                &dir,
                &state,
                vk,
                Some(room_state(sk, 1, "Public", "Room")),
                None,
                &MintOptions::default(),
                100,
            )
            .unwrap();
            state
                .apply_delta(
                    &IndexDelta {
                        key_auth: None,
                        records: recs,
                        apps: None,
                    },
                    &params,
                )
                .unwrap();
        }
        let subject = |i: usize| {
            let hit = find_room(&state, &owner_b58(&vks[i]), &RoomFilter::default());
            hit.unwrap().subject_id
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        // One sweep of the rooms, where `modes[i]` is what room `i` now reads as.
        // Returns the batches sent, and the sweep's result.
        let sweep =
            |modes: &[&'static str], floor: Option<&PointerFloor>, dry: bool, force: bool| {
                let mut sent: Vec<Vec<SignedRecord>> = Vec::new();
                let res = rt.block_on(room_refresh_with(
                    &dir,
                    &state,
                    &vks[..modes.len()],
                    floor,
                    dry,
                    force,
                    200,
                    |o| {
                        let i = vks.iter().position(|v| *v == o).unwrap();
                        let read = match modes[i] {
                            "Same" => Ok(Some(room_state(&keys[i], 1, "Public", "Room"))),
                            "Renamed" => Ok(Some(room_state(&keys[i], 2, "Public", "New name"))),
                            "Down" => Err(anyhow!("timeout")),
                            mode => Ok(Some(room_state(&keys[i], 2, mode, "Room"))),
                        };
                        async move { read }
                    },
                    |recs| {
                        sent.push(recs);
                        async { Ok(()) }
                    },
                ));
                (sent, res)
            };
        let tombs = |recs: &[SignedRecord]| -> BTreeSet<String> {
            recs.iter()
                .filter_map(|r| match &r.body {
                    RecordBody::Tomb(t) => Some(t.subject_id.as_str().to_string()),
                    _ => None,
                })
                .collect()
        };
        let subjects = |r: std::ops::Range<usize>| -> BTreeSet<String> { r.map(subject).collect() };

        // "Hidden" is a privacy mode this reader does not know: owner-signed, but
        // not understood. Four of those are over the cap of 3 for nine rooms.
        let over = [
            "Hidden", "Hidden", "Hidden", "Hidden", "Private", "Private", "Private", "Private",
            "Renamed",
        ];
        let (sent, res) = sweep(&over, None, false, false);
        let err = res.unwrap_err();
        assert_eq!(sent.len(), 1, "the other updates must be sent: {err:#}");
        assert_eq!(tombs(&sent[0]), subjects(4..8));
        let live: Vec<&str> = sent[0]
            .iter()
            .filter_map(|r| match &r.body {
                RecordBody::Live(e) => Some(e.title.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(live, ["New name"]);
        // The caller still hears about it, by room, as a sweep that completed.
        assert!(err.downcast_ref::<PartialRoomRefreshError>().is_some());
        let msg = format!("{err:#}");
        for (i, vk) in vks.iter().enumerate() {
            assert_eq!(msg.contains(&owner_b58(vk)), i < 4, "room {i}: {msg}");
        }
        assert!(msg.contains("--force-delist"), "{msg}");
        assert!(!msg.contains("read(s) failed"), "{msg}");

        // With --force-delist everything goes.
        let (sent, res) = sweep(&over, None, false, true);
        res.unwrap();
        assert_eq!(tombs(&sent[0]), subjects(0..8));
        assert_eq!(sent[0].len(), 9);

        // At the cap nothing is held back, whatever the owners' own delistings add.
        let mut at = over;
        at[3] = "Same";
        let (sent, res) = sweep(&at, None, false, false);
        res.unwrap();
        assert_eq!(tombs(&sent[0]).len(), 7);

        // Nothing else to publish: nothing is sent, and it is still an error.
        let (sent, res) = sweep(&over[..4], None, false, false);
        assert!(sent.is_empty());
        assert!(res.unwrap_err().is::<PartialRoomRefreshError>());

        // A failed read in the same sweep is reported as well, not instead.
        let mut down = over;
        down[8] = "Down";
        let (sent, res) = sweep(&down, None, false, false);
        assert_eq!(tombs(&sent[0]), subjects(4..8));
        let msg = format!("{:#}", res.unwrap_err());
        assert!(msg.contains("1 room read(s) failed"), "{msg}");
        assert!(msg.contains("--force-delist"), "{msg}");

        // A dry run sends nothing and is not an error.
        let (sent, res) = sweep(&over, None, true, false);
        res.unwrap();
        assert!(sent.is_empty());

        // The records that are not held back still need a current pointer floor.
        let old = PointerFloor::at(1, [1u8; 32]).unwrap();
        save_floor(&dir, &PointerFloor::at(2, [2u8; 32]).unwrap()).unwrap();
        let (sent, res) = sweep(&over, Some(&old), false, false);
        assert!(sent.is_empty());
        assert!(format!("{:#}", res.unwrap_err()).contains("pointer floor advanced"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Removing extra entries of a room that stays listed is not a delisting, so
    /// the cap does not apply to it.
    #[test]
    fn duplicates_of_a_listed_room_do_not_count_toward_the_delist_cap() {
        let dir = tmpdir("refresh-duplicates");
        let (empty, params) = index_with_keys(&dir);
        let mut state = empty.clone();
        let sk = SigningKey::from_bytes(&[81u8; 32]);
        let vk = sk.verifying_key();
        let read = room_state(&sk, 1, "Public", "Room");
        for _ in 0..5 {
            // Planned against an index without the room, so each mints an entry.
            let (recs, _, _) = sync_one(
                &dir,
                &empty,
                &vk,
                Some(read.clone()),
                None,
                &MintOptions::default(),
                100,
            )
            .unwrap();
            state
                .apply_delta(
                    &IndexDelta {
                        key_auth: None,
                        records: recs,
                        apps: None,
                    },
                    &params,
                )
                .unwrap();
        }
        assert_eq!(state.live_entries().count(), 5);
        let mut sent = Vec::new();
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(room_refresh_with(
            &dir,
            &state,
            &[vk],
            None,
            false,
            false,
            200,
            |_| {
                let read = read.clone();
                async move { Ok(Some(read)) }
            },
            |recs| {
                sent = recs;
                async { Ok(()) }
            },
        ))
        .unwrap();
        let tombs = sent
            .iter()
            .filter(|r| matches!(r.body, RecordBody::Tomb(_)))
            .count();
        assert_eq!(tombs, 4);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn room_refresh_with_covers_empty_floor_advance_and_partial_read_failures() {
        use ed25519_dalek::Signer;
        let dir = tmpdir("refresh-with-cases");
        let (mut state, params) = index_with_keys(&dir);
        let make_room = |sk: &SigningKey, cv: u32, name: &[u8], listed: Option<bool>| {
            #[derive(Serialize)]
            struct Policy {
                listed: bool,
            }
            #[derive(Serialize)]
            enum Sealed {
                Public { value: Vec<u8> },
            }
            #[derive(Serialize)]
            enum Privacy {
                Public,
            }
            #[derive(Serialize)]
            struct Display {
                name: Sealed,
            }
            #[derive(Serialize)]
            struct Cfg {
                configuration_version: u32,
                privacy_mode: Privacy,
                display: Display,
                #[serde(skip_serializing_if = "Option::is_none")]
                public_admission: Option<Policy>,
            }
            #[derive(Serialize)]
            struct AuthCfg {
                configuration: ciborium::Value,
                signature: ed25519_dalek::Signature,
            }
            #[derive(Serialize)]
            struct State {
                configuration: AuthCfg,
            }
            let cfg = Cfg {
                configuration_version: cv,
                privacy_mode: Privacy::Public,
                display: Display {
                    name: Sealed::Public {
                        value: name.to_vec(),
                    },
                },
                public_admission: listed.map(|l| Policy { listed: l }),
            };
            let val = ciborium::Value::serialized(&cfg).unwrap();
            let mut signed = Vec::new();
            ciborium::ser::into_writer(&val, &mut signed).unwrap();
            let sig = sk.sign(&signed);
            let mut out = Vec::new();
            ciborium::ser::into_writer(
                &State {
                    configuration: AuthCfg {
                        configuration: val,
                        signature: sig,
                    },
                },
                &mut out,
            )
            .unwrap();
            out
        };

        let sk1 = SigningKey::from_bytes(&[41u8; 32]);
        let vk1 = sk1.verifying_key();
        let sk2 = SigningKey::from_bytes(&[42u8; 32]);
        let vk2 = sk2.verifying_key();
        for (sk, vk, name) in [
            (&sk1, &vk1, b"One".as_slice()),
            (&sk2, &vk2, b"Two".as_slice()),
        ] {
            let b = make_room(sk, 1, name, Some(true));
            let (recs, _, _) = sync_one_with_submission(
                &dir,
                &state,
                vk,
                Some(b),
                true,
                None,
                &MintOptions::default(),
                100,
            )
            .unwrap();
            state
                .apply_delta(
                    &atlas_common::IndexDelta {
                        key_auth: None,
                        records: recs,
                        apps: None,
                    },
                    &params,
                )
                .unwrap();
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();

        // 1. Empty owners returns Ok(()) without sending.
        rt.block_on(room_refresh_with(
            &dir,
            &state,
            &[],
            None,
            false,
            false,
            200,
            |_| async { unreachable!() },
            |_| async { panic!("empty owners must not send") },
        ))
        .unwrap();

        // 2. Mid-sweep floor advance aborts BEFORE send_recs.
        let floor1 = PointerFloor::at(1, [1u8; 32]).unwrap();
        let floor2 = PointerFloor::at(2, [2u8; 32]).unwrap();
        save_floor(&dir, &floor1).unwrap();
        let b1_renamed = make_room(&sk1, 2, b"One Renamed", Some(true));
        let b2_same = make_room(&sk2, 1, b"Two", Some(true));
        let err_floor = rt
            .block_on(room_refresh_with(
                &dir,
                &state,
                &[vk1, vk2],
                Some(&floor1),
                false,
                false,
                200,
                |o| {
                    let out = if o == vk1 {
                        // Advance disk floor mid-sweep!
                        save_floor(&dir, &floor2).unwrap();
                        b1_renamed.clone()
                    } else {
                        b2_same.clone()
                    };
                    async move { Ok(Some(out)) }
                },
                |_| async { panic!("stale floor must abort before send_recs") },
            ))
            .unwrap_err();
        assert!(format!("{err_floor:#}").contains("pointer floor advanced"));

        // 3. Partial read failure (vk2 fails to read, vk1 has valid update):
        //    send_recs STILL receives vk1's update, AND PartialRoomRefreshError is returned!
        let mut sent_batches: Vec<Vec<SignedRecord>> = Vec::new();
        let err_partial = rt
            .block_on(room_refresh_with(
                &dir,
                &state,
                &[vk1, vk2],
                Some(&floor2),
                false,
                false,
                200,
                |o| {
                    let is_1 = o == vk1;
                    let b = b1_renamed.clone();
                    async move {
                        if is_1 {
                            Ok(Some(b))
                        } else {
                            Err(anyhow!("node timeout"))
                        }
                    }
                },
                |recs| {
                    sent_batches.push(recs);
                    async { Ok(()) }
                },
            ))
            .unwrap_err();
        assert!(err_partial
            .downcast_ref::<PartialRoomRefreshError>()
            .is_some());
        assert_eq!(sent_batches.len(), 1);
        assert_eq!(sent_batches[0].len(), 1);

        // 4. All reads failing returns a regular error (not PartialRoomRefreshError).
        let err_all_fail = rt
            .block_on(room_refresh_with(
                &dir,
                &state,
                &[vk1],
                Some(&floor2),
                false,
                false,
                200,
                |_| async { Err(anyhow!("node disconnected")) },
                |_| async { Ok(()) },
            ))
            .unwrap_err();
        assert!(
            err_all_fail
                .downcast_ref::<PartialRoomRefreshError>()
                .is_none(),
            "all reads failing must not be treated as partial success: {err_all_fail:#}"
        );

        // 5. room_add's publish_room_add_records refuses superseded floor and sends on current floor.
        let floor3 = PointerFloor::at(3, [3u8; 32]).unwrap();
        save_floor(&dir, &floor3).unwrap();
        let rec = make_room(&sk1, 2, b"One", Some(true));
        let (signed_rec, _, _) = sync_one(
            &dir,
            &state,
            &vk1,
            Some(rec),
            None,
            &MintOptions::default(),
            200,
        )
        .unwrap();
        let err_add_floor = rt
            .block_on(publish_room_add_records(
                &dir,
                Some(&floor2),
                signed_rec.clone(),
                false,
                &vk1,
                |_| async { panic!("stale floor must abort before send_recs") },
            ))
            .unwrap_err();
        assert!(format!("{err_add_floor:#}").contains("pointer floor advanced"));
        let mut add_sent = 0usize;
        rt.block_on(publish_room_add_records(
            &dir,
            Some(&floor3),
            signed_rec,
            false,
            &vk1,
            |recs| {
                add_sent += recs.len();
                async { Ok(()) }
            },
        ))
        .unwrap();
        assert_eq!(add_sent, 1);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
