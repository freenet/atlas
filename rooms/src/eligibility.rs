//! Who gets indexed. The gate is deliberately a list of REASONS TO EXCLUDE, each
//! of which maps to a different action when the room is already listed.

use atlas_common::{Locator, MAX_TITLE};
use ed25519_dalek::VerifyingKey;

use atlas_activity::Activity;

use crate::text::{redact_invitation_secrets, sanitize_line, sanitize_line_checked};
use crate::view::{measure_activity, public_messages_from_state};
use crate::view::{Privacy, RoomConfig, ViewError};

/// App slug under which River rooms are indexed (`Locator::AppResource::app`).
pub const RIVER_APP: &str = "river";

/// Parse a room owner key from its base58 text form (the full key, 32 bytes).
pub fn parse_owner(s: &str) -> Result<VerifyingKey, String> {
    let bytes = bs58::decode(s)
        .into_vec()
        .map_err(|e| format!("owner key is not base58: {e}"))?;
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| format!("owner key is {} bytes, expected 32", bytes.len()))?;
    let vk = VerifyingKey::from_bytes(&arr)
        .map_err(|e| format!("owner key is not a valid ed25519 key: {e}"))?;
    // A small-order key can validate signatures over arbitrary messages, so it
    // cannot identify an owner.
    if vk.is_weak() {
        return Err("owner key is a weak (small-order) key".to_string());
    }
    Ok(vk)
}

pub fn owner_b58(owner: &VerifyingKey) -> String {
    bs58::encode(owner.to_bytes()).into_string()
}

/// The canonical locator for a room: the FULL owner key, empty path. Never a
/// contract id (which changes with every room-WASM re-key) and never a short
/// handle (display-only, per the river#972 interface decisions).
pub fn room_locator(owner: &VerifyingKey) -> Locator {
    Locator::AppResource {
        app: RIVER_APP.to_string(),
        resource: owner_b58(owner),
        path: String::new(),
    }
}

/// The owner key a River room locator names, or `None` for any other locator.
pub fn owner_of_locator(loc: &Locator) -> Option<VerifyingKey> {
    match loc {
        Locator::AppResource { app, resource, .. } if app == RIVER_APP => {
            parse_owner(resource).ok()
        }
        _ => None,
    }
}

/// A room that passed the gate. Holds only what the index stores: the owner key,
/// the configuration version the read was at, and the sanitised room NAME. The
/// owner's description is deliberately absent (clients read it from the room).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomDescriptor {
    pub owner: [u8; 32],
    /// Owner-signed `configuration_version`. Monotonic, so a lower value than
    /// one already seen is a stale read.
    pub configuration_version: u32,
    /// Owner-supplied room name, sanitised and cut to `MAX_TITLE` bytes.
    pub name: String,
    /// How active the room was when this was read ([`evaluate_at`]). `None` when
    /// not measured, or when the messages could not be read.
    pub activity: Option<Activity>,
}

/// Why a room must NOT be (or stay) in the index.
///
/// The split matters to the caller: the first group is an authoritative,
/// owner-signed statement about the room and means DELIST; the second group
/// says only that this read could not establish anything, and must never delist
/// (one hostile or lagging node would otherwise be able to remove any room).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Exclusion {
    /// Owner-signed `PrivacyMode::Private`.
    Private,
    /// Public mode but the name is encrypted, so there is nothing to show.
    EncryptedName,
    /// The owner explicitly opted out (`listed == false`), or, with no policy
    /// field in existence, nobody has submitted the room.
    NotListed,
    /// The name is empty, not UTF-8, or has nothing printable in it.
    UnusableName,
    /// The read proved nothing: undecodable state or a bad owner signature.
    Unverifiable(String),
    /// The configuration is owner-signed but this reader cannot interpret it.
    /// Fails closed: an owner statement we cannot read must not keep a room
    /// listed.
    UnsupportedConfig(String),
}

impl Exclusion {
    /// True when the exclusion is an authoritative statement about the room and
    /// an existing listing should be removed. False for [`Exclusion::Unverifiable`].
    pub fn delists(&self) -> bool {
        !matches!(self, Exclusion::Unverifiable(_))
    }
}

impl std::fmt::Display for Exclusion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Exclusion::Private => write!(f, "room is private"),
            Exclusion::EncryptedName => write!(f, "room name is encrypted"),
            Exclusion::NotListed => write!(f, "room is not listed for discovery"),
            Exclusion::UnusableName => write!(f, "room name is empty or unprintable"),
            Exclusion::Unverifiable(e) => write!(f, "could not verify room state: {e}"),
            Exclusion::UnsupportedConfig(e) => {
                write!(f, "owner-signed configuration not understood: {e}")
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    Eligible(RoomDescriptor),
    /// The reason, and the owner-signed `configuration_version` it was read at
    /// (`None` when nothing was verified). The version lets a caller discard a
    /// stale read instead of acting on it.
    Excluded(Exclusion, Option<u32>),
}

/// Apply the gate to a room's raw state.
///
/// A room is eligible only if ALL of:
/// 1. the owner's signature over its configuration verifies against `owner`;
/// 2. `privacy_mode` is `Public`;
/// 3. the owner has not opted out, and either opted in (`listed == Some(true)`,
///    river#974) or the room was explicitly `submitted` to Atlas by a curator or
///    the owner. `submitted` is the pre-#974 stand-in for the listed flag.
/// 4. its name is plaintext with something printable in it.
///
/// Private rooms are rejected on the owner-signed mode alone, BEFORE any text is
/// read, so nothing about a private room's content ever reaches a descriptor.
pub fn evaluate(owner: &VerifyingKey, state: &[u8], submitted: bool) -> Decision {
    let cfg = match RoomConfig::from_state(state, owner) {
        Ok(c) => c,
        Err(ViewError::SignedButUnreadable(e)) => {
            return Decision::Excluded(Exclusion::UnsupportedConfig(e), None)
        }
        Err(e @ (ViewError::Undecodable(_) | ViewError::BadSignature)) => {
            return Decision::Excluded(Exclusion::Unverifiable(e.to_string()), None)
        }
    };
    decide(owner, &cfg, submitted)
}

/// [`evaluate`], and how active an eligible room is at `now`.
pub fn evaluate_at(owner: &VerifyingKey, state: &[u8], submitted: bool, now: u64) -> Decision {
    let mut decision = evaluate(owner, state, submitted);
    if let Decision::Eligible(desc) = &mut decision {
        desc.activity = measure_activity(state, now);
    }
    decision
}

/// True when the owner's signed configuration says outright that the room should
/// not be listed: it is `Private`, or its policy has `listed == false`.
///
/// Every other exclusion that delists rests on something being missing or not
/// understood, which a change in River's configuration format would produce in
/// every room at once.
pub fn owner_withdrew(owner: &VerifyingKey, state: &[u8]) -> bool {
    RoomConfig::from_state(state, owner)
        .is_ok_and(|cfg| cfg.privacy == Privacy::Private || cfg.opted_out)
}

pub(crate) fn decide(owner: &VerifyingKey, cfg: &RoomConfig, submitted: bool) -> Decision {
    let cv = Some(cfg.configuration_version);
    if cfg.privacy != Privacy::Public {
        return Decision::Excluded(Exclusion::Private, cv);
    }
    // The listed hook (river#974). An explicit opt-out wins over a submission.
    match cfg.listed {
        Some(false) => return Decision::Excluded(Exclusion::NotListed, cv),
        Some(true) => {}
        None if submitted => {}
        None => return Decision::Excluded(Exclusion::NotListed, cv),
    }
    let Some(name_bytes) = cfg.display.name.public_bytes() else {
        return Decision::Excluded(Exclusion::EncryptedName, cv);
    };
    let name = std::str::from_utf8(name_bytes)
        .ok()
        .and_then(|s| sanitize_line(s, MAX_TITLE));
    let Some(name) = name else {
        return Decision::Excluded(Exclusion::UnusableName, cv);
    };
    Decision::Eligible(RoomDescriptor {
        owner: owner.to_bytes(),
        configuration_version: cfg.configuration_version,
        name,
        activity: None,
    })
}

/// Sanitized public snapshot of an eligible room for crawler safety rating and
/// link discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrawlerRoomSnapshot {
    /// Sanitized public text formatted for the general-audience LLM safety
    /// classifier. Recent messages are ordered newest-first so fixed prefix
    /// truncation cannot hide recent messages behind older chatter.
    pub text: String,
    /// Individual sanitized, invitation-redacted recent public message bodies
    /// in chronological (oldest-first) order so earlier links claim per-room
    /// daily discovery cap slots ahead of later bursts.
    pub messages: Vec<String>,
    /// Author `MemberId` corresponding 1:1 with `messages` when present in the
    /// room state, used for per-member fairness inside a room's daily link cap.
    pub message_authors: Vec<Option<i64>>,
    /// True when the snapshot is incomplete due to an owner description whose
    /// sanitized original exceeds [`MAX_DESC_BYTES`], a kept message whose
    /// sanitized original exceeds [`MAX_MSG_BYTES`], or an
    /// unreadable/malformed/private entry in `recent_messages`.
    ///
    /// Dropping older visible messages outside the recent-message window
    /// ([`MAX_MESSAGES_READ`](crate::view::MAX_MESSAGES_READ) or
    /// [`MAX_SNAPSHOT_MSG_BYTES`]) does not set `truncated`.
    pub truncated: bool,
}

/// Maximum byte length of a room's sanitized owner description before the
/// snapshot is marked `truncated`. Sized above River's default
/// `max_room_description` (500 bytes) for rooms with longer owner descriptions.
pub const MAX_DESC_BYTES: usize = 4_096;

/// Maximum byte length of an individual kept message before it is trimmed and
/// the snapshot is marked `truncated`. Sized above River's default
/// `max_message_size` (1,000 bytes) so rooms configured with larger messages
/// (such as Off Topic with `max_message_size: 8000`) do not falsely truncate.
pub const MAX_MSG_BYTES: usize = 16_384;

/// Maximum formatted message-line byte budget (`clean.len() + 3` per
/// `"- {m}\n"` line, excluding header/description lines) for the contiguous
/// newest-message suffix included in a [`CrawlerRoomSnapshot`].
///
/// Bounding the recent-message window to 32 KiB keeps LLM safety checks on
/// active rooms to typically 6 to 9 `LLM_TEXT_CHARS` chunks (6 to 7 with short
/// headers, 8 to 9 with a 4 KiB owner description, and at most 15 chunks even
/// under adversarial mixed-length message sizing and worst-case redaction
/// expansion), fitting within a single default `--room-monitor-max` (20) or
/// Phase 2 `--max` (20) pass per room when budget remains. The
/// window loop defensively keeps at least one newest visible message in case
/// redaction expands a single message or constants are tuned later. Older
/// messages outside this window (including later edits to them) are
/// intentionally omitted without setting `truncated`.
pub const MAX_SNAPSHOT_MSG_BYTES: usize = 32_768;

const _: () = assert!(MAX_MSG_BYTES + 3 <= MAX_SNAPSHOT_MSG_BYTES);

/// Evaluate a room for crawler inspection and, when eligible, extract a
/// sanitized public [`CrawlerRoomSnapshot`].
///
/// When `submitted` is `false`, `listed == true` is required. When `submitted`
/// is `true` (recheck of curator-submitted rooms), `listed == None` is
/// permitted while explicit `listed == Some(false)` and `Privacy::Private` are
/// still excluded by [`decide`] BEFORE any description or message text is read.
pub fn inspect_for_crawler_with_submission(
    owner: &VerifyingKey,
    state: &[u8],
    submitted: bool,
) -> (Decision, Option<CrawlerRoomSnapshot>) {
    let cfg = match RoomConfig::from_state(state, owner) {
        Ok(c) => c,
        Err(ViewError::SignedButUnreadable(e)) => {
            return (
                Decision::Excluded(Exclusion::UnsupportedConfig(e), None),
                None,
            )
        }
        Err(e @ (ViewError::Undecodable(_) | ViewError::BadSignature)) => {
            return (
                Decision::Excluded(Exclusion::Unverifiable(e.to_string()), None),
                None,
            )
        }
    };
    let decision = decide(owner, &cfg, submitted);
    let Decision::Eligible(ref desc) = decision else {
        return (decision, None);
    };

    let mut lines = Vec::new();
    lines.push("River public chat room".to_string());
    lines.push(format!(
        "Room name: {}",
        redact_invitation_secrets(&desc.name)
    ));
    let mut truncated = false;
    let view = public_messages_from_state(state);
    let view_truncated = view.truncated;
    let sanitize_then_redact = |raw: &str, cap: usize| -> Option<(String, bool)> {
        let (clean_wide, trunc_wide) = sanitize_line_checked(raw, cap.saturating_add(2_048));
        let clean_wide = clean_wide?;
        let redacted = redact_invitation_secrets(&clean_wide);
        if !trunc_wide && clean_wide.len() <= cap {
            // Original text fits inside `cap`: do not truncate or mark
            // `truncated` if `[REDACTED]` expanded a short secret past `cap`.
            return sanitize_line_checked(&redacted, redacted.len())
                .0
                .map(|s| (s, false));
        }
        let (final_text, trunc_redacted) = sanitize_line_checked(&redacted, cap);
        final_text.map(|s| (s, trunc_wide || trunc_redacted))
    };
    if let Some(desc_bytes) = cfg
        .display
        .description
        .as_ref()
        .and_then(|d| d.public_bytes())
    {
        if let Ok(raw_desc) = std::str::from_utf8(desc_bytes) {
            if let Some((clean_desc, desc_truncated)) =
                sanitize_then_redact(raw_desc, MAX_DESC_BYTES)
            {
                truncated |= desc_truncated;
                lines.push(format!("Owner description: {clean_desc}"));
            }
        }
    }
    // Select the contiguous newest suffix of visible messages fitting within
    // `MAX_SNAPSHOT_MSG_BYTES` (always keeping at least one newest message),
    // then reverse back into oldest-first order for `messages` / `message_authors`.
    let mut kept_rev_messages = Vec::new();
    let mut kept_rev_authors = Vec::new();
    let mut used_msg_bytes: usize = 0;
    for m in view.messages.into_iter().rev() {
        let Some((clean, msg_truncated)) = sanitize_then_redact(&m.text, MAX_MSG_BYTES) else {
            continue;
        };
        // Each message renders as "- {m}\n" in `text` (+3 bytes).
        let cost = clean.len().saturating_add(3);
        if !kept_rev_messages.is_empty()
            && used_msg_bytes.saturating_add(cost) > MAX_SNAPSHOT_MSG_BYTES
        {
            break;
        }
        used_msg_bytes = used_msg_bytes.saturating_add(cost);
        truncated |= msg_truncated;
        kept_rev_messages.push(clean);
        kept_rev_authors.push(m.author);
    }
    kept_rev_messages.reverse();
    kept_rev_authors.reverse();
    let messages = kept_rev_messages;
    let message_authors = kept_rev_authors;
    truncated |= view_truncated;
    if !messages.is_empty() {
        lines.push("Recent messages:".to_string());
        for m in messages.iter().rev() {
            lines.push(format!("- {m}"));
        }
    }
    (
        decision,
        Some(CrawlerRoomSnapshot {
            text: lines.join("\n"),
            messages,
            message_authors,
            truncated,
        }),
    )
}

/// Evaluate a room for automatic crawler discovery (`listed == true` required)
/// and, when eligible, extract sanitized public text for content-safety rating.
///
/// Private and unlisted rooms are rejected by [`decide`] with `submitted = false`
/// BEFORE any description or message text is inspected.
pub fn inspect_for_crawler(owner: &VerifyingKey, state: &[u8]) -> (Decision, Option<String>) {
    let (dec, snap) = inspect_for_crawler_with_submission(owner, state, false);
    (dec, snap.map(|s| s.text))
}
