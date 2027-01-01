//! A minimal, read-only view of a River room's state: just the owner-signed
//! configuration fields Atlas needs.
//!
//! # Why this mirrors River's types instead of importing them
//!
//! `river-core` needs freenet-stdlib 0.12 and `atlasctl` links 0.8; two stdlib
//! versions can never link into one binary (`__frnt_set_id` is `#[no_mangle]`).
//! So the shapes read here are copied, and everything that is not read is
//! ignored (serde skips unknown map keys), which also makes this reader tolerant
//! of River adding fields.
//!
//! # Authenticity
//!
//! The configuration is signed by the room owner over
//! `CBOR(Configuration)` (`AuthorizedConfigurationV1::verify_signature`). The
//! configuration is decoded to a generic CBOR value first, and the signature is
//! checked over that value's re-encoding, so the check covers every field,
//! including ones this view does not model (a `public_admission` added by
//! river#974, say). A mirrored struct could not do that: it would drop the
//! unknown field and the re-encoding would no longer match the signed bytes.
//! The round trip is pinned against configurations produced by real
//! `river-core` (the `golden` module in `rooms/tests/rooms.rs`).

use atlas_activity::{Activity, WEEK};
use ciborium::Value;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;

#[derive(Debug)]
pub enum ViewError {
    /// Not a CBOR room state, or it has no readable configuration.
    Undecodable(String),
    /// The configuration is not signed by the key the locator names.
    BadSignature,
    /// The signature VERIFIED but the signed configuration does not parse as
    /// this reader expects (River added a privacy variant, reshaped a field).
    /// That is an authoritative owner statement this reader cannot interpret, so
    /// it must fail CLOSED (delist), never be treated as a transient read error.
    SignedButUnreadable(String),
}

impl std::fmt::Display for ViewError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ViewError::Undecodable(e) => write!(f, "room state not decodable: {e}"),
            ViewError::BadSignature => {
                write!(f, "configuration is not signed by the room owner key")
            }
            ViewError::SignedButUnreadable(e) => {
                write!(f, "owner-signed configuration not understood: {e}")
            }
        }
    }
}

#[derive(Deserialize)]
struct StateView {
    configuration: AuthView,
}

#[derive(Deserialize)]
struct AuthView {
    configuration: Value,
    signature: Signature,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum Privacy {
    Public,
    Private,
}

/// River's `SealedBytes`. Only the public form carries readable text.
#[derive(Deserialize, Clone, PartialEq, Debug)]
pub enum Sealed {
    Public { value: Vec<u8> },
    Private {},
}

impl Sealed {
    pub fn public_bytes(&self) -> Option<&[u8]> {
        match self {
            Sealed::Public { value } => Some(value),
            Sealed::Private {} => None,
        }
    }
}

#[derive(Deserialize, Clone, PartialEq, Debug)]
pub struct Display {
    pub name: Sealed,
    /// Optional public description. Never copied into `IndexEntry::snippet`
    /// (clients read it live from the room); read only by `inspect_for_crawler`
    /// on an already-eligible public room so the crawler's safety classifier
    /// and LLM characterizer see what the room is about.
    #[serde(default)]
    pub description: Option<Sealed>,
}

/// PENDING river#974 (branch `feat/public-admission`, not yet merged):
/// `Configuration.public_admission: Option<PublicRoomPolicy>`. Only `listed` is
/// read. The name is pinned by golden fixtures generated from that branch's
/// `river-core`, so a rename fails `golden::public_admission_*` instead of
/// silently turning every opt-out into "no policy" (which is eligible).
/// The field name is the coordinator's working shape and is #974's to finalise;
/// see [`RoomConfig::listed`].
#[derive(Deserialize, Clone, Debug)]
struct PolicyView {
    #[serde(default)]
    listed: Option<bool>,
}

#[derive(Deserialize)]
struct ConfigView {
    configuration_version: u32,
    privacy_mode: Privacy,
    display: Display,
    // PENDING river#974: until it merges, no deployed configuration carries
    // this and it is always `None`.
    #[serde(default)]
    public_admission: Option<PolicyView>,
}

/// What Atlas reads from a room, after the owner signature has been verified.
#[derive(Clone, Debug)]
pub struct RoomConfig {
    pub configuration_version: u32,
    pub privacy: Privacy,
    pub display: Display,
    /// The owner's `Configuration.public_admission.listed` opt-in.
    ///
    /// HOOK for river#974. `None` means the configuration carries no policy
    /// (every room today); callers must then fall back to an explicit curator or
    /// owner submission. `Some(false)` is an opt-out and always wins. A policy
    /// without a `listed` field reads as `Some(false)` too, to fail closed.
    pub listed: Option<bool>,
    /// The policy really says `listed == false`, rather than lacking the field.
    pub opted_out: bool,
}

impl RoomConfig {
    /// Decode a room's CBOR state and verify the owner's signature over its
    /// configuration with the key the locator names.
    pub fn from_state(state: &[u8], owner: &VerifyingKey) -> Result<Self, ViewError> {
        let view: StateView =
            ciborium::de::from_reader(state).map_err(|e| ViewError::Undecodable(e.to_string()))?;
        let mut signed = Vec::new();
        ciborium::ser::into_writer(&view.configuration.configuration, &mut signed)
            .map_err(|e| ViewError::Undecodable(e.to_string()))?;
        // `verify_strict`, like `atlas_common::verify`: rejects small-order keys
        // and non-canonical signatures, so a weak owner key cannot validate a
        // signature over arbitrary bytes.
        owner
            .verify_strict(&signed, &view.configuration.signature)
            .map_err(|_| ViewError::BadSignature)?;
        let cfg: ConfigView = view
            .configuration
            .configuration
            .deserialized()
            .map_err(|e| ViewError::SignedButUnreadable(e.to_string()))?;
        let listed = cfg.public_admission.map(|p| p.listed);
        Ok(RoomConfig {
            configuration_version: cfg.configuration_version,
            privacy: cfg.privacy_mode,
            display: cfg.display,
            listed: listed.map(|l| l.unwrap_or(false)),
            opted_out: listed == Some(Some(false)),
        })
    }
}

fn cbor_map_get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    let Value::Map(entries) = v else { return None };
    entries.iter().find_map(|(k, val)| match k {
        Value::Text(s) if s == key => Some(val),
        _ => None,
    })
}

fn cbor_bytes(v: &Value) -> Option<Vec<u8>> {
    match v {
        Value::Bytes(b) => Some(b.clone()),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len().min(4096));
            for item in items {
                let Value::Integer(n) = item else { return None };
                let byte = u8::try_from(*n).ok()?;
                out.push(byte);
            }
            Some(out)
        }
        _ => None,
    }
}

fn cbor_u32(v: &Value) -> Option<u32> {
    let Value::Integer(n) = v else { return None };
    u32::try_from(*n).ok()
}

fn cbor_i64(v: &Value) -> Option<i64> {
    let Value::Integer(n) = v else { return None };
    i64::try_from(*n).ok()
}

/// Mirror of `freenet_scaffold::util::fast_hash` used by River to derive
/// `MessageId` from `AuthorizedMessageV1.signature` bytes.
fn river_fast_hash(bytes: &[u8]) -> i64 {
    let mut hash: i64 = 0;
    for &byte in bytes {
        hash = hash.wrapping_mul(31).wrapping_add(byte as i64);
    }
    hash
}

/// A visible plaintext message extracted from a public room's `recent_messages`,
/// after applying same-author edits and deletes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PublicMessage {
    pub author: Option<i64>,
    /// When its sender says it was sent, in Unix seconds.
    pub sent_at: Option<u64>,
    pub text: String,
}

/// Visible public messages extracted from a room state, plus whether any
/// message entry failed to decode or contained non-public content.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PublicMessagesView {
    pub messages: Vec<PublicMessage>,
    pub truncated: bool,
}

/// Maximum number of newest visible public messages retained from a room's
/// `recent_messages` during crawler inspection.
///
/// Older visible messages beyond this cap are dropped without setting
/// `truncated`: River rooms can hold large histories (for example 1,000+
/// messages), and Atlas inspects the newest recent-message window rather than
/// rejecting active rooms for having deep history. In practice,
/// [`crate::eligibility::MAX_SNAPSHOT_MSG_BYTES`] (32 KiB) is usually the
/// tighter bound (1,000 messages fit in 32 KiB only if they average ~29 bytes
/// or less).
///
/// Pass 1 and Pass 2 still project the room's full `recent_messages` array so
/// edits and deletes targeting earlier messages are resolved before trimming to
/// the newest `MAX_MESSAGES_READ` visible entries, and any malformed,
/// unreadable, or private entry anywhere in `recent_messages` still fails
/// closed by setting `truncated = true`.
pub const MAX_MESSAGES_READ: usize = 1_000;

/// The newest [`MAX_MESSAGES_READ`] of [`visible_messages`].
pub(crate) fn public_messages_from_state(state: &[u8]) -> PublicMessagesView {
    let mut view = visible_messages(state);
    let n = view.messages.len();
    if n > MAX_MESSAGES_READ {
        view.messages.drain(..n - MAX_MESSAGES_READ);
    }
    view
}

/// How active a room is, from the messages its state keeps. Only what people
/// wrote counts: not joins, reactions, edits or deleted messages. A message dated
/// after `now` is ignored, since its time is its sender's word.
///
/// `None` when messages could not be read and the rest do not show the room to be
/// active: calling it quiet would be a guess.
pub fn measure_activity(state: &[u8], now: u64) -> Option<Activity> {
    let view = visible_messages(state);
    let mut unread = view.truncated;
    let mut last = None;
    let mut people = std::collections::HashSet::new();
    for m in &view.messages {
        let Some(at) = m.sent_at else {
            unread = true;
            continue;
        };
        if at > now {
            continue;
        }
        last = last.max(Some(at));
        if now - at <= WEEK {
            people.extend(m.author);
        }
    }
    let people = u32::try_from(people.len()).unwrap_or(u32::MAX);
    let activity = Activity::new(now, last, people);
    (!unread || activity.is_active(now)).then_some(activity)
}

/// Extract recent plaintext message bodies from an already-verified public room
/// state, matching River's two-pass `rebuild_actions_state` projection. Private
/// messages and unvalidated reply quote fields (`target_author_name`,
/// `target_content_preview`, river#482) are never read.
///
/// Pass 1 indexes every non-action public message by its River `MessageId`
/// (`fast_hash(signature)`). Pass 2 applies same-author `ACTION_TYPE_EDIT` (1)
/// and `ACTION_TYPE_DELETE` (2) in message order; cross-author edits/deletes
/// are ignored, matching River's display logic.
fn visible_messages(state: &[u8]) -> PublicMessagesView {
    #[derive(Deserialize)]
    struct RecentMessagesOnly {
        #[serde(default)]
        recent_messages: Option<Value>,
    }
    struct Slot {
        author: Option<i64>,
        sent_at: Option<u64>,
        text: String,
        deleted: bool,
    }
    enum ParsedAction {
        Edit {
            author: Option<i64>,
            target: i64,
            new_text: String,
        },
        Delete {
            author: Option<i64>,
            target: i64,
        },
    }
    let Ok(root) = ciborium::de::from_reader::<RecentMessagesOnly, _>(state) else {
        return PublicMessagesView {
            messages: Vec::new(),
            truncated: true,
        };
    };
    let msgs = match root.recent_messages.as_ref() {
        None | Some(Value::Null) => return PublicMessagesView::default(),
        Some(rm) => match cbor_map_get(rm, "messages") {
            Some(Value::Array(msgs)) => msgs,
            _ => {
                // Unrecognized `recent_messages` shape (e.g. River schema change):
                // fail closed by marking the view incomplete/truncated.
                return PublicMessagesView {
                    messages: Vec::new(),
                    truncated: true,
                };
            }
        },
    };
    let mut slots: Vec<Slot> = Vec::new();
    let mut index_by_id: std::collections::HashMap<i64, usize> = std::collections::HashMap::new();
    let mut actions: Vec<ParsedAction> = Vec::new();
    let mut incomplete = false;

    // Pass 1: collect all base messages and build complete id -> slot map first
    // so actions appearing before their target resolve identically to River.
    for entry in msgs {
        let Some(msg_obj) = cbor_map_get(entry, "message") else {
            incomplete = true;
            continue;
        };
        let author = cbor_map_get(msg_obj, "author").and_then(cbor_i64);
        // River's `SignedTime`, encoded as serde encodes `SystemTime`.
        let sent_at = cbor_map_get(msg_obj, "time")
            .and_then(|t| cbor_map_get(t, "secs_since_epoch"))
            .and_then(cbor_i64)
            .and_then(|s| u64::try_from(s).ok());
        let msg_id = cbor_map_get(entry, "signature")
            .and_then(cbor_bytes)
            .map(|b| river_fast_hash(&b));
        let Some(pub_body) =
            cbor_map_get(msg_obj, "content").and_then(|c| cbor_map_get(c, "Public"))
        else {
            incomplete = true;
            continue;
        };
        let Some(ct) = cbor_map_get(pub_body, "content_type").and_then(cbor_u32) else {
            incomplete = true;
            continue;
        };
        let Some(data) = cbor_map_get(pub_body, "data").and_then(cbor_bytes) else {
            incomplete = true;
            continue;
        };
        let Ok(inner) = ciborium::de::from_reader::<Value, _>(data.as_slice()) else {
            incomplete = true;
            continue;
        };
        match ct {
            // CONTENT_TYPE_TEXT (1) and CONTENT_TYPE_REPLY (3): read only `text`.
            1 | 3 => {
                if let Some(Value::Text(t)) = cbor_map_get(&inner, "text") {
                    let idx = slots.len();
                    slots.push(Slot {
                        author,
                        sent_at,
                        text: t.clone(),
                        deleted: false,
                    });
                    if let Some(id) = msg_id {
                        index_by_id.insert(id, idx);
                    }
                } else {
                    incomplete = true;
                }
            }
            // CONTENT_TYPE_ACTION (2): queue ACTION_TYPE_EDIT (1) and ACTION_TYPE_DELETE (2) for pass 2.
            // ACTION_TYPE_REACTION (3) and ACTION_TYPE_REMOVE_REACTION (4) are benign reactions.
            2 => {
                let action_type = cbor_map_get(&inner, "action_type").and_then(cbor_u32);
                let Some(target) = cbor_map_get(&inner, "target").and_then(cbor_i64) else {
                    incomplete = true;
                    continue;
                };
                match action_type {
                    Some(1) => {
                        let new_text = cbor_map_get(&inner, "payload")
                            .and_then(cbor_bytes)
                            .and_then(|p| ciborium::de::from_reader::<Value, _>(p.as_slice()).ok())
                            .and_then(|edit| {
                                cbor_map_get(&edit, "new_text").and_then(|v| match v {
                                    Value::Text(t) => Some(t.clone()),
                                    _ => None,
                                })
                            });
                        if let Some(new_text) = new_text {
                            actions.push(ParsedAction::Edit {
                                author,
                                target,
                                new_text,
                            });
                        } else {
                            incomplete = true;
                        }
                    }
                    Some(2) => {
                        actions.push(ParsedAction::Delete { author, target });
                    }
                    Some(3 | 4) => {}
                    _ => {
                        incomplete = true;
                    }
                }
            }
            // CONTENT_TYPE_EVENT (4): structured room membership/system events.
            4 => {}
            _ => {
                incomplete = true;
            }
        }
    }

    // Pass 2: apply actions in message order against the full message map.
    for action in actions {
        match action {
            ParsedAction::Edit {
                author,
                target,
                new_text,
            } => {
                if let Some(&slot_idx) = index_by_id.get(&target) {
                    let slot = &mut slots[slot_idx];
                    if !slot.deleted && slot.author.is_some() && slot.author == author {
                        slot.text = new_text;
                    }
                }
            }
            ParsedAction::Delete { author, target } => {
                if let Some(&slot_idx) = index_by_id.get(&target) {
                    let slot = &mut slots[slot_idx];
                    if slot.author.is_some() && slot.author == author {
                        slot.deleted = true;
                    }
                }
            }
        }
    }

    let messages = slots
        .into_iter()
        .filter(|s| !s.deleted)
        .map(|s| PublicMessage {
            author: s.author,
            sent_at: s.sent_at,
            text: s.text,
        })
        .collect();
    PublicMessagesView {
        messages,
        truncated: incomplete,
    }
}
