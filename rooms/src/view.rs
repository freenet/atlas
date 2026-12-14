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
    listed: bool,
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
    /// owner submission. `Some(false)` is an explicit opt-out and always wins.
    pub listed: Option<bool>,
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
        Ok(RoomConfig {
            configuration_version: cfg.configuration_version,
            privacy: cfg.privacy_mode,
            display: cfg.display,
            listed: cfg.public_admission.map(|p| p.listed),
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

/// Extract recent plaintext message bodies from an already-verified public room
/// state, best-effort. Private messages and unvalidated reply quote fields
/// (`target_author_name`, `target_content_preview`, river#482) are never read.
pub(crate) fn public_messages_from_state(state: &[u8]) -> Vec<String> {
    const MAX_MESSAGES_READ: usize = 40;
    #[derive(Deserialize)]
    struct RecentMessagesOnly {
        #[serde(default)]
        recent_messages: Option<Value>,
    }
    let Ok(root) = ciborium::de::from_reader::<RecentMessagesOnly, _>(state) else {
        return Vec::new();
    };
    let Some(Value::Array(msgs)) = root
        .recent_messages
        .as_ref()
        .and_then(|rm| cbor_map_get(rm, "messages"))
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in msgs {
        let Some(pub_body) = cbor_map_get(entry, "message")
            .and_then(|m| cbor_map_get(m, "content"))
            .and_then(|c| cbor_map_get(c, "Public"))
        else {
            continue;
        };
        let Some(ct) = cbor_map_get(pub_body, "content_type").and_then(cbor_u32) else {
            continue;
        };
        let Some(data) = cbor_map_get(pub_body, "data").and_then(cbor_bytes) else {
            continue;
        };
        let Ok(inner) = ciborium::de::from_reader::<Value, _>(data.as_slice()) else {
            continue;
        };
        match ct {
            // CONTENT_TYPE_TEXT (1) and CONTENT_TYPE_REPLY (3): read only `text`.
            1 | 3 => {
                if let Some(Value::Text(t)) = cbor_map_get(&inner, "text") {
                    out.push(t.clone());
                }
            }
            // CONTENT_TYPE_ACTION (2): read `new_text` for ACTION_TYPE_EDIT (1).
            2 if cbor_map_get(&inner, "action_type").and_then(cbor_u32) == Some(1) => {
                if let Some(payload) = cbor_map_get(&inner, "payload").and_then(cbor_bytes) {
                    if let Ok(edit) = ciborium::de::from_reader::<Value, _>(payload.as_slice()) {
                        if let Some(Value::Text(t)) = cbor_map_get(&edit, "new_text") {
                            out.push(t.clone());
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if out.len() > MAX_MESSAGES_READ {
        out.drain(..out.len() - MAX_MESSAGES_READ);
    }
    out
}
