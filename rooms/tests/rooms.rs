//! Behavioural tests for room indexing. Room states are built with a local
//! mirror of River's serialisation (same CBOR shapes, same signing bytes); the
//! `golden` module pins that mirror against bytes produced by real `river-core`.

use atlas_common::{
    sign, Audience, Classification, IndexDelta, IndexParams, IndexState, KeyAuth, KeyAuthBody,
    Kind, Locator, RecordBody, SignedRecord, Tombstone, Verification, VerifyStatus, Volatility,
};
use atlas_rooms::eligibility::{
    evaluate, inspect_for_crawler_with_submission, owner_b58, owner_of_locator, owner_withdrew,
    parse_owner, room_locator, Decision, Exclusion,
};
use atlas_rooms::entry::{
    next_entry, snippet_source, stored_config_version, Characterization, TextSource, ROOM_KIND,
};
use atlas_rooms::reconcile::{plan, Action, MintOptions};
use atlas_rooms::search::{find_room, search, Availability, RoomFilter};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use serde::Serialize;

// ---------------------------------------------------------------------------
// A mirror of River's room configuration, for building signed fixtures.
// ---------------------------------------------------------------------------

#[derive(Serialize, Clone)]
enum Pm {
    Public,
    Private,
    // A privacy mode this reader has never heard of, signed by the owner.
    Hidden,
}

#[derive(Serialize, Clone)]
enum Sealed {
    Public {
        value: Vec<u8>,
    },
    Private {
        ciphertext: Vec<u8>,
        nonce: [u8; 12],
        secret_version: u32,
        declared_len_bytes: u32,
    },
}

#[derive(Serialize, Clone)]
struct Disp {
    name: Sealed,
    description: Option<Sealed>,
}

#[derive(Serialize, Clone)]
struct Policy {
    listed: bool,
}

#[derive(Serialize, Clone)]
struct Cfg {
    owner_member_id: u64,
    configuration_version: u32,
    privacy_mode: Pm,
    display: Disp,
    max_recent_messages: usize,
    max_user_bans: usize,
    max_message_size: usize,
    max_nickname_size: usize,
    max_members: usize,
    max_room_name: usize,
    max_room_description: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_direct_messages: Option<usize>,
    // Provisional river#974 shape; present only when a test sets it.
    #[serde(skip_serializing_if = "Option::is_none")]
    public_admission: Option<Policy>,
}

#[derive(Serialize)]
struct Auth {
    configuration: Cfg,
    signature: ed25519_dalek::Signature,
}

#[derive(Serialize)]
struct State {
    configuration: Auth,
    // Stand-in for the many other fields of ChatRoomStateV1, which must be
    // ignored by the reader.
    members: Vec<u8>,
    recent_messages: Vec<Vec<u8>>,
}

fn public_text(s: &str) -> Sealed {
    Sealed::Public {
        value: s.as_bytes().to_vec(),
    }
}

fn cfg(version: u32, mode: Pm, name: Sealed, desc: Option<Sealed>) -> Cfg {
    Cfg {
        owner_member_id: 42,
        configuration_version: version,
        privacy_mode: mode,
        display: Disp {
            name,
            description: desc,
        },
        max_recent_messages: 100,
        max_user_bans: 10,
        max_message_size: 1000,
        max_nickname_size: 50,
        max_members: 200,
        max_room_name: 128,
        max_room_description: 1024,
        max_direct_messages: None,
        public_admission: None,
    }
}

fn signed_state(sk: &SigningKey, c: Cfg) -> Vec<u8> {
    let mut signed = Vec::new();
    ciborium::ser::into_writer(&c, &mut signed).unwrap();
    let signature = sk.sign(&signed);
    let st = State {
        configuration: Auth {
            configuration: c,
            signature,
        },
        members: vec![1, 2, 3],
        recent_messages: vec![vec![9; 4]],
    };
    let mut out = Vec::new();
    ciborium::ser::into_writer(&st, &mut out).unwrap();
    out
}

fn public_room(sk: &SigningKey, v: u32, name: &str, desc: Option<&str>) -> Vec<u8> {
    signed_state(
        sk,
        cfg(v, Pm::Public, public_text(name), desc.map(public_text)),
    )
}

fn key() -> SigningKey {
    SigningKey::generate(&mut OsRng)
}

fn eligible(d: Decision) -> atlas_rooms::eligibility::RoomDescriptor {
    match d {
        Decision::Eligible(d) => d,
        other => panic!("expected eligible, got {other:?}"),
    }
}

fn excluded(d: Decision) -> (Exclusion, Option<u32>) {
    match d {
        Decision::Excluded(e, v) => (e, v),
        other => panic!("expected excluded, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Eligibility
// ---------------------------------------------------------------------------

#[test]
fn a_submitted_public_room_is_eligible_with_its_owner_text() {
    let sk = key();
    let st = public_room(&sk, 3, "Rust Chat", Some("All about Rust"));
    let d = eligible(evaluate(&sk.verifying_key(), &st, true));
    assert_eq!(d.name, "Rust Chat");
    assert_eq!(d.configuration_version, 3);
}

#[test]
fn private_is_decided_before_any_text_is_read() {
    let sk = key();
    // A private room whose name is not even valid UTF-8. If the name were read
    // first the outcome would be `UnusableName`; it is `Private`, so the mode is
    // checked before any text.
    let st = signed_state(
        &sk,
        cfg(
            1,
            Pm::Private,
            Sealed::Public {
                value: vec![0xff, 0xfe],
            },
            None,
        ),
    );
    let (why, v) = excluded(evaluate(&sk.verifying_key(), &st, true));
    assert_eq!(why, Exclusion::Private);
    assert_eq!(v, Some(1));
    assert!(why.delists());
}

#[test]
fn an_owner_description_of_any_shape_does_not_affect_eligibility() {
    let sk = key();
    for desc in [
        None,
        Some(Sealed::Public {
            value: vec![0xff, 0xfe],
        }),
        Some(Sealed::Private {
            ciphertext: vec![1; 8],
            nonce: [0; 12],
            secret_version: 1,
            declared_len_bytes: 4,
        }),
    ] {
        let st = signed_state(&sk, cfg(1, Pm::Public, public_text("Room"), desc));
        assert_eq!(
            eligible(evaluate(&sk.verifying_key(), &st, true)).name,
            "Room"
        );
    }
}

#[test]
fn an_owner_signed_configuration_this_reader_cannot_parse_delists() {
    // Signed correctly, but with a privacy mode this reader does not know.
    // Treating that as a transient read error would let an owner-signed change
    // never remove a listing.
    let sk = key();
    let st = signed_state(&sk, cfg(4, Pm::Hidden, public_text("Room"), None));
    let (why, v) = excluded(evaluate(&sk.verifying_key(), &st, true));
    assert!(matches!(why, Exclusion::UnsupportedConfig(_)), "{why:?}");
    assert!(why.delists());
    assert_eq!(v, None);
}

#[test]
fn weak_owner_keys_are_refused() {
    // The identity point (small order): verifies signatures over arbitrary data
    // under non-strict verification, so it must not identify an owner.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let b58 = bs58::encode(identity).into_string();
    assert!(parse_owner(&b58).is_err());
}

#[test]
fn encrypted_names_are_excluded_even_in_public_mode() {
    let sk = key();
    let name = Sealed::Private {
        ciphertext: vec![1; 8],
        nonce: [0; 12],
        secret_version: 1,
        declared_len_bytes: 4,
    };
    let st = signed_state(&sk, cfg(1, Pm::Public, name, None));
    assert_eq!(
        excluded(evaluate(&sk.verifying_key(), &st, true)).0,
        Exclusion::EncryptedName
    );
}

#[test]
fn without_a_listed_flag_an_unsubmitted_room_is_not_indexed() {
    let sk = key();
    let st = public_room(&sk, 1, "Room", None);
    assert_eq!(
        excluded(evaluate(&sk.verifying_key(), &st, false)).0,
        Exclusion::NotListed
    );
}

#[test]
fn the_listed_hook_opts_in_and_an_opt_out_beats_a_submission() {
    let sk = key();
    let mut c = cfg(1, Pm::Public, public_text("Room"), None);
    c.public_admission = Some(Policy { listed: true });
    let st = signed_state(&sk, c.clone());
    // listed == true needs no submission.
    eligible(evaluate(&sk.verifying_key(), &st, false));
    // listed == false wins even over an explicit submission.
    c.public_admission = Some(Policy { listed: false });
    let st = signed_state(&sk, c);
    assert_eq!(
        excluded(evaluate(&sk.verifying_key(), &st, true)).0,
        Exclusion::NotListed
    );
}

#[test]
fn only_a_private_mode_or_a_listed_false_is_the_owner_withdrawing() {
    let sk = key();
    let vk = sk.verifying_key();
    let room = |mode: Pm, listed: Option<bool>| {
        let mut c = cfg(1, mode, public_text("Room"), None);
        c.public_admission = listed.map(|listed| Policy { listed });
        signed_state(&sk, c)
    };
    assert!(owner_withdrew(&vk, &room(Pm::Private, None)));
    assert!(owner_withdrew(&vk, &room(Pm::Public, Some(false))));
    assert!(!owner_withdrew(&vk, &room(Pm::Public, Some(true))));
    // These delist an opt-in room, but a format change would look the same.
    assert!(!owner_withdrew(&vk, &room(Pm::Public, None)));
    assert!(!owner_withdrew(&vk, &room(Pm::Hidden, Some(false))));
    // Not signed by this owner.
    let other = key().verifying_key();
    assert!(!owner_withdrew(&other, &room(Pm::Private, None)));
}

#[test]
fn a_policy_without_a_listed_field_delists_but_is_not_the_owner_withdrawing() {
    // What every listed room would look like if River renamed the field.
    let sk = key();
    let mut c =
        ciborium::Value::serialized(&cfg(1, Pm::Public, public_text("Room"), None)).unwrap();
    let text = |s: &str| ciborium::Value::Text(s.into());
    c.as_map_mut().unwrap().push((
        text("public_admission"),
        ciborium::Value::Map(vec![(text("discoverable"), ciborium::Value::Bool(true))]),
    ));
    let mut signed = Vec::new();
    ciborium::ser::into_writer(&c, &mut signed).unwrap();
    let signature = ciborium::Value::serialized(&sk.sign(&signed)).unwrap();
    let auth = ciborium::Value::Map(vec![
        (text("configuration"), c),
        (text("signature"), signature),
    ]);
    let mut st = Vec::new();
    let state = ciborium::Value::Map(vec![(text("configuration"), auth)]);
    ciborium::ser::into_writer(&state, &mut st).unwrap();
    let vk = sk.verifying_key();
    assert_eq!(excluded(evaluate(&vk, &st, true)).0, Exclusion::NotListed);
    assert!(!owner_withdrew(&vk, &st));
}

#[test]
fn a_private_room_is_excluded_even_if_listed() {
    let sk = key();
    let mut c = cfg(1, Pm::Private, public_text("Room"), None);
    c.public_admission = Some(Policy { listed: true });
    let st = signed_state(&sk, c);
    assert_eq!(
        excluded(evaluate(&sk.verifying_key(), &st, true)).0,
        Exclusion::Private
    );
}

#[test]
fn a_configuration_not_signed_by_the_named_owner_proves_nothing() {
    let owner = key();
    let impostor = key();
    let st = public_room(&impostor, 1, "Fake", None);
    let (why, v) = excluded(evaluate(&owner.verifying_key(), &st, true));
    assert!(matches!(why, Exclusion::Unverifiable(_)));
    assert!(!why.delists(), "an unverifiable read must never delist");
    assert_eq!(v, None);
}

#[test]
fn tampering_with_a_field_the_reader_does_not_model_breaks_the_signature() {
    // The signature covers `max_members`, which the view never reads. Flipping
    // it in the bytes must be detected, which only holds because verification is
    // over the full generic value and not over a mirrored subset.
    let sk = key();
    let mut c = cfg(1, Pm::Public, public_text("Room"), None);
    let st = signed_state(&sk, c.clone());
    c.max_members = 201;
    // Re-encode with the OLD signature but the NEW field.
    let mut old_signed = Vec::new();
    ciborium::ser::into_writer(
        &cfg(1, Pm::Public, public_text("Room"), None),
        &mut old_signed,
    )
    .unwrap();
    let sig = sk.sign(&old_signed);
    let forged = State {
        configuration: Auth {
            configuration: c,
            signature: sig,
        },
        members: vec![],
        recent_messages: vec![],
    };
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&forged, &mut bytes).unwrap();
    assert!(matches!(
        excluded(evaluate(&sk.verifying_key(), &bytes, true)).0,
        Exclusion::Unverifiable(_)
    ));
    // And the untampered one is fine, so the above is not vacuous.
    eligible(evaluate(&sk.verifying_key(), &st, true));
}

#[test]
fn garbage_state_is_unverifiable_not_a_panic() {
    let sk = key();
    for junk in [&b""[..], b"not cbor", &[0xff, 0xff, 0xff], &[0xa0]] {
        let (why, _) = excluded(evaluate(&sk.verifying_key(), junk, true));
        assert!(matches!(why, Exclusion::Unverifiable(_)), "{junk:?}");
    }
}

#[test]
fn hostile_text_is_neutralised_into_a_publishable_entry() {
    let sk = key();
    let name =
        "Ro\x1b[2Jom\u{202E}evil\u{200B}\u{061C}\u{3164}\r\n".to_string() + &"x".repeat(2000);
    let st = public_room(&sk, 1, &name, None);
    let d = eligible(evaluate(&sk.verifying_key(), &st, true));
    assert!(!d.name.chars().any(|c| c.is_control()), "{:?}", d.name);
    for bad in ['\u{202E}', '\u{200B}', '\u{061C}', '\u{3164}'] {
        assert!(!d.name.contains(bad));
    }
    assert!(d.name.len() <= atlas_common::MAX_TITLE);
    // The result passes the contract's own structural check.
    let e = atlas_rooms::entry::new_entry(&d, None, vec![], false, None, None, 10).unwrap();
    RecordBody::Live(e).check_structure().unwrap();
}

#[test]
fn an_empty_or_unprintable_or_non_utf8_name_is_excluded() {
    let sk = key();
    for name in [
        vec![],
        b" \x07 ".to_vec(),
        vec![0xff, 0xfe, 0xfd],
        "\u{202E}\u{200B}".as_bytes().to_vec(),
    ] {
        let st = signed_state(
            &sk,
            cfg(1, Pm::Public, Sealed::Public { value: name }, None),
        );
        assert_eq!(
            excluded(evaluate(&sk.verifying_key(), &st, true)).0,
            Exclusion::UnusableName
        );
    }
}

// ---------------------------------------------------------------------------
// Locator identity
// ---------------------------------------------------------------------------

#[test]
fn the_locator_is_the_full_owner_key_and_round_trips() {
    let vk = key().verifying_key();
    let loc = room_locator(&vk);
    assert_eq!(
        loc,
        Locator::AppResource {
            app: "river".into(),
            resource: owner_b58(&vk),
            path: String::new()
        }
    );
    loc.check().unwrap();
    assert_eq!(owner_of_locator(&loc), Some(vk));
    assert_eq!(parse_owner(&owner_b58(&vk)).unwrap(), vk);
    assert_eq!(loc.to_uri(), format!("app:river/{}", owner_b58(&vk)));
    // A different app's resource is never read as a room.
    let other = Locator::AppResource {
        app: "delta".into(),
        resource: owner_b58(&vk),
        path: String::new(),
    };
    assert_eq!(owner_of_locator(&other), None);
}

#[test]
fn short_or_malformed_owner_keys_are_refused() {
    assert!(parse_owner("abc").is_err());
    assert!(parse_owner("0OIl").is_err());
    let short = bs58::encode([1u8; 16]).into_string();
    assert!(parse_owner(&short).is_err());
}

// ---------------------------------------------------------------------------
// Index fixtures
// ---------------------------------------------------------------------------

struct Idx {
    root: SigningKey,
    online: SigningKey,
    params: IndexParams,
    state: IndexState,
}

fn index() -> Idx {
    let root = key();
    let online = key();
    let body = KeyAuthBody {
        version: 1,
        authorized: vec![online.verifying_key()],
    };
    let ka = KeyAuth {
        sig: sign(&body, &root),
        body,
    };
    Idx {
        params: IndexParams {
            root_vk: root.verifying_key(),
            slug: "main".into(),
        },
        state: IndexState::initialized(ka),
        root,
        online,
    }
}

fn sign_rec(body: RecordBody, online: &SigningKey) -> SignedRecord {
    body.check_structure()
        .expect("body must be structurally valid");
    SignedRecord {
        sig: sign(&body, online),
        by: online.verifying_key(),
        body,
    }
}

fn apply(idx: &mut Idx, p: atlas_rooms::reconcile::Plan) {
    let mut records = Vec::new();
    for a in p.actions {
        let body = match a {
            Action::Add(e) | Action::Update(e) => RecordBody::Live(*e),
            Action::Tombstone(t) => RecordBody::Tomb(t),
        };
        records.push(sign_rec(body, &idx.online));
    }
    let delta = IndexDelta {
        key_auth: None,
        records,
        apps: None,
    };
    idx.state
        .apply_delta(&delta, &idx.params)
        .expect("contract accepts the delta");
    idx.state.verify(&idx.params).expect("state verifies");
}

fn general() -> Classification {
    Classification {
        landing: Audience::new(Audience::GENERAL),
        has_adult_sections: false,
        volatility: Volatility::new(Volatility::FEED),
        classifier: 0,
        classified_at: 1,
    }
}

fn plan_for(
    idx: &Idx,
    sk: &SigningKey,
    state: &[u8],
    ch: Option<&Characterization>,
    now: u64,
) -> atlas_rooms::reconcile::Plan {
    let vk = sk.verifying_key();
    let d = evaluate(&vk, state, true);
    plan(
        &idx.state,
        &vk,
        &d,
        ch,
        &MintOptions {
            tags: vec!["rust".into()],
            featured: false,
            class: Some(general()),
            ext: None,
        },
        now,
    )
    .unwrap()
}

fn live_rooms(idx: &Idx) -> Vec<atlas_common::IndexEntry> {
    idx.state
        .live_entries()
        .filter(|e| e.kind == Kind::new(ROOM_KIND))
        .cloned()
        .collect()
}

// ---------------------------------------------------------------------------
// Reconcile: add, duplicate, rename, stale, delist
// ---------------------------------------------------------------------------

#[test]
fn adding_a_room_mints_a_valid_signed_entry() {
    let mut idx = index();
    let sk = key();
    let st = public_room(&sk, 1, "Rust Chat", Some("All about Rust"));
    let p = plan_for(&idx, &sk, &st, None, 100);
    assert!(matches!(p.actions.as_slice(), [Action::Add(_)]));
    apply(&mut idx, p);
    let rooms = live_rooms(&idx);
    assert_eq!(rooms.len(), 1);
    let e = &rooms[0];
    assert_eq!(e.title, "Rust Chat");
    // The owner's description is NOT copied into the index.
    assert_eq!(e.snippet, "");
    assert_eq!(snippet_source(e), None);
    assert_eq!(stored_config_version(e), Some(1));
    assert_eq!(
        e.verified.as_ref().unwrap().status.as_str(),
        VerifyStatus::LIVE
    );
    assert_eq!(e.locator, room_locator(&sk.verifying_key()));
    assert!(e.version == 1 && !e.subject_id.as_str().is_empty());
}

#[test]
fn re_planning_an_unchanged_room_publishes_nothing() {
    let mut idx = index();
    let sk = key();
    let st = public_room(&sk, 1, "Rust Chat", None);
    let p = plan_for(&idx, &sk, &st, None, 100);
    apply(&mut idx, p);
    let p = plan_for(&idx, &sk, &st, None, 200);
    assert!(p.actions.is_empty(), "{:?}", p.notes);
}

#[test]
fn a_stale_verification_is_renewed_after_the_window_with_a_version_bump() {
    let mut idx = index();
    let sk = key();
    let st = public_room(&sk, 1, "Rust Chat", None);
    let p = plan_for(&idx, &sk, &st, None, 100);
    apply(&mut idx, p);
    let later = 100 + atlas_rooms::entry::REVERIFY_AFTER_SECS + 1;
    let p = plan_for(&idx, &sk, &st, None, later);
    assert!(matches!(p.actions.as_slice(), [Action::Update(e)] if e.version == 2));
}

#[test]
fn a_rename_updates_the_same_subject_and_keeps_its_identity() {
    let mut idx = index();
    let sk = key();
    let p = plan_for(&idx, &sk, &public_room(&sk, 1, "Old Name", None), None, 100);
    apply(&mut idx, p);
    let before = live_rooms(&idx)[0].clone();

    let p = plan_for(&idx, &sk, &public_room(&sk, 2, "New Name", None), None, 200);
    assert!(
        p.notes.iter().any(|n| n.contains("rename")),
        "{:?}",
        p.notes
    );
    apply(&mut idx, p);

    let rooms = live_rooms(&idx);
    assert_eq!(rooms.len(), 1, "a rename must not create a second listing");
    assert_eq!(rooms[0].subject_id, before.subject_id);
    assert_eq!(rooms[0].title, "New Name");
    assert_eq!(rooms[0].version, before.version + 1);
    assert_eq!(rooms[0].added_at, before.added_at);
    assert_eq!(rooms[0].locator, before.locator);
    // Curator classification and tags survive a refresh.
    assert_eq!(rooms[0].class, before.class);
    assert_eq!(rooms[0].tags, before.tags);
}

#[test]
fn a_read_older_than_the_entry_does_not_revert_a_rename() {
    let mut idx = index();
    let sk = key();
    let p = plan_for(&idx, &sk, &public_room(&sk, 5, "Current", None), None, 100);
    apply(&mut idx, p);
    // A lagging node answers with configuration version 3.
    let p = plan_for(&idx, &sk, &public_room(&sk, 3, "Ancient", None), None, 200);
    assert!(p.actions.is_empty(), "{:?}", p.notes);
    assert_eq!(live_rooms(&idx)[0].title, "Current");
}

#[test]
fn a_stale_private_read_does_not_delist_but_a_current_one_does() {
    let mut idx = index();
    let sk = key();
    let p = plan_for(&idx, &sk, &public_room(&sk, 5, "Room", None), None, 100);
    apply(&mut idx, p);

    let stale_private = signed_state(&sk, cfg(4, Pm::Private, public_text("Room"), None));
    let p = plan_for(&idx, &sk, &stale_private, None, 200);
    assert!(p.actions.is_empty(), "{:?}", p.notes);
    assert_eq!(live_rooms(&idx).len(), 1);

    let private = signed_state(&sk, cfg(6, Pm::Private, public_text("Room"), None));
    let p = plan_for(&idx, &sk, &private, None, 300);
    assert!(matches!(p.actions.as_slice(), [Action::Tombstone(_)]));
    apply(&mut idx, p);
    assert!(
        live_rooms(&idx).is_empty(),
        "a room gone private must be delisted"
    );
}

#[test]
fn a_room_that_opts_out_of_listing_is_delisted() {
    let mut idx = index();
    let sk = key();
    let p = plan_for(&idx, &sk, &public_room(&sk, 1, "Room", None), None, 100);
    apply(&mut idx, p);
    let mut c = cfg(2, Pm::Public, public_text("Room"), None);
    c.public_admission = Some(Policy { listed: false });
    let p = plan_for(&idx, &sk, &signed_state(&sk, c), None, 200);
    // `atlas-crawler` reads delisted rooms from this line.
    assert!(p.notes[0].starts_with("delist \"Room\": "), "{:?}", p.notes);
    assert!(p.notes[0].ends_with(" (configuration 2)"), "{:?}", p.notes);
    apply(&mut idx, p);
    assert!(live_rooms(&idx).is_empty());
}

#[test]
fn private_rooms_are_never_added() {
    let idx = index();
    let sk = key();
    let st = signed_state(&sk, cfg(1, Pm::Private, public_text("Hidden"), None));
    let p = plan_for(&idx, &sk, &st, None, 100);
    assert!(p.actions.is_empty());
    assert!(p.notes[0].contains("private"), "{:?}", p.notes);
}

#[test]
fn duplicates_collapse_to_one_canonical_subject() {
    let mut idx = index();
    let sk = key();
    let vk = sk.verifying_key();
    let d = eligible(evaluate(&vk, &public_room(&sk, 1, "Dup", None), true));
    // Two live entries for one owner key, minted independently (as an
    // `--allow-duplicate` add or a race could).
    let a =
        atlas_rooms::entry::new_entry(&d, None, vec![], false, Some(general()), None, 10).unwrap();
    let mut b =
        atlas_rooms::entry::new_entry(&d, None, vec![], false, Some(general()), None, 20).unwrap();
    b.version = 4;
    let delta = IndexDelta {
        key_auth: None,
        records: vec![
            sign_rec(RecordBody::Live(a.clone()), &idx.online),
            sign_rec(RecordBody::Live(b.clone()), &idx.online),
        ],
        apps: None,
    };
    idx.state.apply_delta(&delta, &idx.params).unwrap();
    assert_eq!(live_rooms(&idx).len(), 2);

    // Search already collapses them to the higher-versioned one.
    let hits = search(&idx.state, &RoomFilter::default());
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].subject_id, b.subject_id.as_str());

    let p = plan_for(&idx, &sk, &public_room(&sk, 1, "Dup", None), None, 300);
    let tombs: Vec<&Tombstone> = p
        .actions
        .iter()
        .filter_map(|a| {
            if let Action::Tombstone(t) = a {
                Some(t)
            } else {
                None
            }
        })
        .collect();
    assert_eq!(tombs.len(), 1);
    assert_eq!(
        tombs[0].subject_id, a.subject_id,
        "the lower version is the duplicate"
    );
    apply(&mut idx, p);
    assert_eq!(live_rooms(&idx).len(), 1);
    assert_eq!(live_rooms(&idx)[0].subject_id, b.subject_id);
}

#[test]
fn only_a_long_run_of_failed_reads_marks_a_room_and_never_delists_it() {
    use atlas_rooms::entry::{FailedReads, UNREACHABLE_GRACE_SECS as GRACE, UNREACHABLE_READS};
    use atlas_rooms::reconcile::plan_unreachable;
    let mut idx = index();
    let sk = key();
    let vk = sk.verifying_key();
    let p = plan_for(&idx, &sk, &public_room(&sk, 1, "Room", None), None, 100);
    apply(&mut idx, p);

    // One bad read changes nothing, however long ago the room was last verified.
    let impostor = public_room(&key(), 9, "Evil", None);
    let t = 100 + 30 * GRACE;
    let p = plan_for(&idx, &sk, &impostor, None, t);
    assert!(p.actions.is_empty(), "{:?}", p.notes);

    // Nor does a run that is too short, in reads or in time.
    let run = |reads: u32| {
        (1..reads).fold(FailedReads::after_failure(None, t), |r, i| {
            FailedReads::after_failure(Some(r), t + u64::from(i))
        })
    };
    for (reads, now) in [
        (UNREACHABLE_READS - 1, t + GRACE),
        (UNREACHABLE_READS, t + GRACE - 1),
    ] {
        let p = plan_unreachable(&idx.state, &vk, &run(reads), now).unwrap();
        assert!(p.actions.is_empty(), "{:?}", p.notes);
    }

    // Nor does any run if the room was verified live since, by another reader.
    let stale = FailedReads {
        reads: 100,
        first_at: 0,
    };
    let p = plan_unreachable(&idx.state, &vk, &stale, 99 + GRACE).unwrap();
    assert!(p.actions.is_empty(), "{:?}", p.notes);

    // Past both, the entry is marked unreachable (and keeps its title).
    let long = run(UNREACHABLE_READS);
    let t = t + GRACE;
    let p = plan_unreachable(&idx.state, &vk, &long, t).unwrap();
    assert!(matches!(p.actions.as_slice(), [Action::Update(_)]));
    apply(&mut idx, p);
    let e = &live_rooms(&idx)[0];
    assert_eq!(
        e.verified.as_ref().unwrap().status.as_str(),
        VerifyStatus::UNREACHABLE
    );
    assert_eq!(e.title, "Room", "the entry itself is untouched");

    // Another failure does not churn another version.
    let p = plan_unreachable(&idx.state, &vk, &long, t + 10).unwrap();
    assert!(p.actions.is_empty(), "{:?}", p.notes);

    // Recovery: a good read flips it back to live with a version bump.
    let p = plan_for(&idx, &sk, &public_room(&sk, 1, "Room", None), None, t + 20);
    apply(&mut idx, p);
    assert_eq!(
        live_rooms(&idx)[0]
            .verified
            .as_ref()
            .unwrap()
            .status
            .as_str(),
        VerifyStatus::LIVE
    );
}

// ---------------------------------------------------------------------------
// Owner text stays in the room; the index carries Atlas's own text
// ---------------------------------------------------------------------------

#[test]
fn the_owner_description_is_never_stored_and_curator_text_is_attributed() {
    let mut idx = index();
    let sk = key();
    let ch =
        Characterization::new("A busy channel for Rust learners.", TextSource::Curator).unwrap();
    let st = public_room(&sk, 1, "Rust Chat", Some("OWNER WORDS"));
    let p = plan_for(&idx, &sk, &st, Some(&ch), 100);
    apply(&mut idx, p);
    let e = &live_rooms(&idx)[0];
    assert_eq!(e.snippet, "A busy channel for Rust learners.");
    assert_eq!(snippet_source(e), Some(TextSource::Curator));
    assert_eq!(
        e.ext.as_ref().unwrap().get("ts").map(String::as_str),
        Some("o")
    );
    // Nowhere in the signed entry is the owner's description.
    assert!(!format!("{e:?}").contains("OWNER WORDS"));

    // The owner editing their description changes nothing in the index, and a
    // refresh does not disturb the curator text.
    let st2 = public_room(&sk, 2, "Rust Chat", Some("NEW OWNER WORDS"));
    let p = plan_for(&idx, &sk, &st2, None, 200);
    apply(&mut idx, p);
    let e = &live_rooms(&idx)[0];
    assert_eq!(e.snippet, "A busy channel for Rust learners.");
    assert_eq!(snippet_source(e), Some(TextSource::Curator));
    assert!(!format!("{e:?}").contains("NEW OWNER WORDS"));

    // An LLM characterisation is attributed as such.
    let llm = Characterization::new("Chat about Rust.", TextSource::Llm).unwrap();
    let p = plan_for(&idx, &sk, &st2, Some(&llm), 300);
    apply(&mut idx, p);
    assert_eq!(snippet_source(&live_rooms(&idx)[0]), Some(TextSource::Llm));
}

#[test]
fn an_owner_cannot_be_the_source_of_a_characterization() {
    assert!(Characterization::new("x", TextSource::Owner).is_err());
    assert!(Characterization::new("\x07\u{200B}", TextSource::Curator).is_err());
}

#[test]
fn another_writers_ext_keys_survive_a_refresh() {
    let sk = key();
    let vk = sk.verifying_key();
    let d = eligible(evaluate(&vk, &public_room(&sk, 1, "R", None), true));
    let mut extra = std::collections::BTreeMap::new();
    extra.insert("crawl".to_string(), "x".to_string());
    let e =
        atlas_rooms::entry::new_entry(&d, None, vec![], false, Some(general()), Some(extra), 10)
            .unwrap();
    let next = next_entry(
        &e,
        &eligible(evaluate(&vk, &public_room(&sk, 2, "Renamed", None), true)),
        None,
        20,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        next.ext.as_ref().unwrap().get("crawl").map(String::as_str),
        Some("x")
    );
}

// ---------------------------------------------------------------------------
// Signed-record byte compatibility and migration
// ---------------------------------------------------------------------------

fn cbor<T: Serialize>(v: &T) -> Vec<u8> {
    let mut b = Vec::new();
    ciborium::ser::into_writer(v, &mut b).unwrap();
    b
}

#[test]
fn room_entries_survive_a_cbor_round_trip_and_still_verify() {
    // `crate::verify` re-serialises the CURRENT in-memory struct to check a
    // signature, so a record that does not round-trip byte-identically would
    // fail verification on the node.
    let mut idx = index();
    let sk = key();
    let p = plan_for(
        &idx,
        &sk,
        &public_room(&sk, 1, "Rust Chat", Some("d")),
        None,
        100,
    );
    apply(&mut idx, p);
    let bytes = cbor(&idx.state);
    let back: IndexState = ciborium::de::from_reader(bytes.as_slice()).unwrap();
    assert_eq!(back, idx.state);
    assert_eq!(cbor(&back), bytes);
    back.verify(&idx.params).unwrap();
}

#[test]
fn legacy_entries_are_byte_identical_next_to_room_entries() {
    // An entry written before rooms existed (no ext, no class, no verified)
    // must still serialise to the same bytes, and a state mixing it with a room
    // entry must still verify. This is what "no re-key" means for stored data.
    let mut idx = index();
    let legacy = atlas_common::IndexEntry {
        subject_id: atlas_common::SubjectId::random(),
        version: 1,
        kind: Kind::new(Kind::SITE),
        title: "A site".into(),
        snippet: "s".into(),
        tags: vec![],
        locator: Locator::Freenet {
            contract_id: "1".repeat(44),
            path: String::new(),
        },
        featured: false,
        added_at: 5,
        class: None,
        verified: None,
        ext: None,
    };
    let before = cbor(&RecordBody::Live(legacy.clone()));
    assert!(!String::from_utf8_lossy(&before).contains("ext"));
    let rec = sign_rec(RecordBody::Live(legacy.clone()), &idx.online);
    idx.state
        .apply_delta(
            &IndexDelta {
                key_auth: None,
                records: vec![rec.clone()],
                apps: None,
            },
            &idx.params,
        )
        .unwrap();

    let sk = key();
    let p = plan_for(&idx, &sk, &public_room(&sk, 1, "R", None), None, 100);
    apply(&mut idx, p);

    // The legacy record is untouched, signature included.
    let kept = idx.state.records.get(&legacy.subject_id).unwrap();
    assert_eq!(kept, &rec);
    kept.verify_sig().unwrap();
    assert_eq!(cbor(&kept.body), before);
}

#[test]
fn an_index_migrates_with_its_room_entries_intact() {
    // The migration path merges a PRIOR generation's state into the new one
    // under the same params. Room entries are ordinary records, so they carry
    // across unchanged, and merging is idempotent and order-independent.
    let mut old = index();
    let a = key();
    let b = key();
    let p = plan_for(&old, &a, &public_room(&a, 1, "A", None), None, 100);
    apply(&mut old, p);
    let p = plan_for(&old, &b, &public_room(&b, 1, "B", None), None, 100);
    apply(&mut old, p);

    let mut new_gen = IndexState::initialized(old.state.key_auth.clone().unwrap());
    new_gen.merge(&old.state);
    new_gen.verify(&old.params).unwrap();
    assert_eq!(new_gen, old.state);

    let mut twice = new_gen.clone();
    twice.merge(&old.state);
    assert_eq!(twice, new_gen);

    let hits = search(&new_gen, &RoomFilter::default());
    assert_eq!(hits.len(), 2);
}

#[test]
fn the_ext_budget_is_respected() {
    let sk = key();
    let vk = sk.verifying_key();
    let d = eligible(evaluate(&vk, &public_room(&sk, u32::MAX, "R", None), true));
    let e = atlas_rooms::entry::new_entry(&d, None, vec![], false, None, None, 1).unwrap();
    let total: usize = e
        .ext
        .as_ref()
        .unwrap()
        .iter()
        .map(|(k, v)| k.len() + v.len())
        .sum();
    assert!(total <= 32, "room ext uses {total} B of the 64 B budget");
    RecordBody::Live(e).check_structure().unwrap();
}

// ---------------------------------------------------------------------------
// Search
// ---------------------------------------------------------------------------

fn add_room(
    idx: &mut Idx,
    name: &str,
    desc: Option<&str>,
    tags: &[&str],
    class: Option<Classification>,
    featured: bool,
    now: u64,
) -> VerifyingKey {
    let sk = key();
    let vk = sk.verifying_key();
    let d = evaluate(&vk, &public_room(&sk, 1, name, None), true);
    let ch = desc.map(|t| Characterization::new(t, TextSource::Curator).unwrap());
    let p = plan(
        &idx.state,
        &vk,
        &d,
        ch.as_ref(),
        &MintOptions {
            tags: tags.iter().map(|t| t.to_string()).collect(),
            featured,
            class,
            ext: None,
        },
        now,
    )
    .unwrap();
    apply(idx, p);
    vk
}

#[test]
fn search_filters_by_text_tag_and_ranks_title_first() {
    let mut idx = index();
    add_room(
        &mut idx,
        "Gardening",
        Some("tomatoes and rust spots"),
        &["plants"],
        Some(general()),
        false,
        10,
    );
    let rc = add_room(
        &mut idx,
        "Rust Chat",
        Some("systems"),
        &["lang"],
        Some(general()),
        false,
        20,
    );
    add_room(
        &mut idx,
        "Cooking",
        None,
        &["rust"],
        Some(general()),
        false,
        30,
    );

    let f = RoomFilter {
        query: Some("RUST".into()),
        ..Default::default()
    };
    let hits = search(&idx.state, &f);
    let names: Vec<&str> = hits.iter().map(|h| h.title.as_str()).collect();
    // title match, then tag match, then snippet match.
    assert_eq!(names, ["Rust Chat", "Cooking", "Gardening"]);
    assert_eq!(hits[0].owner_key, owner_b58(&rc));

    let f = RoomFilter {
        tags: vec!["LANG".into()],
        ..Default::default()
    };
    assert_eq!(search(&idx.state, &f).len(), 1);
    let f = RoomFilter {
        query: Some("zzz".into()),
        ..Default::default()
    };
    assert!(search(&idx.state, &f).is_empty());
}

#[test]
fn safe_search_hides_unclassified_and_non_general_rooms() {
    let mut idx = index();
    add_room(&mut idx, "Open", None, &[], Some(general()), false, 10);
    add_room(&mut idx, "Unrated", None, &[], None, false, 20);
    let mut adult = general();
    adult.landing = Audience::new(Audience::ADULT);
    add_room(&mut idx, "Adult", None, &[], Some(adult), false, 30);
    let mut future = general();
    future.landing = Audience::new("explicit");
    add_room(&mut idx, "Future", None, &[], Some(future), false, 40);

    let safe: Vec<_> = search(&idx.state, &RoomFilter::default())
        .into_iter()
        .map(|h| h.title)
        .collect();
    assert_eq!(safe, ["Open"], "unknown landing values fail closed");

    let all = search(
        &idx.state,
        &RoomFilter {
            safe_search: false,
            ..Default::default()
        },
    );
    assert_eq!(all.len(), 4);
}

#[test]
fn search_orders_featured_then_newest_and_is_deterministic() {
    let mut idx = index();
    add_room(&mut idx, "Old", None, &[], Some(general()), false, 10);
    add_room(&mut idx, "New", None, &[], Some(general()), false, 50);
    add_room(&mut idx, "Star", None, &[], Some(general()), true, 5);
    let names: Vec<_> = search(&idx.state, &RoomFilter::default())
        .into_iter()
        .map(|h| h.title)
        .collect();
    assert_eq!(names, ["Star", "New", "Old"]);
}

#[test]
fn availability_reflects_verification_and_staleness() {
    let mut idx = index();
    let live = add_room(&mut idx, "Live", None, &[], Some(general()), false, 100);
    let f = RoomFilter {
        now: 100,
        stale_after_secs: Some(1000),
        ..Default::default()
    };
    assert_eq!(
        find_room(&idx.state, &owner_b58(&live), &f)
            .unwrap()
            .availability,
        Availability::Live
    );
    let f = RoomFilter {
        now: 5000,
        stale_after_secs: Some(1000),
        ..Default::default()
    };
    assert_eq!(
        find_room(&idx.state, &owner_b58(&live), &f)
            .unwrap()
            .availability,
        Availability::Stale
    );

    let f = RoomFilter {
        only_live: true,
        now: 5000,
        stale_after_secs: Some(1000),
        ..Default::default()
    };
    assert!(search(&idx.state, &f).is_empty());

    // An entry with no verification at all is Unknown, never Live.
    let sk = key();
    let d = eligible(evaluate(
        &sk.verifying_key(),
        &public_room(&sk, 1, "NV", None),
        true,
    ));
    let mut e =
        atlas_rooms::entry::new_entry(&d, None, vec![], false, Some(general()), None, 1).unwrap();
    e.verified = None::<Verification>;
    idx.state
        .apply_delta(
            &IndexDelta {
                key_auth: None,
                records: vec![sign_rec(RecordBody::Live(e), &idx.online)],
                apps: None,
            },
            &idx.params,
        )
        .unwrap();
    let h = find_room(
        &idx.state,
        &owner_b58(&sk.verifying_key()),
        &RoomFilter::default(),
    )
    .unwrap();
    assert_eq!(h.availability, Availability::Unknown);
}

#[test]
fn search_ignores_non_room_entries_and_malformed_room_locators() {
    let mut idx = index();
    // A Site entry and a Room-kind entry whose locator is not a River owner key.
    for (kind, loc) in [
        (
            Kind::SITE,
            Locator::Freenet {
                contract_id: "1".repeat(44),
                path: String::new(),
            },
        ),
        (
            ROOM_KIND,
            Locator::AppResource {
                app: "river".into(),
                resource: "abc".into(),
                path: String::new(),
            },
        ),
    ] {
        let e = atlas_common::IndexEntry {
            subject_id: atlas_common::SubjectId::random(),
            version: 1,
            kind: Kind::new(kind),
            title: "t".into(),
            snippet: String::new(),
            tags: vec![],
            locator: loc,
            featured: false,
            added_at: 1,
            class: Some(general()),
            verified: None,
            ext: None,
        };
        idx.state
            .apply_delta(
                &IndexDelta {
                    key_auth: None,
                    records: vec![sign_rec(RecordBody::Live(e), &idx.online)],
                    apps: None,
                },
                &idx.params,
            )
            .unwrap();
    }
    assert!(search(&idx.state, &RoomFilter::default()).is_empty());
    let _ = &idx.root;
}

// ---------------------------------------------------------------------------
// Reconcile: kinds, duplicates and staleness across duplicates
// ---------------------------------------------------------------------------

fn put_entry(idx: &mut Idx, e: atlas_common::IndexEntry) {
    let delta = IndexDelta {
        key_auth: None,
        records: vec![sign_rec(RecordBody::Live(e), &idx.online)],
        apps: None,
    };
    idx.state.apply_delta(&delta, &idx.params).unwrap();
}

#[test]
fn a_non_room_entry_at_the_locator_is_never_touched_and_blocks_the_add() {
    let mut idx = index();
    let sk = key();
    let vk = sk.verifying_key();
    let site = atlas_common::IndexEntry {
        subject_id: atlas_common::SubjectId::random(),
        version: 1,
        kind: Kind::new(Kind::SITE),
        title: "Not a room".into(),
        snippet: String::new(),
        tags: vec![],
        locator: room_locator(&vk),
        featured: false,
        added_at: 1,
        class: Some(general()),
        verified: None,
        ext: None,
    };
    put_entry(&mut idx, site.clone());
    let d = evaluate(&vk, &public_room(&sk, 1, "Room", None), true);
    let err = plan(&idx.state, &vk, &d, None, &MintOptions::default(), 100).unwrap_err();
    assert!(err.contains("already used"), "{err}");
    // Delisting a private room must not tombstone the Site either.
    let private = evaluate(
        &vk,
        &signed_state(&sk, cfg(2, Pm::Private, public_text("R"), None)),
        true,
    );
    let p = plan(
        &idx.state,
        &vk,
        &private,
        None,
        &MintOptions::default(),
        100,
    )
    .unwrap();
    assert!(p.actions.is_empty());
    // And room search does not list it.
    assert!(search(
        &idx.state,
        &RoomFilter {
            safe_search: false,
            ..Default::default()
        }
    )
    .is_empty());
}

fn room_entry_at(sk: &SigningKey, cv: u32, version: u64, added: u64) -> atlas_common::IndexEntry {
    let d = eligible(evaluate(
        &sk.verifying_key(),
        &public_room(sk, cv, "Name", None),
        true,
    ));
    let mut e =
        atlas_rooms::entry::new_entry(&d, None, vec![], false, Some(general()), None, added)
            .unwrap();
    e.version = version;
    e
}

#[test]
fn a_duplicate_holding_a_newer_configuration_is_not_tombstoned_for_a_stale_canonical() {
    let mut idx = index();
    let sk = key();
    // The canonical entry (higher version) was built from configuration 2; the
    // lower-versioned duplicate from configuration 9.
    put_entry(&mut idx, room_entry_at(&sk, 2, 5, 10));
    put_entry(&mut idx, room_entry_at(&sk, 9, 1, 20));
    let p = plan_for(&idx, &sk, &public_room(&sk, 5, "Name", None), None, 100);
    assert!(p.actions.is_empty(), "{:?}", p.notes);
    assert_eq!(live_rooms(&idx).len(), 2);
}

#[test]
fn an_equal_configuration_version_is_not_stale() {
    let mut idx = index();
    let sk = key();
    let p = plan_for(&idx, &sk, &public_room(&sk, 5, "Same", None), None, 100);
    apply(&mut idx, p);
    // Same version, but private: authoritative, so it delists.
    let private = signed_state(&sk, cfg(5, Pm::Private, public_text("Same"), None));
    let p = plan_for(&idx, &sk, &private, None, 200);
    assert!(matches!(p.actions.as_slice(), [Action::Tombstone(_)]));
}

#[test]
fn going_private_tombstones_every_duplicate() {
    let mut idx = index();
    let sk = key();
    put_entry(&mut idx, room_entry_at(&sk, 1, 1, 10));
    put_entry(&mut idx, room_entry_at(&sk, 1, 4, 20));
    let private = signed_state(&sk, cfg(2, Pm::Private, public_text("Name"), None));
    let p = plan_for(&idx, &sk, &private, None, 100);
    assert_eq!(p.actions.len(), 2, "{:?}", p.notes);
    apply(&mut idx, p);
    assert!(live_rooms(&idx).is_empty());
}

#[test]
fn an_entry_without_a_stored_version_still_refreshes() {
    // Entries minted before `cv` existed carry no version: any signed read is
    // accepted and stamps one, so they gain stale-read protection from then on.
    let mut idx = index();
    let sk = key();
    let mut e = room_entry_at(&sk, 1, 1, 10);
    e.ext.as_mut().unwrap().remove("cv");
    put_entry(&mut idx, e);
    let p = plan_for(&idx, &sk, &public_room(&sk, 1, "Renamed", None), None, 100);
    apply(&mut idx, p);
    let e = &live_rooms(&idx)[0];
    assert_eq!(e.title, "Renamed");
    assert_eq!(stored_config_version(e), Some(1));
}

#[test]
fn sweeps_that_mostly_fail_look_like_an_outage() {
    use atlas_rooms::entry::looks_like_outage;
    for (failed, swept, outage) in [
        (0, 0, false),
        (0, 1, false),
        (1, 1, true),
        (1, 2, false),
        (2, 3, true),
        (3, 6, false),
        (6, 6, true),
    ] {
        assert_eq!(looks_like_outage(failed, swept), outage, "{failed}/{swept}");
    }
}

#[test]
fn only_the_canonical_duplicate_is_marked_unreachable() {
    use atlas_rooms::entry::{FailedReads, UNREACHABLE_GRACE_SECS as GRACE};
    let mut idx = index();
    let sk = key();
    put_entry(&mut idx, room_entry_at(&sk, 1, 1, 10));
    put_entry(&mut idx, room_entry_at(&sk, 1, 4, 20));
    let run = FailedReads {
        reads: 100,
        first_at: 20,
    };
    let p = atlas_rooms::reconcile::plan_unreachable(
        &idx.state,
        &sk.verifying_key(),
        &run,
        20 + GRACE + 1,
    )
    .unwrap();
    assert_eq!(p.actions.len(), 1, "{:?}", p.notes);
    match &p.actions[0] {
        Action::Update(e) => assert_eq!(e.version, 5, "the canonical (v4) entry is the one marked"),
        other => panic!("{other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Golden: bytes produced by real river-core
// ---------------------------------------------------------------------------

mod golden {
    use super::*;

    include!("fixtures/golden.rs");

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn real_river_core_states_decode_and_verify() {
        let vk = VerifyingKey::from_bytes(&unhex(OWNER_VK).try_into().unwrap()).unwrap();
        let d = eligible(evaluate(&vk, &unhex(PUBLIC), true));
        assert_eq!(d.name, "Rust Chat");
        assert_eq!(d.configuration_version, 3);
        assert_eq!(
            excluded(evaluate(&vk, &unhex(PRIVATE), true)).0,
            Exclusion::Private
        );
        // Not signed by this key: rejected, which also proves the fixture is
        // being verified rather than skipped.
        let other = key().verifying_key();
        assert!(matches!(
            excluded(evaluate(&other, &unhex(PUBLIC), true)).0,
            Exclusion::Unverifiable(_)
        ));
    }

    // PENDING river#974 (branch feat/public-admission, not yet merged): these
    // fixtures come from that branch's river-core. They pin the field NAME the
    // reader looks for. If River renames it, `listed == false` would silently
    // read as "no policy" and an opted-out room would stay eligible, so these
    // fail loudly instead.
    #[test]
    fn public_admission_listed_false_is_an_opt_out_even_when_submitted() {
        let vk = VerifyingKey::from_bytes(&unhex(OWNER_VK).try_into().unwrap()).unwrap();
        assert_eq!(
            excluded(evaluate(&vk, &unhex(LISTED_FALSE), true)).0,
            Exclusion::NotListed
        );
        assert!(owner_withdrew(&vk, &unhex(LISTED_FALSE)));
    }

    #[test]
    fn public_admission_listed_true_needs_no_submission() {
        let vk = VerifyingKey::from_bytes(&unhex(OWNER_VK).try_into().unwrap()).unwrap();
        eligible(evaluate(&vk, &unhex(LISTED_TRUE), false));
        // And the same room without a policy is NOT eligible unsubmitted.
        assert_eq!(
            excluded(evaluate(&vk, &unhex(PUBLIC), false)).0,
            Exclusion::NotListed
        );
    }

    #[test]
    fn a_policy_on_a_private_room_is_inert() {
        let vk = VerifyingKey::from_bytes(&unhex(OWNER_VK).try_into().unwrap()).unwrap();
        assert_eq!(
            excluded(evaluate(&vk, &unhex(PRIVATE_LISTED_TRUE), true)).0,
            Exclusion::Private
        );
    }

    #[test]
    fn room_instance_id_matches_real_river_core() {
        let vk = VerifyingKey::from_bytes(&unhex(OWNER_VK).try_into().unwrap()).unwrap();
        let id = atlas_rooms::contract::room_instance_id(&vk, &[5u8; 32]);
        let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, ROOM_ID_CODE5);
    }
}

#[test]
fn inspect_for_crawler_requires_listed_true_and_extracts_sanitized_public_text() {
    use atlas_rooms::eligibility::inspect_for_crawler;

    #[derive(Serialize)]
    struct TextMsg<'a> {
        text: &'a str,
    }
    #[derive(Serialize)]
    struct ReplyMsg<'a> {
        text: &'a str,
        target_message_id: u64,
        target_author_name: &'a str,
        target_content_preview: &'a str,
    }
    #[derive(Serialize)]
    struct ActionMsg {
        action_type: u32,
        target: i64,
        payload: Vec<u8>,
    }
    #[derive(Serialize)]
    struct EditBody<'a> {
        new_text: &'a str,
    }
    #[derive(Serialize)]
    enum Body {
        Public {
            content_type: u32,
            content_version: u32,
            data: Vec<u8>,
        },
    }
    #[derive(Serialize)]
    struct MsgInner {
        room_owner: u64,
        author: u64,
        time: i64,
        content: Body,
    }
    #[derive(Serialize)]
    struct AuthMsg {
        message: MsgInner,
        signature: Vec<u8>,
    }
    #[derive(Serialize)]
    struct MsgsWrap {
        messages: Vec<AuthMsg>,
    }
    #[derive(Serialize)]
    struct RichState {
        configuration: Auth,
        recent_messages: MsgsWrap,
    }

    fn cbor<T: Serialize>(v: &T) -> Vec<u8> {
        let mut b = Vec::new();
        ciborium::ser::into_writer(v, &mut b).unwrap();
        b
    }
    let wrap_msg = |t: i64, ct: u32, data: Vec<u8>| AuthMsg {
        message: MsgInner {
            room_owner: 42,
            author: 7,
            time: t,
            content: Body::Public {
                content_type: ct,
                content_version: 1,
                data,
            },
        },
        signature: vec![t as u8; 64],
    };
    let target_id_for = |t: i64| -> i64 {
        [t as u8; 64]
            .iter()
            .fold(0i64, |acc, &b| acc.wrapping_mul(31).wrapping_add(b as i64))
    };

    let sk = key();
    let vk = sk.verifying_key();

    // 1. Public room without public_admission policy (listed == None) must be excluded.
    let unlisted = public_room(&sk, 1, "Unlisted Room", Some("Open desc"));
    assert_eq!(
        inspect_for_crawler(&vk, &unlisted),
        (Decision::Excluded(Exclusion::NotListed, Some(1)), None)
    );

    // 2. Public room with listed == false must be excluded with no text read.
    let mut c_false = cfg(
        2,
        Pm::Public,
        public_text("OptOut"),
        Some(public_text("Hidden desc")),
    );
    c_false.public_admission = Some(Policy { listed: false });
    assert_eq!(
        inspect_for_crawler(&vk, &signed_state(&sk, c_false)),
        (Decision::Excluded(Exclusion::NotListed, Some(2)), None)
    );

    // 3. Private room with listed == true must be excluded as Private with no text read.
    let mut c_priv = cfg(
        3,
        Pm::Private,
        public_text("Secret"),
        Some(public_text("Secret desc")),
    );
    c_priv.public_admission = Some(Policy { listed: true });
    assert_eq!(
        inspect_for_crawler(&vk, &signed_state(&sk, c_priv)),
        (Decision::Excluded(Exclusion::Private, Some(3)), None)
    );

    // 4. Public room with listed == true extracts name, public description, and
    // recent public messages while ignoring unvalidated reply quotes and redacting
    // any pasted invitation= secret.
    let mut c_ok = cfg(
        4,
        Pm::Public,
        public_text("Freenet Builders"),
        Some(public_text("Building decentralized apps on Freenet.")),
    );
    c_ok.public_admission = Some(Policy { listed: true });
    let mut signed = Vec::new();
    ciborium::ser::into_writer(&c_ok, &mut signed).unwrap();
    let signature = sk.sign(&signed);
    let rich = RichState {
        configuration: Auth {
            configuration: c_ok,
            signature,
        },
        recent_messages: MsgsWrap {
            messages: vec![
                wrap_msg(1, 1, cbor(&TextMsg { text: "Welcome to Freenet Builders!" })),
                wrap_msg(
                    2,
                    3,
                    cbor(&ReplyMsg {
                        text: "Glad to be here",
                        target_message_id: 111,
                        target_author_name: "FORGED_QUOTE_AUTHOR",
                        target_content_preview: "FORGED_QUOTE_PREVIEW",
                    }),
                ),
                wrap_msg(
                    30,
                    1,
                    cbor(&TextMsg {
                        text: "Draft announcement",
                    }),
                ),
                wrap_msg(
                    3,
                    2,
                    cbor(&ActionMsg {
                        action_type: 1,
                        target: target_id_for(30),
                        payload: cbor(&EditBody {
                            new_text: "Edited announcement with details",
                        }),
                    }),
                ),
                wrap_msg(
                    4,
                    1,
                    cbor(&TextMsg {
                        text: "Join private test https://freenet.org/open#raAqMhMG7KUpXBU2SxgCQ3Vh4PYjttxdSWd9ftV7RLv/?invitation=SUPER_SECRET_INVITE_999 and https://x/?invi\u{200B}tation=CF_SECRET_88",
                    }),
                ),
            ],
        },
    };
    let (dec, text) = inspect_for_crawler(&vk, &cbor(&rich));
    let d = eligible(dec);
    assert_eq!(d.name, "Freenet Builders");
    let text = text.expect("eligible room yields classifiable text");
    assert!(text.contains("Freenet Builders"), "{text}");
    assert!(
        text.contains("Building decentralized apps on Freenet."),
        "{text}"
    );
    assert!(text.contains("Welcome to Freenet Builders!"), "{text}");
    assert!(text.contains("Glad to be here"), "{text}");
    assert!(text.contains("Edited announcement with details"), "{text}");
    assert!(
        !text.contains("FORGED_QUOTE_AUTHOR"),
        "unvalidated reply quote leaked: {text}"
    );
    assert!(
        !text.contains("FORGED_QUOTE_PREVIEW"),
        "unvalidated reply quote leaked: {text}"
    );
    assert!(
        !text.contains("SUPER_SECRET_INVITE_999"),
        "invitation secret leaked: {text}"
    );
    assert!(
        !text.contains("CF_SECRET_88"),
        "zero-width Cf char must not bypass redaction: {text}"
    );
}

#[test]
fn inspect_for_crawler_with_submission_respects_curator_submission_and_orders_newest_first() {
    use atlas_rooms::eligibility::inspect_for_crawler_with_submission;

    #[derive(Serialize)]
    struct TextMsg<'a> {
        text: &'a str,
    }
    #[derive(Serialize)]
    struct PubContent {
        content_type: u32,
        data: Vec<u8>,
    }
    #[derive(Serialize)]
    enum ContentWrap {
        Public(PubContent),
    }
    #[derive(Serialize)]
    struct MsgInner {
        content: ContentWrap,
    }
    #[derive(Serialize)]
    struct MsgEntry {
        message: MsgInner,
    }
    #[derive(Serialize)]
    struct MsgsWrap {
        messages: Vec<MsgEntry>,
    }
    #[derive(Serialize)]
    enum Privacy {
        Public,
        Private,
    }
    #[derive(Serialize)]
    struct Policy {
        listed: bool,
    }
    #[derive(Serialize)]
    struct Cfg {
        configuration_version: u32,
        privacy_mode: Privacy,
        display: DisplayMeta,
        #[serde(skip_serializing_if = "Option::is_none")]
        public_admission: Option<Policy>,
    }
    #[derive(Serialize)]
    struct DisplayMeta {
        name: Sealed,
        #[serde(skip_serializing_if = "Option::is_none")]
        description: Option<Sealed>,
    }
    #[derive(Serialize)]
    struct AuthCfg {
        configuration: ciborium::Value,
        signature: ed25519_dalek::Signature,
    }
    #[derive(Serialize)]
    struct RichState {
        configuration: AuthCfg,
        recent_messages: MsgsWrap,
    }
    let sk = SigningKey::from_bytes(&[73u8; 32]);
    let vk = sk.verifying_key();
    let make_state = |privacy: Privacy, listed: Option<bool>, msgs: Vec<String>| {
        let cfg = Cfg {
            configuration_version: 2,
            privacy_mode: privacy,
            display: DisplayMeta {
                name: Sealed::Public {
                    value: b"Active Lobby".to_vec(),
                },
                description: Some(Sealed::Public {
                    value: b"General public chat.".to_vec(),
                }),
            },
            public_admission: listed.map(|l| Policy { listed: l }),
        };
        let cfg_val = ciborium::Value::serialized(&cfg).unwrap();
        let sig = sk.sign(&cbor(&cfg_val));
        let entries = msgs
            .into_iter()
            .map(|t| MsgEntry {
                message: MsgInner {
                    content: ContentWrap::Public(PubContent {
                        content_type: 1,
                        data: cbor(&TextMsg { text: &t }),
                    }),
                },
            })
            .collect();
        cbor(&RichState {
            configuration: AuthCfg {
                configuration: cfg_val,
                signature: sig,
            },
            recent_messages: MsgsWrap { messages: entries },
        })
    };

    // 25 long benign messages (~11 KB > LLM_TEXT_CHARS=6000), followed by 1 newest message.
    let mut msgs: Vec<String> = (0..25)
        .map(|i| format!("older message {i:02} {}", "benign ".repeat(60)))
        .collect();
    msgs.push("NEWEST_ALERT_MESSAGE_AT_TAIL".to_string());

    // Curator-submitted room without public_admission (listed == None) is eligible when submitted=true,
    // excluded when submitted=false.
    let raw_curator = make_state(Privacy::Public, None, msgs.clone());
    assert!(matches!(
        inspect_for_crawler_with_submission(&vk, &raw_curator, false),
        (Decision::Excluded(Exclusion::NotListed, Some(2)), None)
    ));
    let (dec, snap) = inspect_for_crawler_with_submission(&vk, &raw_curator, true);
    let _ = eligible(dec);
    let snap = snap.expect("curator-submitted room yields snapshot");
    // Newest message must appear near the head of `text` (within first 1000 chars) so LLM_TEXT_CHARS
    // truncation can never hide recent messages behind old chatter.
    let head: String = snap.text.chars().take(1000).collect();
    assert!(
        head.contains("NEWEST_ALERT_MESSAGE_AT_TAIL"),
        "newest message must be at the top of classification text; head was:\n{head}"
    );
    // Chronological order preserved in `messages` so earlier legitimate links claim daily cap slots first.
    assert_eq!(snap.messages.len(), 26);
    assert!(snap.messages[0].starts_with("older message 00"));
    assert_eq!(snap.messages[25], "NEWEST_ALERT_MESSAGE_AT_TAIL");

    // Explicit listed=false or Private is excluded even when submitted=true, leaking no text.
    let raw_unlisted = make_state(Privacy::Public, Some(false), msgs.clone());
    assert!(matches!(
        inspect_for_crawler_with_submission(&vk, &raw_unlisted, true),
        (Decision::Excluded(Exclusion::NotListed, Some(2)), None)
    ));
    let raw_private = make_state(Privacy::Private, Some(true), msgs);
    assert!(matches!(
        inspect_for_crawler_with_submission(&vk, &raw_private, true),
        (Decision::Excluded(Exclusion::Private, Some(2)), None)
    ));
}

#[test]
fn public_messages_honor_same_author_deletes_and_edits_and_ignore_cross_author_actions() {
    use atlas_rooms::eligibility::inspect_for_crawler_with_submission;

    #[derive(Serialize)]
    struct TextMsg<'a> {
        text: &'a str,
    }
    #[derive(Serialize)]
    struct EditBody<'a> {
        new_text: &'a str,
    }
    #[derive(Serialize)]
    struct ActionMsg {
        action_type: u32,
        target: i64,
        payload: Vec<u8>,
    }
    #[derive(Serialize)]
    struct PubContent {
        content_type: u32,
        data: Vec<u8>,
    }
    #[derive(Serialize)]
    enum ContentWrap {
        Public(PubContent),
    }
    #[derive(Serialize)]
    struct MsgInner {
        author: i64,
        content: ContentWrap,
    }
    #[derive(Serialize)]
    struct AuthMsg {
        message: MsgInner,
        signature: Vec<u8>,
    }
    #[derive(Serialize)]
    struct MsgsWrap {
        messages: Vec<AuthMsg>,
    }
    #[derive(Serialize)]
    struct RichState {
        configuration: Auth,
        recent_messages: MsgsWrap,
    }

    fn cbor<T: Serialize>(v: &T) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::ser::into_writer(v, &mut out).unwrap();
        out
    }
    fn fast_hash(bytes: &[u8]) -> i64 {
        let mut h: i64 = 0;
        for &b in bytes {
            h = h.wrapping_mul(31).wrapping_add(b as i64);
        }
        h
    }
    fn wrap(author: i64, sig_seed: u8, ct: u32, data: Vec<u8>) -> (AuthMsg, i64) {
        let sig = vec![sig_seed; 64];
        let id = fast_hash(&sig);
        (
            AuthMsg {
                message: MsgInner {
                    author,
                    content: ContentWrap::Public(PubContent {
                        content_type: ct,
                        data,
                    }),
                },
                signature: sig,
            },
            id,
        )
    }

    let sk = SigningKey::from_bytes(&[190u8; 32]);
    let vk = sk.verifying_key();
    let mut cfg = cfg(1, Pm::Public, public_text("Moderated Lobby"), None);
    cfg.public_admission = Some(Policy { listed: true });
    let mut signed = Vec::new();
    ciborium::ser::into_writer(&cfg, &mut signed).unwrap();
    let sig = sk.sign(&signed);

    // Author 10 posts a message then deletes it.
    let (m1, id1) = wrap(
        10,
        1,
        1,
        cbor(&TextMsg {
            text: "BAD_DELETED_BY_AUTHOR",
        }),
    );
    let (del_ok, _) = wrap(
        10,
        2,
        2,
        cbor(&ActionMsg {
            action_type: 2,
            target: id1,
            payload: vec![],
        }),
    );
    // Author 20 posts a message; author 10 tries to delete and edit it (must be ignored).
    let (m2, id2) = wrap(
        20,
        3,
        1,
        cbor(&TextMsg {
            text: "Kept message from author 20",
        }),
    );
    let (del_forged, _) = wrap(
        10,
        4,
        2,
        cbor(&ActionMsg {
            action_type: 2,
            target: id2,
            payload: vec![],
        }),
    );
    let (edit_forged, _) = wrap(
        10,
        5,
        2,
        cbor(&ActionMsg {
            action_type: 1,
            target: id2,
            payload: cbor(&EditBody {
                new_text: "FORGED_EDIT_BY_OTHER_AUTHOR",
            }),
        }),
    );
    // Author 30 posts a message then edits it in place (original text must not remain).
    let (m3, id3) = wrap(
        30,
        6,
        1,
        cbor(&TextMsg {
            text: "OLD_TYPO_BEFORE_EDIT",
        }),
    );
    let (edit_ok, _) = wrap(
        30,
        7,
        2,
        cbor(&ActionMsg {
            action_type: 1,
            target: id3,
            payload: cbor(&EditBody {
                new_text: "Clean edited text from author 30",
            }),
        }),
    );

    let state = cbor(&RichState {
        configuration: Auth {
            configuration: cfg,
            signature: sig,
        },
        recent_messages: MsgsWrap {
            messages: vec![m1, del_ok, m2, del_forged, edit_forged, m3, edit_ok],
        },
    });

    let (dec, snap) = inspect_for_crawler_with_submission(&vk, &state, false);
    assert!(matches!(dec, Decision::Eligible(_)));
    let snap = snap.expect("eligible snapshot");
    assert_eq!(
        snap.messages,
        vec![
            "Kept message from author 20",
            "Clean edited text from author 30"
        ]
    );
    assert_eq!(snap.message_authors, vec![Some(20), Some(30)]);
    assert!(!snap.text.contains("BAD_DELETED_BY_AUTHOR"));
    assert!(!snap.text.contains("FORGED_EDIT_BY_OTHER_AUTHOR"));
    assert!(!snap.text.contains("OLD_TYPO_BEFORE_EDIT"));
    assert!(snap.text.contains("Clean edited text from author 30"));
}

#[test]
fn public_messages_two_pass_projection_matches_river_and_tracks_truncation() {
    use atlas_rooms::eligibility::inspect_for_crawler_with_submission;

    #[derive(Serialize)]
    struct TextMsg<'a> {
        text: &'a str,
    }
    #[derive(Serialize)]
    struct EditBody<'a> {
        new_text: &'a str,
    }
    #[derive(Serialize)]
    struct ActionMsg {
        action_type: u32,
        target: i64,
        payload: Vec<u8>,
    }
    #[derive(Serialize)]
    struct PubContent {
        content_type: u32,
        data: Vec<u8>,
    }
    #[derive(Serialize)]
    enum ContentWrap {
        Public(PubContent),
    }
    #[derive(Serialize)]
    struct MsgInner {
        author: i64,
        content: ContentWrap,
    }
    #[derive(Serialize)]
    struct AuthMsg {
        message: MsgInner,
        signature: Vec<u8>,
    }
    #[derive(Serialize)]
    struct MsgsWrap {
        messages: Vec<AuthMsg>,
    }
    #[derive(Serialize)]
    struct RichState {
        configuration: Auth,
        recent_messages: MsgsWrap,
    }

    fn cbor<T: Serialize>(v: &T) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::ser::into_writer(v, &mut out).unwrap();
        out
    }
    // Golden vector verified against `freenet_scaffold::util::fast_hash` (0.2.2):
    // fast_hash(b"river-sig-A") == 96_317_307_532_289_860_i64
    // (computed by h = h.wrapping_mul(31).wrapping_add(b as i64)).
    const GOLDEN_SIG_A: &[u8] = b"river-sig-A";
    const GOLDEN_HASH_A: i64 = {
        let mut h: i64 = 0;
        let mut i = 0;
        while i < GOLDEN_SIG_A.len() {
            h = h.wrapping_mul(31).wrapping_add(GOLDEN_SIG_A[i] as i64);
            i += 1;
        }
        h
    };
    assert_eq!(GOLDEN_HASH_A, 96_317_307_532_289_860_i64);

    let wrap = |author: i64, sig: Vec<u8>, ct: u32, data: Vec<u8>| AuthMsg {
        message: MsgInner {
            author,
            content: ContentWrap::Public(PubContent {
                content_type: ct,
                data,
            }),
        },
        signature: sig,
    };

    let sk = SigningKey::from_bytes(&[191u8; 32]);
    let vk = sk.verifying_key();
    let mut cfg = cfg(1, Pm::Public, public_text("Two-Pass Room"), None);
    cfg.public_admission = Some(Policy { listed: true });
    let mut signed = Vec::new();
    ciborium::ser::into_writer(&cfg, &mut signed).unwrap();
    let sig = sk.sign(&signed);

    // 1. Action-before-target: edit precedes its target message in the array.
    let edit_before = wrap(
        10,
        b"edit-before".to_vec(),
        2,
        cbor(&ActionMsg {
            action_type: 1,
            target: GOLDEN_HASH_A,
            payload: cbor(&EditBody {
                new_text: "Edited via action-before-target",
            }),
        }),
    );
    let target_a = wrap(
        10,
        GOLDEN_SIG_A.to_vec(),
        1,
        cbor(&TextMsg {
            text: "ORIGINAL_REPLACED_BY_EARLY_EDIT",
        }),
    );

    // 2. Orphan edit (target absent): ignored, matching River's rebuild_actions_state.
    let orphan_edit = wrap(
        20,
        b"orphan-edit".to_vec(),
        2,
        cbor(&ActionMsg {
            action_type: 1,
            target: 999_999_999,
            payload: cbor(&EditBody {
                new_text: "ORPHAN_EDIT_SHOULD_NOT_APPEAR",
            }),
        }),
    );

    // 3. Edit-then-delete: same author edits then deletes -> message removed.
    let sig_b = b"river-sig-B".to_vec();
    let hash_b = sig_b
        .iter()
        .fold(0i64, |h, &b| h.wrapping_mul(31).wrapping_add(b as i64));
    let target_b = wrap(30, sig_b, 1, cbor(&TextMsg { text: "INITIAL_B" }));
    let edit_b = wrap(
        30,
        b"edit-b".to_vec(),
        2,
        cbor(&ActionMsg {
            action_type: 1,
            target: hash_b,
            payload: cbor(&EditBody {
                new_text: "EDITED_THEN_DELETED_B",
            }),
        }),
    );
    let delete_b = wrap(
        30,
        b"delete-b".to_vec(),
        2,
        cbor(&ActionMsg {
            action_type: 2,
            target: hash_b,
            payload: vec![],
        }),
    );

    let state = cbor(&RichState {
        configuration: Auth {
            configuration: cfg.clone(),
            signature: sig,
        },
        recent_messages: MsgsWrap {
            messages: vec![
                edit_before,
                target_a,
                orphan_edit,
                target_b,
                edit_b,
                delete_b,
            ],
        },
    });
    let (dec, snap) = inspect_for_crawler_with_submission(&vk, &state, false);
    assert!(matches!(dec, Decision::Eligible(_)));
    let snap = snap.expect("snapshot");
    assert!(!snap.truncated);
    assert_eq!(snap.messages, vec!["Edited via action-before-target"]);
    assert_eq!(snap.message_authors, vec![Some(10)]);
    assert!(!snap.text.contains("ORIGINAL_REPLACED_BY_EARLY_EDIT"));
    assert!(!snap.text.contains("ORPHAN_EDIT_SHOULD_NOT_APPEAR"));
    assert!(!snap.text.contains("EDITED_THEN_DELETED_B"));

    // 4. River-default 100-message room: 100 typical messages fit in full,
    //    while 100 x 900-byte messages (~90 KB) window cleanly to the newest
    //    messages fitting inside MAX_SNAPSHOT_MSG_BYTES without setting truncated.
    let body_200 = "x".repeat(200);
    let msgs_100_typ: Vec<AuthMsg> = (0..100u32)
        .map(|i| {
            wrap(
                i as i64,
                format!("sig-t-{i}").into_bytes(),
                1,
                cbor(&TextMsg { text: &body_200 }),
            )
        })
        .collect();
    let state_100_typ = cbor(&RichState {
        configuration: Auth {
            configuration: cfg.clone(),
            signature: sig,
        },
        recent_messages: MsgsWrap {
            messages: msgs_100_typ,
        },
    });
    let (_, snap_100_typ) = inspect_for_crawler_with_submission(&vk, &state_100_typ, false);
    let snap_100_typ = snap_100_typ.expect("100-typical-msg snapshot");
    assert_eq!(snap_100_typ.messages.len(), 100);
    assert!(!snap_100_typ.truncated);

    let body_900 = "x".repeat(900);
    let msgs_100: Vec<AuthMsg> = (0..100u32)
        .map(|i| {
            wrap(
                i as i64,
                format!("sig-{i}").into_bytes(),
                1,
                cbor(&TextMsg { text: &body_900 }),
            )
        })
        .collect();
    let state_100 = cbor(&RichState {
        configuration: Auth {
            configuration: cfg.clone(),
            signature: sig,
        },
        recent_messages: MsgsWrap { messages: msgs_100 },
    });
    let (_, snap_100) = inspect_for_crawler_with_submission(&vk, &state_100, false);
    let snap_100 = snap_100.expect("100-msg snapshot");
    let expected_900_kept = atlas_rooms::eligibility::MAX_SNAPSHOT_MSG_BYTES / (900 + 3);
    assert_eq!(snap_100.messages.len(), expected_900_kept);
    assert_eq!(
        snap_100.message_authors[0],
        Some((100 - expected_900_kept) as i64)
    );
    assert_eq!(snap_100.message_authors[expected_900_kept - 1], Some(99));
    assert!(!snap_100.truncated);

    // 5. Exactly MAX_MESSAGES_READ visible messages AND MAX_MESSAGES_READ + 1
    //    both keep the newest MAX_MESSAGES_READ messages without setting `truncated`.
    let cap = atlas_rooms::view::MAX_MESSAGES_READ;
    let msgs_at_cap: Vec<AuthMsg> = (0..cap)
        .map(|i| {
            wrap(
                i as i64,
                format!("sig-cap-{i}").into_bytes(),
                1,
                cbor(&TextMsg {
                    text: &format!("cap-{i}"),
                }),
            )
        })
        .collect();
    let state_at_cap = cbor(&RichState {
        configuration: Auth {
            configuration: cfg.clone(),
            signature: sig,
        },
        recent_messages: MsgsWrap {
            messages: msgs_at_cap,
        },
    });
    let (_, snap_at_cap) = inspect_for_crawler_with_submission(&vk, &state_at_cap, false);
    let snap_at_cap = snap_at_cap.expect("at-cap snapshot");
    assert_eq!(snap_at_cap.messages.len(), cap);
    assert!(!snap_at_cap.truncated);

    let msgs_over_cap: Vec<AuthMsg> = (0..=cap)
        .map(|i| {
            wrap(
                i as i64,
                format!("sig-over-{i}").into_bytes(),
                1,
                cbor(&TextMsg {
                    text: &format!("msg-{i}"),
                }),
            )
        })
        .collect();
    let state_over_cap = cbor(&RichState {
        configuration: Auth {
            configuration: cfg.clone(),
            signature: sig,
        },
        recent_messages: MsgsWrap {
            messages: msgs_over_cap,
        },
    });
    let (_, snap_over_cap) = inspect_for_crawler_with_submission(&vk, &state_over_cap, false);
    let snap_over_cap = snap_over_cap.expect("over-cap snapshot");
    assert_eq!(snap_over_cap.messages.len(), cap);
    assert_eq!(snap_over_cap.messages[0], "msg-1");
    assert_eq!(snap_over_cap.messages[cap - 1], format!("msg-{cap}"));
    assert!(!snap_over_cap.truncated);

    // 5b. MAX_MESSAGES_READ + 1 base messages + 1 same-author delete -> MAX_MESSAGES_READ visible, NOT truncated.
    let mut msgs_cap_del: Vec<AuthMsg> = (0..=cap)
        .map(|i| {
            wrap(
                i as i64,
                format!("sig-delcap-{i}").into_bytes(),
                1,
                cbor(&TextMsg {
                    text: &format!("kept-{i}"),
                }),
            )
        })
        .collect();
    let del0_id = b"sig-delcap-0"
        .iter()
        .fold(0i64, |h, &b| h.wrapping_mul(31).wrapping_add(b as i64));
    msgs_cap_del.push(wrap(
        0,
        b"sig-delcap-action".to_vec(),
        2,
        cbor(&ActionMsg {
            action_type: 2,
            target: del0_id,
            payload: vec![],
        }),
    ));
    let state_cap_del = cbor(&RichState {
        configuration: Auth {
            configuration: cfg.clone(),
            signature: sig,
        },
        recent_messages: MsgsWrap {
            messages: msgs_cap_del,
        },
    });
    let (_, snap_cap_del) = inspect_for_crawler_with_submission(&vk, &state_cap_del, false);
    let snap_cap_del = snap_cap_del.expect("cap-with-delete snapshot");
    assert_eq!(snap_cap_del.messages.len(), cap);
    assert_eq!(snap_cap_del.messages[0], "kept-1");
    assert!(!snap_cap_del.truncated);

    // 6. A 1,050-byte message fits within MAX_MSG_BYTES (not truncated), while
    //    a message > MAX_MSG_BYTES sets `truncated = true`.
    let body_1050 = "y".repeat(1_050);
    let state_1050_msg = cbor(&RichState {
        configuration: Auth {
            configuration: cfg.clone(),
            signature: sig,
        },
        recent_messages: MsgsWrap {
            messages: vec![wrap(
                1,
                b"mid-sig".to_vec(),
                1,
                cbor(&TextMsg { text: &body_1050 }),
            )],
        },
    });
    let (_, snap_1050) = inspect_for_crawler_with_submission(&vk, &state_1050_msg, false);
    assert!(!snap_1050.expect("1050-byte msg snapshot").truncated);

    let body_over_max = "y".repeat(atlas_rooms::eligibility::MAX_MSG_BYTES + 50);
    let state_long_msg = cbor(&RichState {
        configuration: Auth {
            configuration: cfg,
            signature: sig,
        },
        recent_messages: MsgsWrap {
            messages: vec![wrap(
                1,
                b"long-sig".to_vec(),
                1,
                cbor(&TextMsg {
                    text: &body_over_max,
                }),
            )],
        },
    });
    let (_, snap_long) = inspect_for_crawler_with_submission(&vk, &state_long_msg, false);
    let snap_long = snap_long.expect("long-msg snapshot");
    assert!(snap_long.truncated);
}

#[test]
fn inspect_allows_rooms_configured_above_100_messages_such_as_river_lobby() {
    use atlas_rooms::eligibility::inspect_for_crawler_with_submission;

    #[derive(Serialize)]
    struct TextMsg<'a> {
        text: &'a str,
    }
    #[derive(Serialize)]
    struct ReplyMsg<'a> {
        text: &'a str,
        target_author_name: &'a str,
        target_content_preview: &'a str,
    }
    #[derive(Serialize)]
    struct ActionMsg {
        action_type: u32,
        target: i64,
        payload: Vec<u8>,
    }
    #[derive(Serialize)]
    struct EventMsg {
        event_type: u32,
    }
    #[derive(Serialize)]
    struct PubContent {
        content_type: u32,
        data: Vec<u8>,
    }
    #[derive(Serialize)]
    enum ContentWrap {
        Public(PubContent),
    }
    #[derive(Serialize)]
    struct MsgInner {
        author: i64,
        content: ContentWrap,
    }
    #[derive(Serialize)]
    struct AuthMsg {
        message: MsgInner,
        signature: Vec<u8>,
    }
    #[derive(Serialize)]
    struct MsgsWrap {
        messages: Vec<AuthMsg>,
    }
    #[derive(Serialize)]
    struct RichState {
        configuration: Auth,
        recent_messages: MsgsWrap,
    }

    fn cbor<T: Serialize>(v: &T) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::ser::into_writer(v, &mut out).unwrap();
        out
    }

    let sk = SigningKey::from_bytes(&[193u8; 32]);
    let vk = sk.verifying_key();
    let desc_635 = "d".repeat(635);
    let mut room_cfg = cfg(
        4,
        Pm::Public,
        public_text("River Lobby"),
        Some(public_text(&desc_635)),
    );
    room_cfg.max_recent_messages = 200;
    room_cfg.max_room_description = 640;
    room_cfg.public_admission = Some(Policy { listed: true });
    let mut signed = Vec::new();
    ciborium::ser::into_writer(&room_cfg, &mut signed).unwrap();
    let sig = sk.sign(&signed);

    // Mirror River Lobby's live shape: 135 text + 24 reply = 159 visible messages,
    // plus 23 reaction actions and 3 system events = 185 raw entries.
    let mut messages = Vec::new();
    for i in 0..135u32 {
        messages.push(AuthMsg {
            message: MsgInner {
                author: (i % 7) as i64 + 1,
                content: ContentWrap::Public(PubContent {
                    content_type: 1,
                    data: cbor(&TextMsg {
                        text: &format!("lobby-msg-{i}"),
                    }),
                }),
            },
            signature: format!("sig-text-{i}").into_bytes(),
        });
    }
    for i in 0..24u32 {
        messages.push(AuthMsg {
            message: MsgInner {
                author: (i % 5) as i64 + 10,
                content: ContentWrap::Public(PubContent {
                    content_type: 3,
                    data: cbor(&ReplyMsg {
                        text: &format!("lobby-reply-{i}"),
                        target_author_name: "Someone",
                        target_content_preview: "QUOTE_NEVER_READ",
                    }),
                }),
            },
            signature: format!("sig-reply-{i}").into_bytes(),
        });
    }
    for i in 0..23u32 {
        messages.push(AuthMsg {
            message: MsgInner {
                author: 99,
                content: ContentWrap::Public(PubContent {
                    content_type: 2,
                    data: cbor(&ActionMsg {
                        action_type: 3,
                        target: i as i64 + 1,
                        payload: vec![],
                    }),
                }),
            },
            signature: format!("sig-react-{i}").into_bytes(),
        });
    }
    for i in 0..3u32 {
        messages.push(AuthMsg {
            message: MsgInner {
                author: 1,
                content: ContentWrap::Public(PubContent {
                    content_type: 4,
                    data: cbor(&EventMsg { event_type: i }),
                }),
            },
            signature: format!("sig-event-{i}").into_bytes(),
        });
    }

    let state = cbor(&RichState {
        configuration: Auth {
            configuration: room_cfg.clone(),
            signature: sig,
        },
        recent_messages: MsgsWrap { messages },
    });
    let (dec, snap) = inspect_for_crawler_with_submission(&vk, &state, true);
    assert!(matches!(dec, Decision::Eligible(_)));
    let snap = snap.expect("River Lobby snapshot");
    assert!(
        !snap.truncated,
        "room with 159 visible messages (max_recent_messages=200) must not truncate"
    );
    assert_eq!(snap.messages.len(), 159);
    assert_eq!(snap.messages[0], "lobby-msg-0");
    assert_eq!(snap.messages[158], "lobby-reply-23");
    assert!(!snap.text.contains("QUOTE_NEVER_READ"));

    // Also pin the room's full configured capacity (200 visible messages) so
    // lowering MAX_MESSAGES_READ below 200 fails even before Lobby hits 200.
    const {
        assert!(
            atlas_rooms::view::MAX_MESSAGES_READ >= 200,
            "MAX_MESSAGES_READ must cover River Lobby's configured 200-message window"
        );
    }
    let full_msgs: Vec<AuthMsg> = (0..200u32)
        .map(|i| AuthMsg {
            message: MsgInner {
                author: (i as i64) + 10,
                content: ContentWrap::Public(PubContent {
                    content_type: 1,
                    data: cbor(&TextMsg {
                        text: &format!("lobby-full-{i}"),
                    }),
                }),
            },
            signature: format!("sig-full-{i}").into_bytes(),
        })
        .collect();
    let full_state = cbor(&RichState {
        configuration: Auth {
            configuration: room_cfg,
            signature: sig,
        },
        recent_messages: MsgsWrap {
            messages: full_msgs,
        },
    });
    let (dec_full, snap_full) = inspect_for_crawler_with_submission(&vk, &full_state, true);
    assert!(matches!(dec_full, Decision::Eligible(_)));
    let snap_full = snap_full.expect("full 200-message River Lobby snapshot");
    assert!(!snap_full.truncated);
    assert_eq!(snap_full.messages.len(), 200);
    assert_eq!(snap_full.messages[0], "lobby-full-0");
    assert_eq!(snap_full.messages[199], "lobby-full-199");
}

#[test]
fn inspect_marks_incomplete_shapes_truncated_and_handles_redaction_and_edge_cases() {
    use atlas_rooms::eligibility::inspect_for_crawler_with_submission;
    use ciborium::Value;
    let fast_hash = |b: &[u8]| -> i64 {
        b.iter()
            .fold(0i64, |h, &x| h.wrapping_mul(31).wrapping_add(x as i64))
    };
    let cbor = |v: &Value| -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::ser::into_writer(v, &mut out).unwrap();
        out
    };
    let sk = SigningKey::from_bytes(&[91u8; 32]);
    let vk = sk.verifying_key();

    // 0. Description == MAX_DESC_BYTES does NOT truncate; MAX_DESC_BYTES + 1 sets `truncated = true`.
    let make_desc_state = |desc_text: &str| -> Vec<u8> {
        let mut c = cfg(
            1,
            Pm::Public,
            public_text("Edge Room"),
            Some(public_text(desc_text)),
        );
        c.public_admission = Some(Policy { listed: true });
        let mut raw = Vec::new();
        ciborium::ser::into_writer(&c, &mut raw).unwrap();
        let sig = sk.sign(&raw);
        let sig_bytes: Vec<Value> = sig
            .to_bytes()
            .iter()
            .map(|&b| Value::Integer(b.into()))
            .collect();
        let cfg_val: Value = ciborium::de::from_reader(raw.as_slice()).unwrap();
        let auth_cfg = Value::Map(vec![
            (Value::Text("configuration".into()), cfg_val),
            (Value::Text("signature".into()), Value::Array(sig_bytes)),
        ]);
        cbor(&Value::Map(vec![
            (Value::Text("configuration".into()), auth_cfg),
            (
                Value::Text("recent_messages".into()),
                Value::Map(vec![(Value::Text("messages".into()), Value::Array(vec![]))]),
            ),
        ]))
    };
    let max_desc = "d".repeat(atlas_rooms::eligibility::MAX_DESC_BYTES);
    let (_, snap_ok_desc) =
        inspect_for_crawler_with_submission(&vk, &make_desc_state(&max_desc), false);
    assert!(
        !snap_ok_desc.expect("max desc").truncated,
        "description == MAX_DESC_BYTES must not set truncated"
    );
    let long_desc = "d".repeat(atlas_rooms::eligibility::MAX_DESC_BYTES + 1);
    let (_, snap_ld) =
        inspect_for_crawler_with_submission(&vk, &make_desc_state(&long_desc), false);
    assert!(
        snap_ld.expect("long desc").truncated,
        "description > MAX_DESC_BYTES must set truncated"
    );

    // Base signed configuration with short description.
    let mut cfg_short = cfg(
        1,
        Pm::Public,
        public_text("Edge Room"),
        Some(public_text("Short desc")),
    );
    cfg_short.public_admission = Some(Policy { listed: true });
    let mut signed = Vec::new();
    ciborium::ser::into_writer(&cfg_short, &mut signed).unwrap();
    let sig = sk.sign(&signed);
    let sig_bytes: Vec<Value> = sig
        .to_bytes()
        .iter()
        .map(|&b| Value::Integer(b.into()))
        .collect();
    let cfg_val: Value = ciborium::de::from_reader(signed.as_slice()).unwrap();
    let auth_cfg = Value::Map(vec![
        (Value::Text("configuration".into()), cfg_val),
        (Value::Text("signature".into()), Value::Array(sig_bytes)),
    ]);

    let make_state = |recent_messages: Value| -> Vec<u8> {
        cbor(&Value::Map(vec![
            (Value::Text("configuration".into()), auth_cfg.clone()),
            (Value::Text("recent_messages".into()), recent_messages),
        ]))
    };

    // 1. Unrecognized recent_messages shape (not a map with `messages: Array`) -> truncated.
    let bad_shape = make_state(Value::Map(vec![(
        Value::Text("entries_v2".into()),
        Value::Array(vec![]),
    )]));
    let (_, snap_bad) = inspect_for_crawler_with_submission(&vk, &bad_shape, false);
    assert!(
        snap_bad.expect("bad shape").truncated,
        "unrecognized recent_messages shape must fail closed as truncated"
    );

    // 2. Redacting a short invitation secret near MAX_MSG_BYTES (pushing redacted length past
    //    MAX_MSG_BYTES) must NOT spuriously set truncated.
    let mut near_cap = "a".repeat(atlas_rooms::eligibility::MAX_MSG_BYTES - 15);
    near_cap.push_str(" ?invitation=ab");
    assert_eq!(near_cap.len(), atlas_rooms::eligibility::MAX_MSG_BYTES);
    let pub_msg = |author: Option<i64>, sig_val: Value, ct: u32, data: Vec<u8>| -> Value {
        let mut msg_fields = vec![(
            Value::Text("content".into()),
            Value::Map(vec![(
                Value::Text("Public".into()),
                Value::Map(vec![
                    (
                        Value::Text("content_type".into()),
                        Value::Integer(ct.into()),
                    ),
                    (Value::Text("data".into()), Value::Bytes(data)),
                ]),
            )]),
        )];
        if let Some(a) = author {
            msg_fields.push((Value::Text("author".into()), Value::Integer(a.into())));
        }
        Value::Map(vec![
            (Value::Text("message".into()), Value::Map(msg_fields)),
            (Value::Text("signature".into()), sig_val),
        ])
    };
    let text_cbor = |t: &str| {
        cbor(&Value::Map(vec![(
            Value::Text("text".into()),
            Value::Text(t.into()),
        )]))
    };
    let state_redact = make_state(Value::Map(vec![(
        Value::Text("messages".into()),
        Value::Array(vec![pub_msg(
            Some(1),
            Value::Bytes(b"sig-redact".to_vec()),
            1,
            text_cbor(&near_cap),
        )]),
    )]));
    let (_, snap_r) = inspect_for_crawler_with_submission(&vk, &state_redact, false);
    let snap_r = snap_r.expect("redaction snapshot");
    assert!(
        !snap_r.truncated,
        "redaction expansion must not mark <=1000B msg truncated"
    );
    assert!(snap_r.messages[0].contains("[REDACTED]"));

    // 3. Delete-then-edit with Value::Bytes signature: edit after delete is ignored;
    //    authorless message cannot be edited by authorless action; benign EVENT (4)
    //    and REACTION (3) do not trip truncated.
    let target_id = fast_hash(b"bytes-sig-1");
    let anon_id = fast_hash(b"bytes-sig-anon");
    let del_cbor = cbor(&Value::Map(vec![
        (Value::Text("action_type".into()), Value::Integer(2.into())),
        (
            Value::Text("target".into()),
            Value::Integer(target_id.into()),
        ),
    ]));
    let edit_payload = cbor(&Value::Map(vec![(
        Value::Text("new_text".into()),
        Value::Text("resurrected".into()),
    )]));
    let edit_cbor = |tgt: i64| {
        cbor(&Value::Map(vec![
            (Value::Text("action_type".into()), Value::Integer(1.into())),
            (Value::Text("target".into()), Value::Integer(tgt.into())),
            (
                Value::Text("payload".into()),
                Value::Bytes(edit_payload.clone()),
            ),
        ]))
    };
    let react_cbor = cbor(&Value::Map(vec![
        (Value::Text("action_type".into()), Value::Integer(3.into())),
        (Value::Text("target".into()), Value::Integer(anon_id.into())),
    ]));
    let event_cbor = cbor(&Value::Map(vec![(
        Value::Text("event_type".into()),
        Value::Integer(1.into()),
    )]));
    let state_edge = make_state(Value::Map(vec![(
        Value::Text("messages".into()),
        Value::Array(vec![
            pub_msg(
                Some(7),
                Value::Bytes(b"bytes-sig-1".to_vec()),
                1,
                text_cbor("will delete"),
            ),
            pub_msg(
                Some(7),
                Value::Bytes(b"bytes-sig-del".to_vec()),
                2,
                del_cbor,
            ),
            pub_msg(
                Some(7),
                Value::Bytes(b"bytes-sig-edit".to_vec()),
                2,
                edit_cbor(target_id),
            ),
            pub_msg(
                None,
                Value::Bytes(b"bytes-sig-anon".to_vec()),
                1,
                text_cbor("anon msg"),
            ),
            pub_msg(
                None,
                Value::Bytes(b"bytes-sig-anon-edit".to_vec()),
                2,
                edit_cbor(anon_id),
            ),
            pub_msg(
                Some(8),
                Value::Bytes(b"bytes-sig-react".to_vec()),
                2,
                react_cbor,
            ),
            pub_msg(
                Some(8),
                Value::Bytes(b"bytes-sig-event".to_vec()),
                4,
                event_cbor,
            ),
        ]),
    )]));
    let (_, snap_e) = inspect_for_crawler_with_submission(&vk, &state_edge, false);
    let snap_e = snap_e.expect("edge snapshot");
    assert!(
        !snap_e.truncated,
        "known benign event/reaction must not set truncated"
    );
    assert_eq!(snap_e.messages, vec!["anon msg"]);
    assert_eq!(snap_e.message_authors, vec![None]);

    // 4. Unknown content_type (e.g. 99) -> fails closed as truncated.
    let state_unknown_ct = make_state(Value::Map(vec![(
        Value::Text("messages".into()),
        Value::Array(vec![pub_msg(
            Some(1),
            Value::Bytes(b"sig-unk".to_vec()),
            99,
            text_cbor("future content"),
        )]),
    )]));
    let (_, snap_u) = inspect_for_crawler_with_submission(&vk, &state_unknown_ct, false);
    assert!(
        snap_u.expect("unknown ct").truncated,
        "unknown content_type must fail closed as truncated"
    );
}

#[test]
fn public_messages_two_pass_fail_closed_edge_cases_and_long_secret_redaction() {
    use ciborium::Value;
    let sk = key();
    let vk = sk.verifying_key();
    let cbor = |v: &Value| {
        let mut out = Vec::new();
        ciborium::ser::into_writer(v, &mut out).unwrap();
        out
    };
    let fast_hash = |sig: &[u8]| -> i64 {
        let mut hash: i64 = 0;
        for &byte in sig {
            hash = hash.wrapping_mul(31).wrapping_add(byte as i64);
        }
        hash
    };
    let mut cfg_short = cfg(1, Pm::Public, public_text("Edge Room"), None);
    cfg_short.public_admission = Some(Policy { listed: true });
    let mut signed = Vec::new();
    ciborium::ser::into_writer(&cfg_short, &mut signed).unwrap();
    let sig = sk.sign(&signed);
    let sig_bytes: Vec<Value> = sig
        .to_bytes()
        .iter()
        .map(|&b| Value::Integer(b.into()))
        .collect();
    let cfg_val: Value = ciborium::de::from_reader(signed.as_slice()).unwrap();
    let auth_cfg = Value::Map(vec![
        (Value::Text("configuration".into()), cfg_val),
        (Value::Text("signature".into()), Value::Array(sig_bytes)),
    ]);
    let make_state_with_rm = |rm_opt: Option<Value>| {
        let mut fields = vec![(Value::Text("configuration".into()), auth_cfg.clone())];
        if let Some(rm) = rm_opt {
            fields.push((Value::Text("recent_messages".into()), rm));
        }
        cbor(&Value::Map(fields))
    };
    let pub_msg = |author: Option<i64>, sig_val: Value, ct: u32, data: Vec<u8>| -> Value {
        let mut msg_fields = vec![(
            Value::Text("content".into()),
            Value::Map(vec![(
                Value::Text("Public".into()),
                Value::Map(vec![
                    (
                        Value::Text("content_type".into()),
                        Value::Integer(ct.into()),
                    ),
                    (Value::Text("data".into()), Value::Bytes(data)),
                ]),
            )]),
        )];
        if let Some(a) = author {
            msg_fields.push((Value::Text("author".into()), Value::Integer(a.into())));
        }
        Value::Map(vec![
            (Value::Text("message".into()), Value::Map(msg_fields)),
            (Value::Text("signature".into()), sig_val),
        ])
    };
    let text_cbor = |t: &str| {
        cbor(&Value::Map(vec![(
            Value::Text("text".into()),
            Value::Text(t.into()),
        )]))
    };

    // 1. recent_messages absent or Null -> truncated == false, empty messages.
    for rm in [None, Some(Value::Null)] {
        let (_, snap) = inspect_for_crawler_with_submission(&vk, &make_state_with_rm(rm), false);
        let snap = snap.expect("absent/null recent_messages");
        assert!(!snap.truncated);
        assert!(snap.messages.is_empty());
    }

    // 2. Private content inside recent_messages -> truncated == true.
    let priv_msg = Value::Map(vec![
        (
            Value::Text("message".into()),
            Value::Map(vec![(
                Value::Text("content".into()),
                Value::Map(vec![(
                    Value::Text("Private".into()),
                    Value::Map(vec![(
                        Value::Text("ciphertext".into()),
                        Value::Bytes(vec![1]),
                    )]),
                )]),
            )]),
        ),
        (
            Value::Text("signature".into()),
            Value::Bytes(b"priv-sig".to_vec()),
        ),
    ]);
    let (_, snap_priv) = inspect_for_crawler_with_submission(
        &vk,
        &make_state_with_rm(Some(Value::Map(vec![(
            Value::Text("messages".into()),
            Value::Array(vec![priv_msg]),
        )]))),
        false,
    );
    assert!(snap_priv.unwrap().truncated);

    // 3. Malformed ACTION_TYPE_EDIT payload, missing target, unknown action_type -> truncated == true.
    let bad_edit = cbor(&Value::Map(vec![
        (Value::Text("action_type".into()), Value::Integer(1.into())),
        (Value::Text("target".into()), Value::Integer(1.into())),
        (
            Value::Text("payload".into()),
            Value::Bytes(b"not-cbor".to_vec()),
        ),
    ]));
    let missing_target = cbor(&Value::Map(vec![(
        Value::Text("action_type".into()),
        Value::Integer(2.into()),
    )]));
    let unknown_action = cbor(&Value::Map(vec![(
        Value::Text("action_type".into()),
        Value::Integer(99.into()),
    )]));
    for (label, bytes) in [
        ("bad_edit", bad_edit),
        ("missing_target", missing_target),
        ("unknown_action", unknown_action),
    ] {
        let (_, snap) = inspect_for_crawler_with_submission(
            &vk,
            &make_state_with_rm(Some(Value::Map(vec![(
                Value::Text("messages".into()),
                Value::Array(vec![pub_msg(
                    Some(1),
                    Value::Bytes(label.as_bytes().to_vec()),
                    2,
                    bytes,
                )]),
            )]))),
            false,
        );
        assert!(snap.unwrap().truncated, "{label} must set truncated=true");
    }

    // 4. ACTION_TYPE_REMOVE_REACTION (4) does NOT set truncated == true.
    let rem_react = cbor(&Value::Map(vec![
        (Value::Text("action_type".into()), Value::Integer(4.into())),
        (Value::Text("target".into()), Value::Integer(123.into())),
    ]));
    let (_, snap_rr) = inspect_for_crawler_with_submission(
        &vk,
        &make_state_with_rm(Some(Value::Map(vec![(
            Value::Text("messages".into()),
            Value::Array(vec![pub_msg(
                Some(1),
                Value::Bytes(b"rr-sig".to_vec()),
                2,
                rem_react,
            )]),
        )]))),
        false,
    );
    assert!(!snap_rr.unwrap().truncated);

    // 5. Same-author edit and delete on CONTENT_TYPE_REPLY (3) without leaking target_content_preview.
    let reply_sig = b"reply-sig".to_vec();
    let reply_id = fast_hash(&reply_sig);
    let reply_cbor = cbor(&Value::Map(vec![
        (Value::Text("text".into()), Value::Text("reply body".into())),
        (
            Value::Text("target_message_id".into()),
            Value::Integer(999.into()),
        ),
        (
            Value::Text("target_content_preview".into()),
            Value::Text("SHOULD_NOT_LEAK_PREVIEW".into()),
        ),
    ]));
    let edit_reply = cbor(&Value::Map(vec![
        (Value::Text("action_type".into()), Value::Integer(1.into())),
        (
            Value::Text("target".into()),
            Value::Integer(reply_id.into()),
        ),
        (
            Value::Text("payload".into()),
            Value::Bytes(cbor(&Value::Map(vec![(
                Value::Text("new_text".into()),
                Value::Text("edited reply".into()),
            )]))),
        ),
    ]));
    let (_, snap_rep) = inspect_for_crawler_with_submission(
        &vk,
        &make_state_with_rm(Some(Value::Map(vec![(
            Value::Text("messages".into()),
            Value::Array(vec![
                pub_msg(
                    Some(5),
                    Value::Bytes(reply_sig.clone()),
                    3,
                    reply_cbor.clone(),
                ),
                pub_msg(Some(5), Value::Bytes(b"ed-rep".to_vec()), 2, edit_reply),
            ]),
        )]))),
        false,
    );
    let snap_rep = snap_rep.unwrap();
    assert!(!snap_rep.truncated);
    assert_eq!(snap_rep.messages, vec!["edited reply"]);
    assert!(!snap_rep.text.contains("SHOULD_NOT_LEAK_PREVIEW"));

    let del_reply = cbor(&Value::Map(vec![
        (Value::Text("action_type".into()), Value::Integer(2.into())),
        (
            Value::Text("target".into()),
            Value::Integer(reply_id.into()),
        ),
    ]));
    let (_, snap_del_rep) = inspect_for_crawler_with_submission(
        &vk,
        &make_state_with_rm(Some(Value::Map(vec![(
            Value::Text("messages".into()),
            Value::Array(vec![
                pub_msg(Some(5), Value::Bytes(reply_sig), 3, reply_cbor),
                pub_msg(Some(5), Value::Bytes(b"del-rep".to_vec()), 2, del_reply),
            ]),
        )]))),
        false,
    );
    assert!(snap_del_rep.unwrap().messages.is_empty());

    // 6. Invitation secret inside a >MAX_MSG_BYTES message: redacted AND truncated == true.
    let long_secret = format!(
        "join ?invitation=TOP_SECRET_INVITE_999 {}",
        "x".repeat(atlas_rooms::eligibility::MAX_MSG_BYTES + 50)
    );
    let (_, snap_long_sec) = inspect_for_crawler_with_submission(
        &vk,
        &make_state_with_rm(Some(Value::Map(vec![(
            Value::Text("messages".into()),
            Value::Array(vec![pub_msg(
                Some(1),
                Value::Bytes(b"long-sec".to_vec()),
                1,
                text_cbor(&long_secret),
            )]),
        )]))),
        false,
    );
    let snap_long_sec = snap_long_sec.unwrap();
    assert!(snap_long_sec.truncated);
    assert!(!snap_long_sec.text.contains("TOP_SECRET_INVITE_999"));
    assert!(snap_long_sec.text.contains("[REDACTED]"));
}

#[test]
fn inspect_windows_newest_messages_within_byte_budget_without_false_truncation() {
    use atlas_rooms::eligibility::{
        inspect_for_crawler_with_submission, MAX_DESC_BYTES, MAX_MSG_BYTES, MAX_SNAPSHOT_MSG_BYTES,
    };
    use ciborium::Value;

    const {
        assert!(MAX_DESC_BYTES >= 2_500);
        assert!(MAX_MSG_BYTES >= 8_000);
        assert!(MAX_SNAPSHOT_MSG_BYTES >= MAX_MSG_BYTES + 3);
    }

    let cbor = |v: &Value| -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::ser::into_writer(v, &mut out).unwrap();
        out
    };
    let sk = SigningKey::from_bytes(&[97u8; 32]);
    let vk = sk.verifying_key();

    let make_auth_cfg = |desc: &str| -> Value {
        let mut c = cfg(
            1,
            Pm::Public,
            public_text("Off Topic Regression"),
            Some(public_text(desc)),
        );
        c.public_admission = Some(Policy { listed: true });
        let mut signed = Vec::new();
        ciborium::ser::into_writer(&c, &mut signed).unwrap();
        let sig = sk.sign(&signed);
        let sig_bytes: Vec<Value> = sig
            .to_bytes()
            .iter()
            .map(|&b| Value::Integer(b.into()))
            .collect();
        let cfg_val: Value = ciborium::de::from_reader(signed.as_slice()).unwrap();
        Value::Map(vec![
            (Value::Text("configuration".into()), cfg_val),
            (Value::Text("signature".into()), Value::Array(sig_bytes)),
        ])
    };
    let pub_msg = |author: i64, sig: &[u8], text: &str| -> Value {
        let data = cbor(&Value::Map(vec![(
            Value::Text("text".into()),
            Value::Text(text.into()),
        )]));
        Value::Map(vec![
            (
                Value::Text("message".into()),
                Value::Map(vec![
                    (
                        Value::Text("content".into()),
                        Value::Map(vec![(
                            Value::Text("Public".into()),
                            Value::Map(vec![
                                (Value::Text("content_type".into()), Value::Integer(1.into())),
                                (Value::Text("data".into()), Value::Bytes(data)),
                            ]),
                        )]),
                    ),
                    (Value::Text("author".into()), Value::Integer(author.into())),
                ]),
            ),
            (Value::Text("signature".into()), Value::Bytes(sig.to_vec())),
        ])
    };
    let make_state = |auth_cfg: &Value, msgs: Vec<Value>| -> Vec<u8> {
        cbor(&Value::Map(vec![
            (Value::Text("configuration".into()), auth_cfg.clone()),
            (
                Value::Text("recent_messages".into()),
                Value::Map(vec![(Value::Text("messages".into()), Value::Array(msgs))]),
            ),
        ]))
    };

    let auth_cfg = make_auth_cfg("Long active chat room");

    // 1. Over MAX_MESSAGES_READ (1,005 short messages): keeps newest 1,000, truncated == false.
    let cap = atlas_rooms::view::MAX_MESSAGES_READ;
    let msgs_over: Vec<Value> = (0..(cap + 5))
        .map(|i| pub_msg(i as i64, format!("s-{i}").as_bytes(), &format!("m-{i}")))
        .collect();
    let (_, snap_over) =
        inspect_for_crawler_with_submission(&vk, &make_state(&auth_cfg, msgs_over), false);
    let snap_over = snap_over.expect("over-cap snapshot");
    assert!(
        !snap_over.truncated,
        "exceeding MAX_MESSAGES_READ with valid history must inspect newest window without setting truncated"
    );
    assert_eq!(snap_over.messages.len(), cap);
    assert_eq!(snap_over.messages[0], "m-5");
    assert_eq!(snap_over.messages[cap - 1], format!("m-{}", cap + 4));
    assert_eq!(snap_over.message_authors[0], Some(5));
    assert_eq!(snap_over.message_authors[cap - 1], Some((cap + 4) as i64));

    // 2. Active room exceeding MAX_SNAPSHOT_MSG_BYTES (like live Off Topic ~90 KB):
    //    selects the contiguous newest suffix fitting within MAX_SNAPSHOT_MSG_BYTES, truncated == false.
    let msgs_big: Vec<Value> = (0..1_000usize)
        .map(|i| {
            let body = format!("msg-{i:04}-{}", "a".repeat(87)); // 96 bytes + 3 = 99 bytes each
            pub_msg(i as i64, format!("b-{i}").as_bytes(), &body)
        })
        .collect();
    let (_, snap_big) =
        inspect_for_crawler_with_submission(&vk, &make_state(&auth_cfg, msgs_big), false);
    let snap_big = snap_big.expect("byte-capped snapshot");
    assert!(!snap_big.truncated);
    let expected_kept = MAX_SNAPSHOT_MSG_BYTES / (96 + 3); // 32,768 / 99 = 330
    assert_eq!(snap_big.messages.len(), expected_kept);
    assert_eq!(snap_big.message_authors.len(), expected_kept);
    assert!(snap_big.messages[0].starts_with(&format!("msg-{:04}-", 1_000 - expected_kept)));
    assert!(snap_big.messages[expected_kept - 1].starts_with("msg-0999-"));
    assert_eq!(
        snap_big.message_authors[0],
        Some((1_000 - expected_kept) as i64)
    );
    assert_eq!(snap_big.message_authors[expected_kept - 1], Some(999));
    let total_cost: usize = snap_big.messages.iter().map(|m| m.len() + 3).sum();
    assert!(total_cost <= MAX_SNAPSHOT_MSG_BYTES);
    // `text` renders messages newest-first.
    let pos_newest = snap_big.text.find("msg-0999-").expect("newest in text");
    let pos_oldest = snap_big
        .text
        .find(&format!("msg-{:04}-", 1_000 - expected_kept))
        .expect("oldest kept in text");
    assert!(pos_newest < pos_oldest);
    assert!(!snap_big
        .text
        .contains(&format!("msg-{:04}-", 1_000 - expected_kept - 1)));

    // 3. Exact byte-budget boundary: two messages totaling exactly MAX_SNAPSHOT_MSG_BYTES both fit;
    //    adding 1 byte drops the older message without setting `truncated`.
    let half_fit = "e".repeat((MAX_SNAPSHOT_MSG_BYTES / 2) - 3); // cost = 16,384 each -> sum = 32,768
    let (_, snap_exact) = inspect_for_crawler_with_submission(
        &vk,
        &make_state(
            &auth_cfg,
            vec![
                pub_msg(1, b"ex1", &half_fit),
                pub_msg(2, b"ex2", "   \n\t  "), // whitespace-only skipped without breaking window
                pub_msg(3, b"ex3", &half_fit),
            ],
        ),
        false,
    );
    let snap_exact = snap_exact.expect("exact budget");
    assert!(!snap_exact.truncated);
    assert_eq!(snap_exact.messages.len(), 2);
    assert_eq!(snap_exact.message_authors, vec![Some(1), Some(3)]);

    let half_plus_one = "e".repeat((MAX_SNAPSHOT_MSG_BYTES / 2) - 2); // cost = 16,385 -> sum = 32,769
    let (_, snap_one_over) = inspect_for_crawler_with_submission(
        &vk,
        &make_state(
            &auth_cfg,
            vec![
                pub_msg(1, b"eo1", &half_fit),
                pub_msg(2, b"eo2", &half_plus_one),
            ],
        ),
        false,
    );
    let snap_one_over = snap_one_over.expect("one byte over budget");
    assert!(!snap_one_over.truncated);
    assert_eq!(snap_one_over.messages.len(), 1);
    assert_eq!(snap_one_over.message_authors, vec![Some(2)]);

    // 4. Window stops contiguously when the next older message does not fit (never skips over it
    //    to pull in an even older shorter message).
    let filler = "f".repeat(16_370); // cost 16,373 -> two cost 32,746 (22 bytes left)
    let msgs_gap = vec![
        pub_msg(1, b"g1", "tiny"),           // cost 7 (would fit if skipped!)
        pub_msg(2, b"g2", &"m".repeat(100)), // cost 103 (does not fit in remaining 22 bytes)
        pub_msg(3, b"g3", &filler),
        pub_msg(4, b"g4", &filler),
    ];
    let (_, snap_gap) =
        inspect_for_crawler_with_submission(&vk, &make_state(&auth_cfg, msgs_gap), false);
    let snap_gap = snap_gap.expect("contiguous window");
    assert!(!snap_gap.truncated);
    assert_eq!(snap_gap.messages.len(), 2);
    assert_eq!(snap_gap.message_authors, vec![Some(3), Some(4)]);
    assert!(!snap_gap.text.contains("tiny"));

    // 5. An oversized (>MAX_MSG_BYTES) OLD message outside MAX_SNAPSHOT_MSG_BYTES does NOT set
    //    `truncated = true`, while an oversized kept message DOES.
    let huge = "h".repeat(MAX_MSG_BYTES + 500);
    let msgs_old_huge = vec![
        pub_msg(1, b"oh1", &huge),
        pub_msg(2, b"oh2", &filler),
        pub_msg(3, b"oh3", &filler),
    ];
    let (_, snap_old_huge) =
        inspect_for_crawler_with_submission(&vk, &make_state(&auth_cfg, msgs_old_huge), false);
    let snap_old_huge = snap_old_huge.expect("old huge excluded");
    assert!(
        !snap_old_huge.truncated,
        "oversized old message outside snapshot byte window must not set truncated"
    );
    assert_eq!(snap_old_huge.messages.len(), 2);

    let msgs_new_huge = vec![pub_msg(1, b"nh1", "ok"), pub_msg(2, b"nh2", &huge)];
    let (_, snap_new_huge) =
        inspect_for_crawler_with_submission(&vk, &make_state(&auth_cfg, msgs_new_huge), false);
    let snap_new_huge = snap_new_huge.expect("new huge kept");
    assert!(
        snap_new_huge.truncated,
        "oversized kept message (>MAX_MSG_BYTES) must set truncated"
    );
    assert_eq!(snap_new_huge.messages.len(), 2);

    // 6. Raised limits: 2,500-byte description and 4,000-byte message do NOT truncate;
    //    MAX_DESC_BYTES + 1 description DOES truncate.
    let auth_cfg_2500 = make_auth_cfg(&"d".repeat(2_500));
    let (_, snap_2500) = inspect_for_crawler_with_submission(
        &vk,
        &make_state(&auth_cfg_2500, vec![pub_msg(1, b"m4k", &"x".repeat(4_000))]),
        false,
    );
    let snap_2500 = snap_2500.expect("2500 desc + 4000 msg");
    assert!(!snap_2500.truncated);

    let auth_cfg_over = make_auth_cfg(&"d".repeat(MAX_DESC_BYTES + 1));
    let (_, snap_over_desc) =
        inspect_for_crawler_with_submission(&vk, &make_state(&auth_cfg_over, vec![]), false);
    assert!(snap_over_desc.expect("over-max desc").truncated);

    // 7. Unreadable/private entry in a >MAX_MESSAGES_READ room STILL fails closed (truncated == true).
    let mut msgs_with_bad: Vec<Value> = vec![Value::Map(vec![(
        Value::Text("malformed_entry".into()),
        Value::Integer(1.into()),
    )])];
    for i in 0..(cap + 5) {
        msgs_with_bad.push(pub_msg(
            i as i64,
            format!("sb-{i}").as_bytes(),
            &format!("ok-{i}"),
        ));
    }
    let (_, snap_bad_over) =
        inspect_for_crawler_with_submission(&vk, &make_state(&auth_cfg, msgs_with_bad), false);
    let snap_bad_over = snap_bad_over.expect("bad entry over cap");
    assert!(
        snap_bad_over.truncated,
        "unreadable entry in recent_messages must still fail closed even when >MAX_MESSAGES_READ"
    );

    // 8. Budget accounting uses the post-redaction length (`clean.len() + 3`):
    //    when `[REDACTED]` expands a short `invitation=x` secret, the expanded
    //    length is charged against MAX_SNAPSHOT_MSG_BYTES.
    //    "invitation=x" (12 bytes) redacts to "invitation=[REDACTED]" (21 bytes, +9 bytes).
    let newest_raw = "invitation=x";
    let newest_redacted = "invitation=[REDACTED]";
    let newest_cost = newest_redacted.len() + 3;
    let older_exact_len = MAX_SNAPSHOT_MSG_BYTES - newest_cost - 3;
    // Older message is split into two halves if needed so each stays <= MAX_MSG_BYTES.
    let half_a = older_exact_len / 2;
    let half_b = older_exact_len - half_a - 3;
    assert!(half_a <= MAX_MSG_BYTES && half_b <= MAX_MSG_BYTES);
    let (_, snap_redact_fit) = inspect_for_crawler_with_submission(
        &vk,
        &make_state(
            &auth_cfg,
            vec![
                pub_msg(1, b"rf1", &"a".repeat(half_a)),
                pub_msg(2, b"rf2", &"b".repeat(half_b)),
                pub_msg(3, b"rf3", newest_raw),
            ],
        ),
        false,
    );
    let snap_redact_fit = snap_redact_fit.expect("redacted exact fit");
    assert!(!snap_redact_fit.truncated);
    assert_eq!(snap_redact_fit.messages.len(), 3);
    assert_eq!(snap_redact_fit.messages[2], newest_redacted);

    // Adding 1 byte to the oldest message exceeds MAX_SNAPSHOT_MSG_BYTES only
    // because `newest_raw` expanded under redaction (raw total is 8 bytes under
    // the cap), so the oldest message is excluded.
    let (_, snap_redact_over) = inspect_for_crawler_with_submission(
        &vk,
        &make_state(
            &auth_cfg,
            vec![
                pub_msg(1, b"ro1", &"a".repeat(half_a + 1)),
                pub_msg(2, b"ro2", &"b".repeat(half_b)),
                pub_msg(3, b"ro3", newest_raw),
            ],
        ),
        false,
    );
    let snap_redact_over = snap_redact_over.expect("redacted 1 byte over");
    assert!(!snap_redact_over.truncated);
    assert_eq!(snap_redact_over.messages.len(), 2);
    assert_eq!(snap_redact_over.messages[1], newest_redacted);
}
