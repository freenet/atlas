//! Measuring how active a room is, and when that is published.

use atlas_activity::{Activity, EXT_ACTIVITY};
use atlas_common::{IndexEntry, RecordBody, MAX_EXT_KEYS, MAX_EXT_TOTAL_BYTES};
use atlas_rooms::eligibility::RoomDescriptor;
use atlas_rooms::entry::{mark_unreachable, new_entry, next_entry, stored_activity};
use atlas_rooms::view::{measure_activity, MAX_MESSAGES_READ};
use ciborium::{cbor, Value};
use ed25519_dalek::SigningKey;

const NOW: u64 = 1_800_000_000;
const HOUR: u64 = 3600;
const DAY: u64 = 24 * HOUR;

fn bytes(v: &Value) -> Vec<u8> {
    let mut b = Vec::new();
    ciborium::ser::into_writer(v, &mut b).unwrap();
    b
}

fn message(author: i64, sent_at: u64, kind: u32, body: Value) -> Value {
    // Unique per author and time, so that it can be the target of an action.
    let signature: Vec<Value> = [author as u8, (sent_at % 251) as u8]
        .iter()
        .map(|b| Value::from(*b))
        .collect();
    cbor!({
        "message" => {
            "room_owner" => 42,
            "author" => author,
            "time" => { "secs_since_epoch" => sent_at, "nanos_since_epoch" => 5 },
            "content" => { "Public" => {
                "content_type" => kind,
                "content_version" => 1,
                "data" => Value::Bytes(bytes(&body)),
            } },
        },
        "signature" => Value::Array(signature),
    })
    .unwrap()
}

fn text(author: i64, ago: u64) -> Value {
    message(author, NOW - ago, 1, cbor!({ "text" => "hi" }).unwrap())
}

fn state(messages: Vec<Value>) -> Vec<u8> {
    bytes(&cbor!({ "recent_messages" => { "messages" => messages } }).unwrap())
}

fn label(messages: Vec<Value>) -> Option<String> {
    measure_activity(&state(messages), NOW)?.label(NOW)
}

#[test]
fn counts_each_person_who_posted_this_week_once() {
    let m = vec![
        text(1, 9 * DAY),
        text(2, 8 * DAY),
        text(3, 6 * DAY),
        text(4, 2 * DAY),
        text(4, DAY + HOUR),
        text(5, DAY + HOUR),
    ];
    // 3, 4 and 5: reaches the band of 2, not 5.
    assert_eq!(label(m).as_deref(), Some("Active this week · 2+ people"));
}

#[test]
fn joins_reactions_and_deleted_messages_are_not_activity() {
    let join = message(7, NOW - 60, 4, cbor!({ "event_type" => 1 }).unwrap());
    let react = cbor!({ "action_type" => 3, "target" => 1, "payload" => [] }).unwrap();
    let gone = text(9, 120);
    // River's id of a message: a hash of its signature.
    let id = 9 * 31 + ((NOW - 120) % 251) as i64;
    let delete = cbor!({ "action_type" => 2, "target" => id, "payload" => [] }).unwrap();
    let quiet = vec![
        text(1, 10 * DAY),
        join,
        message(8, NOW - 60, 2, react),
        gone,
    ];
    assert_eq!(label(quiet.clone()).as_deref(), Some("Active today"));
    let mut deleted = quiet;
    deleted.push(message(9, NOW - 60, 2, delete));
    assert_eq!(label(deleted).as_deref(), Some("Quiet this week"));
}

#[test]
fn a_message_from_the_future_is_ignored() {
    let ahead = message(2, NOW + HOUR, 1, cbor!({ "text" => "hi" }).unwrap());
    assert_eq!(
        label(vec![text(1, 10 * DAY), ahead]).as_deref(),
        Some("Quiet this week")
    );
}

#[test]
fn a_long_history_is_counted_whole() {
    let mut m: Vec<Value> = (1..=10).map(|a| text(a, 2 * HOUR)).collect();
    m.extend((0..MAX_MESSAGES_READ).map(|_| text(99, HOUR)));
    assert_eq!(
        label(m).as_deref(),
        Some("Active today · 10+ people this week")
    );
}

#[test]
fn messages_that_cannot_be_read_never_make_a_room_look_quiet() {
    let unknown = message(3, NOW - 60, 77, cbor!({ "text" => "hi" }).unwrap());
    assert_eq!(label(vec![text(1, 10 * DAY), unknown.clone()]), None);
    assert_eq!(
        label(vec![text(1, HOUR), unknown]).as_deref(),
        Some("Active today")
    );
    assert_eq!(measure_activity(b"junk", NOW), None);
    // An empty room was read, and has nothing in it.
    assert_eq!(label(vec![]).as_deref(), Some("No recent messages"));
}

fn desc(activity: Option<Activity>) -> RoomDescriptor {
    RoomDescriptor {
        owner: SigningKey::from_bytes(&[5; 32]).verifying_key().to_bytes(),
        configuration_version: u32::MAX,
        name: "Room".into(),
        activity,
    }
}

fn busy(at: u64, people: u32) -> Option<Activity> {
    Some(Activity::new(at, Some(at), people))
}

fn entry(activity: Option<Activity>) -> IndexEntry {
    new_entry(&desc(activity), None, vec![], false, None, None, NOW).unwrap()
}

fn next(e: &IndexEntry, d: RoomDescriptor, now: u64) -> Option<IndexEntry> {
    next_entry(e, &d, None, now).unwrap()
}

#[test]
fn a_new_entry_says_how_active_the_room_is_and_is_valid() {
    let e = entry(busy(NOW, 100));
    assert_eq!(stored_activity(&e), busy(NOW, 100));
    RecordBody::Live(e).check_structure().unwrap();
}

#[test]
fn an_entry_without_activity_gets_it_at_the_next_reading() {
    let e = next(&entry(None), desc(busy(NOW + 1, 5)), NOW + 1).expect("published");
    assert_eq!(e.version, 2);
    assert_eq!(stored_activity(&e), busy(NOW + 1, 5));
}

#[test]
fn hourly_readings_publish_at_most_daily() {
    let mut e = entry(busy(NOW, 5));
    for hour in 1..=7 * 24 {
        let now = NOW + hour * HOUR;
        // The number of people crosses a band on every reading.
        let d = desc(busy(now, if hour % 2 == 0 { 5 } else { 50 }));
        e = next(&e, d, now).unwrap_or(e);
    }
    assert!((5..=8).contains(&e.version), "version {}", e.version);
}

#[test]
fn any_other_change_carries_the_new_reading_with_it() {
    let renamed = RoomDescriptor {
        name: "Renamed".into(),
        ..desc(busy(NOW + HOUR, 50))
    };
    let e = next(&entry(busy(NOW, 5)), renamed, NOW + HOUR).expect("published");
    assert_eq!(stored_activity(&e), busy(NOW + HOUR, 50));
}

#[test]
fn a_reading_that_shows_nothing_keeps_the_last_one_to_expire() {
    let old = entry(busy(NOW, 5));
    assert!(next(&old, desc(None), NOW + 3 * DAY).is_none());
}

#[test]
fn an_unreachable_room_keeps_its_reading_but_search_does_not_report_it() {
    use atlas_rooms::search::{search, RoomFilter};
    let old = entry(busy(NOW, 5));
    let down = mark_unreachable(&old, NOW + 2 * DAY).unwrap().unwrap();
    for (e, want) in [(old, busy(NOW, 5)), (down, None)] {
        let mut idx = atlas_common::IndexState::default();
        let sk = SigningKey::from_bytes(&[4; 32]);
        let body = RecordBody::Live(e.clone());
        idx.records.insert(
            e.subject_id.clone(),
            atlas_common::SignedRecord {
                sig: atlas_common::sign(&body, &sk),
                by: sk.verifying_key(),
                body,
            },
        );
        let f = RoomFilter {
            safe_search: false,
            ..RoomFilter::default()
        };
        assert_eq!(search(&idx, &f)[0].activity, want);
    }
}

#[test]
fn an_old_reading_gives_way_when_another_key_grows() {
    let sized = |cv, activity| RoomDescriptor {
        configuration_version: cv,
        ..desc(activity)
    };
    // Exactly at the limit with a one-digit configuration version.
    let used: usize = 3 + 3 + 3 + 2 + busy(NOW, 5).unwrap().encode().len();
    let extra = [("k".to_string(), "x".repeat(MAX_EXT_TOTAL_BYTES - used - 1))].into();
    let d = sized(9, busy(NOW, 5));
    let e = new_entry(&d, None, vec![], false, None, Some(extra), NOW).unwrap();
    assert!(stored_activity(&e).is_some());
    for activity in [None, busy(NOW + 1, 5)] {
        let e = next(&e, sized(10, activity), NOW + 1).expect("published");
        assert_eq!(stored_activity(&e), None);
        RecordBody::Live(e).check_structure().unwrap();
    }
}

#[test]
fn activity_is_left_out_when_other_keys_fill_the_budget() {
    let full = (0..MAX_EXT_KEYS - 3)
        .map(|i| (format!("k{i}"), String::new()))
        .collect();
    let e = new_entry(
        &desc(busy(NOW, 5)),
        None,
        vec![],
        false,
        None,
        Some(full),
        NOW,
    )
    .unwrap();
    assert!(!e.ext.as_ref().unwrap().contains_key(EXT_ACTIVITY));
    RecordBody::Live(e.clone()).check_structure().unwrap();
    // And it is not published again and again for lack of it.
    assert!(next(&e, desc(busy(NOW + DAY, 5)), NOW + DAY).is_none());
}
