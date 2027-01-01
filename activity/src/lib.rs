//! How active a public room is: what Atlas publishes about it, and the words a
//! client shows for it.
//!
//! River's Discover Rooms mirrors the reading half (`discover/src/activity.rs`
//! in freenet/river). Keep the two in step, so that one room reads the same in
//! both.
//!
//! # What the numbers are worth
//!
//! - People are LOWER bounds: a room keeps only its most recent messages.
//! - Message times come from the sender's clock. Times in the future are ignored
//!   when measuring, but a past time can be made up.
//! - Identities are free, so anyone can make a room look busy. Use this to order
//!   and describe rooms, never to vouch for one.

/// The `IndexEntry::ext` key. Its value is [`Activity::encode`]'s.
pub const EXT_ACTIVITY: &str = "ac";

const HOUR: u64 = 3600;
const DAY: u64 = 24 * HOUR;
/// The period that [`Activity::people`] covers.
pub const WEEK: u64 = 7 * DAY;
const MONTH: u64 = 30 * DAY;

/// A measurement older than this is not shown.
pub const SHOWN_FOR_SECS: u64 = 2 * DAY;
/// A changed label is published at most this often per room.
pub const CHANGED_AFTER_SECS: u64 = DAY;
/// An unchanged one is published again at this age, well before it would stop
/// being shown.
pub const RENEW_AFTER_SECS: u64 = 36 * HOUR;

/// People who posted are published as the highest of these that was reached.
const BANDS: [u32; 7] = [1, 2, 5, 10, 20, 50, 100];

fn band(people: u32) -> u32 {
    BANDS.into_iter().rfind(|b| *b <= people).unwrap_or(0)
}

/// One reading of a room.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Activity {
    /// When the room was read, in Unix seconds.
    measured_at: u64,
    /// When the newest message kept by the room was sent, if it has one.
    last_message_at: Option<u64>,
    /// At least this many people posted in the week before `measured_at`.
    people: u32,
}

/// How recent the newest message is. Ordered from least to most active.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Level {
    Dormant,
    Quiet,
    Week,
    Today,
}

impl Activity {
    pub fn new(measured_at: u64, last_message_at: Option<u64>, people: u32) -> Self {
        Self {
            measured_at,
            last_message_at,
            people: band(people),
        }
    }

    /// `<measured at>.<newest message, or 0>.<people>`, at most 26 bytes until
    /// the year 2286.
    pub fn encode(&self) -> String {
        format!(
            "{}.{}.{}",
            self.measured_at,
            self.last_message_at.unwrap_or(0),
            self.people
        )
    }

    /// `None` for anything that [`Self::encode`] did not write, except that
    /// further `.` fields, which a later version may add, are ignored.
    pub fn decode(s: &str) -> Option<Self> {
        let mut parts = s.split('.');
        let mut next = || parts.next()?.parse::<u64>().ok();
        let (measured_at, last, people) = (next()?, next()?, next()?);
        if last > measured_at {
            return None;
        }
        Some(Self::new(
            measured_at,
            (last > 0).then_some(last),
            u32::try_from(people).ok()?,
        ))
    }

    fn level(&self, now: u64) -> Option<Level> {
        if now.saturating_sub(self.measured_at) > SHOWN_FOR_SECS {
            return None;
        }
        // A reader whose clock is behind sees the room as it was when measured.
        let now = now.max(self.measured_at);
        Some(match self.last_message_at.map(|at| now - at) {
            Some(ago) if ago <= DAY => Level::Today,
            Some(ago) if ago <= WEEK => Level::Week,
            Some(ago) if ago <= MONTH => Level::Quiet,
            _ => Level::Dormant,
        })
    }

    /// What a card says at `now`, or `None` when the measurement is too old.
    pub fn label(&self, now: u64) -> Option<String> {
        let people = self.people;
        Some(match self.level(now)? {
            // One person is not worth a count, and could be more than one.
            Level::Today if people < 2 => "Active today".to_string(),
            Level::Today => format!("Active today · {people}+ people this week"),
            Level::Week if people < 2 => "Active this week".to_string(),
            Level::Week => format!("Active this week · {people}+ people"),
            Level::Quiet => "Quiet this week".to_string(),
            Level::Dormant => "No recent messages".to_string(),
        })
    }

    /// Whether to publish `self`, measured just now, over `published`, the
    /// entry's present value: at most daily, and only when a reader would see
    /// different words or would soon see none.
    pub fn replaces(&self, published: Option<&Self>) -> bool {
        let Some(old) = published else { return true };
        let now = self.measured_at;
        if old.measured_at > now {
            // Our clock was ahead then. Readers would trust that time for too long.
            return true;
        }
        let age = now - old.measured_at;
        age >= RENEW_AFTER_SECS || (age >= CHANGED_AFTER_SECS && old.label(now) != self.label(now))
    }

    /// Whether the newest message is at most a week old at `now`.
    pub fn is_active(&self, now: u64) -> bool {
        self.level(now) >= Some(Level::Week)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn at(ago: u64, people: u32) -> Activity {
        Activity::new(NOW, Some(NOW - ago), people)
    }

    #[test]
    fn the_words_follow_recency_and_band() {
        for (ago, people, want) in [
            (0, 27, "Active today · 20+ people this week"),
            (DAY, 2, "Active today · 2+ people this week"),
            (HOUR, 1, "Active today"),
            (DAY + 1, 7, "Active this week · 5+ people"),
            (WEEK, 1, "Active this week"),
            (WEEK + 1, 0, "Quiet this week"),
            (MONTH, 0, "Quiet this week"),
            (MONTH + 1, 0, "No recent messages"),
        ] {
            assert_eq!(at(ago, people).label(NOW).as_deref(), Some(want));
        }
        assert_eq!(
            Activity::new(NOW, None, 0).label(NOW).as_deref(),
            Some("No recent messages")
        );
    }

    #[test]
    fn people_are_published_as_bands() {
        for (people, want) in [
            (0, 0),
            (1, 1),
            (4, 2),
            (5, 5),
            (19, 10),
            (99, 50),
            (5000, 100),
        ] {
            assert_eq!(band(people), want, "{people}");
        }
    }

    #[test]
    fn the_words_age_with_the_readers_clock_and_then_go() {
        let a = at(20 * HOUR, 6);
        assert!(a.label(NOW).unwrap().starts_with("Active today"));
        assert!(a
            .label(NOW + 5 * HOUR)
            .unwrap()
            .starts_with("Active this week"));
        assert!(a.label(NOW + SHOWN_FOR_SECS).is_some());
        assert_eq!(a.label(NOW + SHOWN_FOR_SECS + 1), None);
        // A reader whose clock is behind.
        assert_eq!(a.label(0), a.label(NOW));
    }

    #[test]
    fn the_stored_value_round_trips_and_rejects_nonsense() {
        for a in [at(HOUR, 20), at(WEEK, 1), Activity::new(NOW, None, 0)] {
            assert_eq!(Activity::decode(&a.encode()), Some(a));
        }
        assert!(at(0, 100).encode().len() <= 26);
        let later_version = format!("{}.9", at(HOUR, 20).encode());
        assert_eq!(Activity::decode(&later_version), Some(at(HOUR, 20)));
        for bad in [
            "",
            "1",
            "1.1",
            "a.b.c",
            "5.6.1",
            "-1.0.0",
            "5.4.99999999999",
        ] {
            assert_eq!(Activity::decode(bad), None, "{bad}");
        }
    }

    #[test]
    fn publishing_waits_a_day_for_new_words_and_renews_before_they_expire() {
        let old = at(HOUR, 6);
        let fresh = |later: u64, people| Activity::new(NOW + later, Some(NOW + later), people);
        assert!(old.replaces(None));
        assert!(!fresh(DAY - 1, 50).replaces(Some(&old)), "at most daily");
        assert!(fresh(DAY, 50).replaces(Some(&old)), "another band");
        assert!(
            old.replaces(Some(&fresh(HOUR, 6))),
            "from a clock that was ahead"
        );
        // Same words as readers see now: wait for the renewal.
        let quiet = at(WEEK + DAY, 0);
        let still = |later| Activity::new(NOW + later, Some(NOW - WEEK - DAY), 0);
        assert!(!still(RENEW_AFTER_SECS - 1).replaces(Some(&quiet)));
        assert!(still(RENEW_AFTER_SECS).replaces(Some(&quiet)));
        const { assert!(RENEW_AFTER_SECS + 6 * HOUR <= SHOWN_FOR_SECS) };
    }
}
