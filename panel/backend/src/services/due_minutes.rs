//! Which minutes a cron-driven scheduler still has to look at.
//!
//! The backup schedulers run what is due one after another, inside the tick. Matching
//! only the minute the tick started in lost every schedule that fell due while an earlier
//! backup was still running: no run, no log line, no alert. Each scheduler keeps a
//! cursor instead and examines every minute since its previous tick.

use chrono::{DateTime, Duration, DurationRound, Utc};

/// How far back one tick looks, so a clock jump cannot produce an unbounded list.
const MAX_MINUTES: i64 = 24 * 60;

pub struct DueMinutes {
    /// The last minute already examined.
    last: DateTime<Utc>,
}

fn minute_of(t: DateTime<Utc>) -> DateTime<Utc> {
    t.duration_trunc(Duration::minutes(1)).unwrap_or(t)
}

impl DueMinutes {
    /// The minute containing `now` is still to be examined. Nothing earlier is: minutes
    /// that passed while the panel was down are not replayed.
    pub fn new(now: DateTime<Utc>) -> Self {
        Self { last: minute_of(now) - Duration::minutes(1) }
    }

    /// The minutes after the last call, up to and including the one containing `now`.
    /// Empty when that minute was already returned.
    pub fn advance(&mut self, now: DateTime<Utc>) -> Vec<DateTime<Utc>> {
        let current = minute_of(now);
        // The clock was set back: follow it rather than stay silent until it catches up.
        if current < self.last {
            self.last = current - Duration::minutes(1);
        }
        let behind = (current - self.last).num_minutes().min(MAX_MINUTES);
        self.last = current;
        (0..behind).rev().map(|i| current - Duration::minutes(i)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> DateTime<Utc> {
        format!("2027-01-01T{s}Z").parse().unwrap()
    }

    fn hm(v: &[DateTime<Utc>]) -> Vec<String> {
        v.iter().map(|t| t.format("%H:%M:%S").to_string()).collect()
    }

    #[test]
    fn first_call_returns_only_the_current_minute() {
        let mut due = DueMinutes::new(at("02:00:30"));
        assert_eq!(hm(&due.advance(at("02:00:30"))), ["02:00:00"]);
    }

    #[test]
    fn a_long_tick_loses_no_minute() {
        let mut due = DueMinutes::new(at("02:00:30"));
        due.advance(at("02:00:30"));
        assert_eq!(
            hm(&due.advance(at("02:04:10"))),
            ["02:01:00", "02:02:00", "02:03:00", "02:04:00"]
        );
    }

    #[test]
    fn a_minute_is_returned_once() {
        let mut due = DueMinutes::new(at("02:00:05"));
        due.advance(at("02:00:05"));
        assert!(due.advance(at("02:00:59")).is_empty());
        assert_eq!(hm(&due.advance(at("02:01:00"))), ["02:01:00"]);
    }

    #[test]
    fn a_clock_set_back_is_followed() {
        let mut due = DueMinutes::new(at("03:00:00"));
        due.advance(at("03:00:00"));
        assert_eq!(hm(&due.advance(at("02:00:00"))), ["02:00:00"]);
        assert_eq!(hm(&due.advance(at("02:01:00"))), ["02:01:00"]);
    }

    #[test]
    fn a_clock_jump_is_bounded() {
        let mut due = DueMinutes::new(at("00:00:00"));
        due.advance(at("00:00:00"));
        let v = due.advance(at("00:00:00") + Duration::days(30));
        assert_eq!(v.len() as i64, MAX_MINUTES);
    }
}
