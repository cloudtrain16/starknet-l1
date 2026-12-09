use super::*;
use crate::transaction::{Amount, Nonce};

const START: u64 = 1_800_000_000;

/// Steps of 100, 200 and 300 seconds.
fn alert_delays() -> AlertDelays {
    AlertDelays::new(&[100, 200, 300]).unwrap()
}

fn grid(seconds: u64) -> TimeGrid {
    TimeGrid::new(seconds).unwrap()
}

fn record(alert_level: AlertLevel, alert_raised_at: u64) -> AccountRecord {
    AccountRecord {
        balance: Amount(5),
        nonce: Nonce(1),
        alert_level,
        alert_raised_at,
    }
}

#[test]
fn test_a_record_that_raised_no_alert_has_none_active() {
    for timestamp in [0, START, u64::MAX] {
        assert_eq!(
            active_alert(
                &AccountRecord::default(),
                &alert_delays(),
                grid(60),
                timestamp
            ),
            Ok(None)
        );
    }
}

#[test]
fn test_an_alert_is_active_from_its_block_until_the_second_before_its_expiry() {
    // START is a multiple of 60, so the expiry is 100 s later rounded up to the grid.
    assert_eq!(START % 60, 0);
    let expires_at = START + 120;
    let raised = record(AlertLevel::Low, START);
    let active = Some(ActiveAlert {
        level: AlertLevel::Low,
        step_seconds: 100,
        raised_at: START,
        expires_at,
    });
    for timestamp in [START, START + 1, expires_at - 1] {
        assert_eq!(
            active_alert(&raised, &alert_delays(), grid(60), timestamp),
            Ok(active)
        );
    }
    for timestamp in [expires_at, expires_at + 1, u64::MAX] {
        assert_eq!(
            active_alert(&raised, &alert_delays(), grid(60), timestamp),
            Ok(None)
        );
    }
}

#[test]
fn test_the_expiry_is_counted_from_the_time_raised_with_the_step_of_the_level() {
    let expiry_of = |level, raised_at| {
        active_alert(
            &record(level, raised_at),
            &alert_delays(),
            grid(1),
            raised_at,
        )
        .unwrap()
        .unwrap()
        .expires_at
    };
    assert_eq!(expiry_of(AlertLevel::Low, START), START + 100);
    assert_eq!(expiry_of(AlertLevel::Medium, START), START + 200);
    assert_eq!(expiry_of(AlertLevel::High, START), START + 300);
    assert_eq!(expiry_of(AlertLevel::High, START + 7), START + 307);
}

#[test]
fn test_a_record_whose_level_names_no_step_breaks_the_state_s_rule() {
    let two_steps = AlertDelays::new(&[100, 200]).unwrap();
    assert_eq!(
        active_alert(&record(AlertLevel::High, START), &two_steps, grid(1), START),
        Err(AlertRecordError::LevelNamesNoStep {
            level: AlertLevel::High
        })
    );
    assert_eq!(
        AlertRecordError::LevelNamesNoStep {
            level: AlertLevel::High
        }
        .to_string(),
        "a record at alert level 3, which names no step of the network"
    );
}

#[test]
fn test_a_record_whose_expiry_does_not_fit_breaks_the_state_s_rule() {
    // The last time raised whose expiry fits, and the first whose expiry does not.
    let last = u64::MAX - 100;
    assert_eq!(
        active_alert(
            &record(AlertLevel::Low, last),
            &alert_delays(),
            grid(1),
            last
        )
        .unwrap()
        .unwrap()
        .expires_at,
        u64::MAX
    );
    let overflow = DueTimeOverflow {
        time: last + 1,
        delay_seconds: 100,
    };
    assert_eq!(
        active_alert(
            &record(AlertLevel::Low, last + 1),
            &alert_delays(),
            grid(1),
            last + 1
        ),
        Err(AlertRecordError::ExpiryOverflow(overflow))
    );
    assert_eq!(
        AlertRecordError::ExpiryOverflow(overflow).to_string(),
        format!("the alert of a record: {overflow}")
    );
}
