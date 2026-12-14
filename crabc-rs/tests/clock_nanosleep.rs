#![cfg(target_os = "linux")]
use core::time::Duration;

use crabc_rs::time::{self, ClockId, SleepError, SleepOutcome, Timespec};

#[test]
fn native_clock_nanosleep_relative_zero_completes_on_monotonic_clock() {
    assert_eq!(
        time::clock_nanosleep_relative(ClockId::Monotonic, Duration::ZERO),
        Ok(SleepOutcome::Completed),
    );
}

#[test]
fn native_clock_nanosleep_absolute_has_no_remaining_and_validates_request() {
    // The monotonic epoch is in the past, so an absolute deadline of zero
    // completes immediately. The unit result carries no invented remainder.
    assert_eq!(
        time::clock_nanosleep_absolute(
            ClockId::Monotonic,
            Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
        ),
        Ok(()),
    );
    assert_eq!(
        time::clock_nanosleep_absolute(
            ClockId::Monotonic,
            Timespec {
                tv_sec: 0,
                tv_nsec: 1_000_000_000,
            },
        ),
        Err(SleepError::InvalidRequest),
    );
}

/// An affine, whole-second shift owned by this test only. Clock readings add
/// it; absolute deadlines subtract it. Relative durations must not use it.
fn shift(value: Timespec, seconds: i64) -> Option<Timespec> {
    Some(Timespec {
        tv_sec: value.tv_sec.checked_add(seconds)?,
        tv_nsec: value.tv_nsec,
    })
}

#[test]
fn shifted_clock_deadlines_round_trip_in_their_own_domains() {
    for (id, future_second) in [
        (ClockId::Realtime, 2_147_483_648_i64),
        (ClockId::Monotonic, 4_294_967_296),
    ] {
        let now = time::clock_gettime(id).expect("native clock");
        let offset = future_second.checked_sub(now.tv_sec).unwrap();
        let observed = shift(now, offset).expect("test observation representable");
        assert_eq!(observed.tv_sec, future_second);
        assert_eq!(observed.tv_nsec, now.tv_nsec);

        // Use a guaranteed elapsed deadline. If conversion ever goes wrong,
        // refuse to hand an artificial future deadline to a real kernel.
        let shifted_deadline = shift(observed, -1).unwrap();
        let kernel_deadline = shift(shifted_deadline, offset.checked_neg().unwrap()).unwrap();
        assert_eq!(kernel_deadline.tv_sec, now.tv_sec - 1);
        assert_eq!(kernel_deadline.tv_nsec, now.tv_nsec);
        assert_eq!(time::clock_nanosleep_absolute(id, kernel_deadline), Ok(()));
    }

    let last = Timespec {
        tv_sec: i64::MAX,
        tv_nsec: 0,
    };
    let first = Timespec {
        tv_sec: i64::MIN,
        tv_nsec: 0,
    };
    assert!(shift(last, 1).is_none());
    assert!(shift(first, -1).is_none());
}
