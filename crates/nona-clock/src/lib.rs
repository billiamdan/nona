// SPDX-License-Identifier: MIT OR Apache-2.0

//! The clock by which a Head measures how long something takes: the ten seconds of a command, the
//! age of an event, and every wait (`spec/03-node-interface.md`, section 2.3).
//!
//! It has to be one that nobody sets and that goes on while the computer sleeps. The time of day is
//! set, and [`Instant`](std::time::Instant) stands still while a Mac sleeps, and so it does on
//! Linux. The systems have the right clock, but Rust's own library does not offer it. So this crate
//! asks for it, with the only `unsafe` block of the workspace (ADR-0044).
//!
//! ```
//! let began = nona_clock::now();
//! let ends_at = began + 10_000;
//! assert!(nona_clock::now() < ends_at);
//! ```

/// `CLOCK_MONOTONIC` also goes on during sleep here, but it follows corrections of the time of day.
#[cfg(target_vendor = "apple")]
const CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC_RAW;
/// `CLOCK_MONOTONIC` stands still here while the computer sleeps.
#[cfg(any(target_os = "linux", target_os = "android"))]
const CLOCK: libc::clockid_t = libc::CLOCK_BOOTTIME;
#[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "android")))]
compile_error!("nobody has looked yet which clock of this system goes on during sleep");

/// Milliseconds since some moment before this program began. They are rounded up, so that a wait
/// which has just ended is over.
///
/// The number means nothing after the computer was started again, or on another one.
///
/// # Panics
///
/// If the system does not have this clock. Then nobody can say when a command is too old.
pub fn now() -> u64 {
    let time = read();
    let [seconds, nanoseconds] = [time.tv_sec, time.tv_nsec].map(|part| {
        // A time since the start is never negative.
        u64::try_from(part).expect("the clock is right")
    });
    seconds * 1000 + nanoseconds.div_ceil(1_000_000)
}

#[allow(unsafe_code)]
fn read() -> libc::timespec {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: the function writes a `timespec` to where this points, and nothing else. It is a
    // variable of this function, and nobody else uses it in the meantime.
    let result = unsafe { libc::clock_gettime(CLOCK, &raw mut time) };
    assert_eq!(result, 0, "the system has the clock that a Head needs");
    time
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::now;

    /// That it goes on during sleep is what the manual pages of the systems say. No test can let
    /// the computer sleep.
    #[test]
    fn it_goes_as_fast_as_the_other_clock_while_the_computer_is_awake() {
        let (one, other) = (now(), Instant::now());
        std::thread::sleep(Duration::from_millis(50));
        let (one, other) = (now() - one, other.elapsed().as_millis() as u64);
        assert!(one >= 50 && one.abs_diff(other) <= 20, "{one} {other}");
    }

    #[test]
    fn it_never_goes_back() {
        let mut last = now();
        for _ in 0..100_000 {
            let time = now();
            assert!(time >= last);
            last = time;
        }
    }

    /// The first number in this file includes the time in which the computer slept (proc(5)).
    #[cfg(target_os = "linux")]
    #[test]
    fn it_counts_from_the_start_of_the_computer() {
        let text = std::fs::read_to_string("/proc/uptime").expect("Linux has this file");
        let seconds: f64 = text.split(' ').next().unwrap().parse().unwrap();
        assert!(now().abs_diff((seconds * 1000.0) as u64) < 1000);
    }
}
