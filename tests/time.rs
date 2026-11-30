//! A timestamp as text, and as the system's time.

#![forbid(unsafe_code)]

use ferrotape::Timestamp;

fn timestamp(secs: i64, nanos: u32) -> Timestamp {
    Timestamp::new(secs, nanos).unwrap()
}

#[test]
fn a_timestamp_shows_as_a_decimal_number_of_seconds() {
    for (secs, nanos, shown) in [
        (0, 0, "0"),
        (1_700_000_000, 0, "1700000000"),
        (1_700_000_000, 250_000_000, "1700000000.25"),
        (0, 1, "0.000000001"),
        (5, 999_999_999, "5.999999999"),
        (5, 100, "5.0000001"),
        (i64::MAX, 999_999_999, "9223372036854775807.999999999"),
        (-1, 0, "-1"),
        (-1, 500_000_000, "-0.5"),
        (-2, 500_000_000, "-1.5"),
        (-1, 999_999_999, "-0.000000001"),
        (-1, 1, "-0.999999999"),
        (i64::MIN, 0, "-9223372036854775808"),
        (i64::MIN, 1, "-9223372036854775807.999999999"),
    ] {
        assert_eq!(timestamp(secs, nanos).to_string(), shown);
    }
}

#[cfg(feature = "std")]
mod system {
    use std::fs::File;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use super::{Timestamp, timestamp};

    #[test]
    fn a_timestamp_converts_to_the_system_s_time_and_back() {
        // Within what every platform's clock holds, to 100 nanoseconds.
        for (secs, nanos) in [
            (0, 0),
            (0, 100),
            (1_700_000_000, 123_456_700),
            (-1, 0),
            (-1, 100),
            (-1, 999_999_900),
            (-2, 500_000_000),
            (-86_400, 1_000),
        ] {
            let timestamp = timestamp(secs, nanos);
            let time = SystemTime::try_from(timestamp).unwrap();
            assert_eq!(Timestamp::try_from(time), Ok(timestamp), "{timestamp}");
        }
        let half_past = UNIX_EPOCH + Duration::from_millis(1500);
        assert_eq!(
            Timestamp::try_from(half_past),
            Ok(timestamp(1, 500_000_000))
        );
        let half_short = UNIX_EPOCH - Duration::from_millis(1500);
        assert_eq!(
            Timestamp::try_from(half_short),
            Ok(timestamp(-2, 500_000_000))
        );
    }

    #[cfg(unix)]
    #[test]
    fn every_timestamp_converts_where_the_clock_counts_in_64_bits_of_seconds() {
        for (secs, nanos) in [
            (i64::MAX, 999_999_999),
            (i64::MIN, 0),
            (i64::MIN, 1),
            (i64::MIN + 1, 999_999_999),
        ] {
            let timestamp = timestamp(secs, nanos);
            let time = SystemTime::try_from(timestamp).unwrap();
            assert_eq!(Timestamp::try_from(time), Ok(timestamp), "{timestamp}");
        }
    }

    #[test]
    fn a_file_s_time_is_set_from_a_timestamp() {
        let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("ferrotape-time");
        let file = File::create(&path).unwrap();
        let mtime = timestamp(1_000_000_000, 500_000_000);
        file.set_modified(SystemTime::try_from(mtime).unwrap())
            .unwrap();
        let read = file.metadata().unwrap().modified().unwrap();
        assert_eq!(Timestamp::try_from(read), Ok(mtime));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn the_error_reads_as_text() {
        let Err(error) = SystemTime::try_from(Timestamp::from_secs(i64::MAX)) else {
            // The platform's clock reaches it.
            return;
        };
        assert_eq!(error.to_string(), "the time is out of range");
    }
}
