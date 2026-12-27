// SPDX-License-Identifier: BSD-3-Clause
//! Pure SWO v1 baud planning. CAPS is a ceiling, not a list of accepted rates.
//! This module neither starts a receiver nor configures the target.

use serde::{Deserialize, Serialize};

pub(crate) const MIN_BAUD: u32 = 10_000;

/// Complete set of requestable NRZ rates from a v1 RATES descriptor.
/// START still determines the actual receiver baud.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rates {
    pub min_baud: u32,
    pub max_baud: u32,
    /// Zero denotes a discrete-only receiver.
    pub continuous_max_baud: u32,
    pub discrete_bauds: Vec<u32>,
}

impl Rates {
    /// Whether a validated descriptor admits a START request at this baud.
    pub fn supports(&self, baud: u32) -> bool {
        (self.min_baud..=self.continuous_max_baud).contains(&baud)
            || self.discrete_bauds.binary_search(&baud).is_ok()
    }
}

/// Decode the standalone RATES body, excluding the tunnel opcode and status.
/// The maximum must match CAPS from the same session.
pub fn parse_rates(body: &[u8], max_baud: u32) -> Result<Rates, String> {
    if body.len() < 16 || body[..3] != [1, 6, 1] {
        return Err("Invalid SWO RATES header or encoding".into());
    }
    let count = usize::from(body[3]);
    if count > 32 || body.len() != 16 + 4 * count {
        return Err("Invalid SWO RATES count or length".into());
    }
    let word = |i| u32::from_le_bytes(body[i..i + 4].try_into().unwrap());
    let min_baud = word(4);
    let continuous_max_baud = word(12);
    let range = min_baud..=max_baud;
    if min_baud < MIN_BAUD
        || min_baud > max_baud
        || word(8) != max_baud
        || (continuous_max_baud != 0 && !range.contains(&continuous_max_baud))
    {
        return Err("Invalid SWO RATES bounds or CAPS mismatch".into());
    }
    let mut discrete_bauds = Vec::with_capacity(count);
    let mut previous = continuous_max_baud;
    for i in 0..count {
        let baud = word(16 + i * 4);
        if baud <= previous || !range.contains(&baud) {
            return Err("Invalid SWO RATES discrete list".into());
        }
        discrete_bauds.push(baud);
        previous = baud;
    }
    if previous != max_baud
        || (continuous_max_baud == 0 && discrete_bauds.first() != Some(&min_baud))
    {
        return Err("Incomplete SWO RATES endpoints".into());
    }
    Ok(Rates {
        min_baud,
        max_baud,
        continuous_max_baud,
        discrete_bauds,
    })
}

/// Leave both target fields unset for passive capture. Supply the receiver's
/// actual rate only when START has reported it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub requested_baud: u32,
    pub max_baud: u32,
    pub actual_baud: Option<u32>,
    /// Independent trace clock, not necessarily the CPU or SWD clock.
    pub trace_clock_hz: Option<u32>,
    /// Inclusive upper limit for the divisor, not the encoded register value.
    pub max_divisor: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub requested_baud: u32,
    /// For an ACPR-based transmitter this is ACPR + 1.
    pub divisor: Option<u32>,
    /// Rounded for display only. Passive plans leave the transmitter unknown.
    pub target_baud: Option<u32>,
    pub actual_baud: Option<u32>,
}

pub(crate) fn check_request(baud: u32, max_baud: u32) -> Result<(), String> {
    if baud < MIN_BAUD {
        return Err("Invalid SWO baud".into());
    }
    if baud > max_baud {
        return Err(format!("SWO baud {baud} exceeds probe maximum {max_baud}"));
    }
    Ok(())
}

pub(crate) fn check_actual(requested: u32, actual: u32) -> Result<(), String> {
    if actual.abs_diff(requested) > requested / 50 {
        return Err("SWO actual baud differs by more than 2%".into());
    }
    Ok(())
}

/// Validate a passive rate or find the closest feasible integer divisor.
/// Each rate must be within 2% of the request. Receiver error relative to
/// the unrounded transmitter rate must independently be at most 2%.
pub fn plan(request: Request) -> Result<Plan, String> {
    let Request {
        requested_baud,
        max_baud,
        actual_baud,
        trace_clock_hz,
        max_divisor,
    } = request;
    check_request(requested_baud, max_baud)?;
    if let Some(actual) = actual_baud {
        check_actual(requested_baud, actual)?;
    }
    let mut result = Plan {
        requested_baud,
        actual_baud,
        divisor: None,
        target_baud: None,
    };
    let (clock, limit) = match (trace_clock_hz, max_divisor) {
        (None, None) => return Ok(result),
        (Some(f), Some(d)) if f > 0 && d > 0 => (f, d),
        _ => {
            return Err(
                "SWO trace clock and maximum divisor must both be positive or both absent".into(),
            )
        }
    };

    // F/D decreases monotonically. The acceptable interval contains the
    // requested rate, so only the nearest divisor on each side can win.
    let floor = clock / requested_baud;
    let candidates = [floor.clamp(1, limit), (floor + 1).min(limit)];
    let f = u128::from(clock);
    let error = |d: u32| f.abs_diff(u128::from(requested_baud) * u128::from(d));
    let divisor = candidates
        .into_iter()
        .filter(|&d| {
            let scale = u128::from(d);
            error(d) * 50 <= u128::from(requested_baud) * scale
                && actual_baud.is_none_or(|actual| f.abs_diff(u128::from(actual) * scale) * 50 <= f)
        })
        .min_by(|&a, &b| {
            // Compare absolute baud errors without rounding either quotient.
            (error(a) * u128::from(b)).cmp(&(error(b) * u128::from(a)))
        })
        .ok_or("No legal SWO divisor satisfies the 2% baud tolerances")?;
    result.divisor = Some(divisor);
    result.target_baud = Some(((f + u128::from(divisor) / 2) / u128::from(divisor)) as u32);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const PASSIVE: Request = Request {
        requested_baud: 8_000_000,
        max_baud: 8_000_000,
        actual_baud: None,
        trace_clock_hz: None,
        max_divisor: None,
    };

    fn target(clock: u32, limit: u32) -> Request {
        Request {
            trace_clock_hz: Some(clock),
            max_divisor: Some(limit),
            ..PASSIVE
        }
    }

    #[test]
    fn passive_json_preserves_unknown_rates_and_the_request() {
        let request = serde_json::from_value(json!({
            "requested_baud": 8_000_000, "max_baud": 8_000_000
        }))
        .unwrap();
        assert_eq!(request, PASSIVE);
        let expected = json!({
            "requested_baud": 8_000_000, "actual_baud": null,
            "divisor": null, "target_baud": null
        });
        assert_eq!(
            serde_json::to_value(plan(request).unwrap()).unwrap(),
            expected
        );
        assert_eq!(
            serde_json::from_value::<Plan>(expected).unwrap(),
            plan(request).unwrap()
        );
        assert_eq!(
            serde_json::to_value(request).unwrap()["max_baud"],
            8_000_000
        );
    }

    #[test]
    fn request_limits_and_actual_tolerance_are_inclusive() {
        for rate in [
            10_000,
            8_000_000,
            10_000_000,
            20_000_000,
            50_000_000,
            u32::MAX,
        ] {
            let req = Request {
                requested_baud: rate,
                max_baud: rate,
                ..PASSIVE
            };
            assert!(plan(req).is_ok());
            assert!(plan(Request {
                max_baud: rate - 1,
                ..req
            })
            .is_err());
        }
        assert!(plan(Request {
            requested_baud: 9999,
            ..PASSIVE
        })
        .is_err());
        for actual in [0, 7_839_999, 7_840_000, 8_160_000, 8_160_001] {
            let result = plan(Request {
                actual_baud: Some(actual),
                ..PASSIVE
            });
            assert_eq!(result.is_ok(), (7_840_000..=8_160_000).contains(&actual));
        }
    }

    #[test]
    fn clock_and_limit_form_a_positive_pair() {
        for (trace_clock_hz, max_divisor) in [
            (Some(120_000_000), None),
            (None, Some(8192)),
            (Some(0), Some(1)),
            (Some(1), Some(0)),
        ] {
            assert!(plan(Request {
                trace_clock_hz,
                max_divisor,
                ..PASSIVE
            })
            .is_err());
        }
        let result = plan(target(120_000_000, 15)).unwrap();
        assert_eq!(
            (result.divisor, result.target_baud),
            (Some(15), Some(8_000_000))
        );
        assert!(plan(target(120_000_000, 14)).is_err());
        assert!(plan(target(100_000_000, 8192)).is_err());
        assert_eq!(plan(target(8_000_000, 1)).unwrap().divisor, Some(1));
        assert_eq!(
            plan(Request {
                requested_baud: u32::MAX,
                max_baud: u32::MAX,
                actual_baud: Some(u32::MAX),
                ..target(u32::MAX, u32::MAX)
            })
            .unwrap()
            .divisor,
            Some(1)
        );
    }

    #[test]
    fn nearest_rate_can_differ_from_rounding_the_divisor() {
        let req = Request {
            requested_baud: 1_000_000,
            ..target(30_495_000, u32::MAX)
        };
        assert_eq!(plan(req).unwrap().divisor, Some(31));
        let adjusted = plan(Request {
            actual_baud: Some(1_020_000),
            ..req
        })
        .unwrap();
        assert_eq!(adjusted.divisor, Some(30));
        assert_eq!(adjusted.requested_baud, req.requested_baud);
        assert_eq!(adjusted.actual_baud, Some(1_020_000));
    }

    #[test]
    fn compare_exact_rates_before_rounding_and_do_not_stack_tolerances() {
        let req = Request {
            requested_baud: 10_000,
            ..target(51_000, 5)
        };
        assert_eq!(plan(req).unwrap().target_baud, Some(10_200));
        assert!(plan(Request {
            trace_clock_hz: Some(51_001),
            ..req
        })
        .is_err());
        assert!(plan(Request {
            actual_baud: Some(9800),
            ..req
        })
        .is_err());
        let edge = Request {
            actual_baud: Some(9800),
            trace_clock_hz: Some(50_000),
            ..req
        };
        assert!(plan(edge).is_ok());
        assert!(plan(Request {
            trace_clock_hz: Some(50_001),
            ..edge
        })
        .is_err());
        assert_eq!(
            plan(Request {
                trace_clock_hz: Some(20_001),
                ..req
            })
            .unwrap()
            .target_baud,
            Some(10_001)
        );
    }
}

#[cfg(test)]
mod rates_tests {
    use super::*;

    fn descriptor(min: u32, max: u32, continuous: u32, discrete: &[u32]) -> Vec<u8> {
        let mut bytes = vec![1, 6, 1, discrete.len() as u8];
        for value in [min, max, continuous].iter().chain(discrete) {
            bytes.extend(value.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn rates_cover_continuous_mixed_and_discrete_only_receivers() {
        let max = 50_000_000;
        let rates = parse_rates(&descriptor(10_000, max, 8_000_000, &[max]), max).unwrap();
        assert_eq!(
            serde_json::to_value(&rates).unwrap(),
            serde_json::json!({
                "min_baud":10000,"max_baud":max,"continuous_max_baud":8000000,"discrete_bauds":[max]
            })
        );
        for baud in [10_000, 123_456, 8_000_000, max] {
            assert!(rates.supports(baud));
        }
        for baud in [0, 9999, 8_000_001, 20_000_000, max + 1] {
            assert!(!rates.supports(baud));
        }
        assert!(parse_rates(&descriptor(10_000, max, max, &[]), max)
            .unwrap()
            .supports(max));
        let list: Vec<_> = (1..=32).map(|n| n * 10_000).collect();
        let only = parse_rates(&descriptor(10_000, 320_000, 0, &list), 320_000).unwrap();
        assert!(only.supports(10_000) && only.supports(320_000));
        assert!(!only.supports(10_001));
        assert!(parse_rates(&descriptor(max, max, 0, &[max]), max)
            .unwrap()
            .supports(max));
    }

    #[test]
    fn rates_reject_invalid_headers_lengths_bounds_and_lists() {
        let valid = descriptor(10_000, 50_000, 20_000, &[30_000, 50_000]);
        for len in 0..valid.len() {
            assert!(parse_rates(&valid[..len], 50_000).is_err());
        }
        for i in 0..4 {
            let mut bad = valid.clone();
            bad[i] += 1;
            assert!(parse_rates(&bad, 50_000).is_err());
        }
        assert!(parse_rates(&valid, 51_000).is_err());
        let mut extra = valid;
        extra.push(0);
        assert!(parse_rates(&extra, 50_000).is_err());
        for bad in [
            descriptor(9999, 50_000, 50_000, &[]),
            descriptor(60_000, 50_000, 50_000, &[]),
            descriptor(10_000, 50_000, 9999, &[50_000]),
            descriptor(10_000, 50_000, 50_001, &[]),
            descriptor(10_000, 50_000, 0, &[]),
            descriptor(10_000, 50_000, 0, &[20_000, 50_000]),
            descriptor(10_000, 50_000, 20_000, &[]),
            descriptor(10_000, 50_000, 20_000, &[20_000, 50_000]),
            descriptor(10_000, 50_000, 20_000, &[30_000]),
            descriptor(10_000, 50_000, 20_000, &[30_000, 30_000, 50_000]),
            descriptor(10_000, 50_000, 20_000, &[40_000, 30_000, 50_000]),
            descriptor(10_000, 50_000, 20_000, &[50_001]),
            descriptor(
                10_000,
                50_000,
                0,
                &(0..=32).map(|i| 10_000 + i * 1250).collect::<Vec<_>>(),
            ),
        ] {
            assert!(parse_rates(&bad, 50_000).is_err(), "{bad:?}");
        }
    }
}
