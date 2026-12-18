/// cpu.max contains microseconds of quota per period. Missing controllers,
/// `max`, invalid data and any upward rounding must all refuse execution.
pub(crate) fn enforced(value: &str, percent: u32) -> bool {
    let mut fields = value.split_whitespace();
    let (Some(budget), Some(period), None) = (fields.next(), fields.next(), fields.next()) else {
        return false;
    };
    match (budget.parse::<u64>(), period.parse::<u64>()) {
        (Ok(b), Ok(p)) if b > 0 && p > 0 => {
            u128::from(b) * 100 <= u128::from(p) * u128::from(percent)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn require_a_finite_kernel_limit_at_or_below_the_requested_budget() {
        assert!(enforced("50000 100000\n", 50));
        assert!(enforced("10000 100000", 50));
        assert!(enforced("150000 100000", 150));
        for value in ["max 100000", "50001 100000", "0 0", "3000", "", "0 1000"] {
            assert!(!enforced(value, 50), "{value}");
        }
    }
}
