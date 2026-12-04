//! The condition a wait ends on.
use crate::Error;
use serde_json::Value;

/// The order of two numbers: two whole numbers exactly (beyond 53 bits neighbouring 18-digit codes are the same f64, so
/// a wait for one would end on the next), a number with a fraction as f64, so 5 and 5.0 are the same reading.
fn order(a: &Value, b: &Value) -> Option<std::cmp::Ordering> {
    let (Value::Number(x), Value::Number(y)) = (a, b) else { return None };
    match (x.as_i128(), y.as_i128()) {
        (Some(i), Some(j)) => Some(i.cmp(&j)),
        _ => x.as_f64()?.partial_cmp(&y.as_f64()?),
    }
}

fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Array(x), Value::Array(y)) => x.len() == y.len() && x.iter().zip(y).all(|(x, y)| same(x, y)),
        _ => match order(a, b) {
            Some(o) => o.is_eq(), // 5 and 5.0 are the same reading
            None => a == b,
        },
    }
}

const OPERATORS: [&str; 5] = ["equals", "above", "below", "min", "max"];

/// Does a value read from a node fulfil a condition?
///
/// A plain value or a list is fulfilled by the same value (`true`, `5`, `"auto"`; 5 and 5.0 are the same). An object
/// holds operators, all of which must hold: `{"equals": v}`, `{"above": n}`, `{"below": n}`, `{"min": n}` (at least),
/// `{"max": n}` (at most), e.g. `{"min": 30, "below": 60}`. `null` and `{}` are fulfilled by anything. The four
/// comparisons hold for numbers only.
pub fn matches(condition: &Value, seen: &Value) -> bool {
    match condition {
        Value::Null => true,
        Value::Object(m) => m.iter().all(|(k, v)| match (k.as_str(), order(seen, v)) {
            ("equals", _) => same(v, seen),
            ("above", Some(o)) => o.is_gt(),
            ("below", Some(o)) => o.is_lt(),
            ("min", Some(o)) => o.is_ge(),
            ("max", Some(o)) => o.is_le(),
            _ => false,
        }),
        other => same(other, seen),
    }
}

/// A condition is a value, or an object of known operators whose comparisons take numbers.
pub(crate) fn valid(condition: &Value) -> Result<(), Error> {
    let Value::Object(m) = condition else { return Ok(()) };
    for (k, v) in m {
        if !OPERATORS.contains(&k.as_str()) {
            return Err(Error::new(format!("unknown operator '{k}' in the condition ({})", OPERATORS.join(", "))));
        }
        if k != "equals" && !v.is_number() {
            return Err(Error::new(format!("'{k}' compares numbers, {v} is none")));
        }
    }
    Ok(())
}

/// The observations of one wait. With `edge`, an observation only ends the wait after one that did not fulfil the
/// condition: the wait is for the change, not for the state.
pub(crate) struct Watch<'a> {
    condition: &'a Value,
    armed: bool,
}

impl<'a> Watch<'a> {
    pub fn new(condition: &'a Value, edge: bool) -> Result<Watch<'a>, Error> {
        valid(condition)?;
        if edge && matches(condition, &Value::Null) && matches(condition, &Value::Bool(true)) {
            return Err(Error::new("edge needs a condition: a wait for anything has no change to wait for"));
        }
        Ok(Watch { condition, armed: !edge })
    }

    /// Does this observation end the wait?
    pub fn sees(&mut self, observed: &Value) -> bool {
        let holds = matches(self.condition, observed);
        if !holds {
            self.armed = true;
        }
        holds && self.armed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_plain_value_is_fulfilled_by_the_same_value() {
        assert!(matches(&json!(true), &json!(true)) && !matches(&json!(true), &json!(false)));
        assert!(matches(&json!(5), &json!(5.0)) && matches(&json!(5.0), &json!(5)), "5 and 5.0 are the same reading");
        assert!(matches(&json!("auto"), &json!("auto")) && !matches(&json!("auto"), &json!("manual")));
        assert!(matches(&json!([1, 2]), &json!([1.0, 2.0])) && !matches(&json!([1, 2]), &json!([1, 2, 3])));
        assert!(!matches(&json!(1), &json!(true)) && !matches(&json!("5"), &json!(5)), "kinds are not converted");
        assert!(matches(&Value::Null, &json!(7)) && matches(&json!({}), &json!("x")), "no condition: anything");
    }

    #[test]
    fn operators_compare_numbers_and_must_all_hold() {
        assert!(matches(&json!({"above": 5}), &json!(5.1)) && !matches(&json!({"above": 5}), &json!(5)));
        assert!(matches(&json!({"below": 5}), &json!(4)) && !matches(&json!({"below": 5}), &json!(5)));
        assert!(matches(&json!({"min": 5}), &json!(5)) && !matches(&json!({"min": 5}), &json!(4.99)));
        assert!(matches(&json!({"max": 5}), &json!(5)) && !matches(&json!({"max": 5}), &json!(6)));
        assert!(matches(&json!({"min": 30, "below": 60}), &json!(45)) && !matches(&json!({"min": 30, "below": 60}), &json!(60)));
        assert!(matches(&json!({"equals": "auto"}), &json!("auto")) && matches(&json!({"equals": [1, 2]}), &json!([1, 2])));
        for seen in [json!("7"), json!(true), Value::Null, json!([7])] {
            assert!(!matches(&json!({"above": 5}), &seen), "{seen} is no number");
        }
    }

    /// Two 18-digit codes that are the same f64: a wait for one must not end on its neighbour.
    #[test]
    fn whole_numbers_are_compared_exactly() {
        let (a, b) = (json!(900000000000000001i64), json!(900000000000000002i64));
        assert_eq!(a.as_f64(), b.as_f64(), "the premise: as f64 they are one number");
        assert!(!matches(&a, &b) && matches(&a, &a));
        assert!(matches(&json!({"above": a}), &b) && !matches(&json!({"above": b}), &a));
    }

    #[test]
    fn a_condition_with_an_unknown_operator_is_refused() {
        assert!(valid(&json!({"equal": 1})).unwrap_err().message().contains("unknown operator 'equal'"));
        assert!(valid(&json!({"above": "5"})).unwrap_err().message().contains("compares numbers"));
        for ok in [json!({"equals": "x"}), json!({"min": 1, "max": 2}), json!(5), json!("x"), json!([1]), Value::Null] {
            assert!(valid(&ok).is_ok(), "{ok}");
        }
    }

    #[test]
    fn with_edge_the_wait_is_for_the_change() {
        let cond = json!(true);
        let mut state = Watch::new(&cond, false).unwrap();
        assert!(state.sees(&json!(true)), "without edge the state is enough");
        let mut change = Watch::new(&cond, true).unwrap();
        assert!(!change.sees(&json!(true)), "it held from the start: no change yet");
        assert!(!change.sees(&json!(false)));
        assert!(change.sees(&json!(true)), "false, then true: the change");
        assert!(Watch::new(&Value::Null, true).is_err() && Watch::new(&json!({}), true).is_err(), "nothing to change");
    }
}
