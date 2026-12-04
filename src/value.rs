//! OPC UA values as JSON, and JSON as the type a node or a method's input has.
use crate::Error;
use opcua::types::{Array, Variant, VariantScalarTypeId};
use serde_json::{json, Value};

/// f32 readings as the number a person would write (0.1, not 0.10000000149011612).
fn float(x: f32) -> Value {
    x.to_string().parse::<f64>().ok().and_then(serde_json::Number::from_f64).map(Value::Number).unwrap_or(Value::Null)
}

/// OPC UA value -> JSON: numbers, booleans, text, lists. A DateTime is RFC 3339 text, a ByteString a list of bytes, a
/// NodeId its text form. A value that is not a number (NaN, infinity) and an empty value are null. Structures are not
/// decoded and arrive as descriptive text.
pub fn to_json(v: &Variant) -> Value {
    match v {
        Variant::Empty => Value::Null,
        Variant::Boolean(b) => json!(b),
        Variant::SByte(n) => json!(n),
        Variant::Byte(n) => json!(n),
        Variant::Int16(n) => json!(n),
        Variant::UInt16(n) => json!(n),
        Variant::Int32(n) => json!(n),
        Variant::UInt32(n) => json!(n),
        Variant::Int64(n) => json!(n),
        Variant::UInt64(n) => json!(n),
        Variant::Float(x) => float(*x),
        Variant::Double(x) => serde_json::Number::from_f64(*x).map(Value::Number).unwrap_or(Value::Null),
        Variant::String(s) => s.value().clone().map(Value::String).unwrap_or(Value::Null),
        Variant::DateTime(d) => json!(d.to_string()),
        Variant::Guid(g) => json!(g.to_string()),
        Variant::StatusCode(s) => json!(s.to_string()),
        Variant::ByteString(b) => b.value.as_ref().map(|bytes| json!(bytes)).unwrap_or(Value::Null),
        Variant::LocalizedText(t) => t.text.value().clone().map(Value::String).unwrap_or(Value::Null),
        Variant::QualifiedName(q) => q.name.value().clone().map(Value::String).unwrap_or(Value::Null),
        Variant::NodeId(n) => json!(n.to_string()),
        Variant::Variant(inner) => to_json(inner),
        Variant::Array(a) => Value::Array(a.values.iter().map(to_json).collect()),
        other => json!(format!("{other:?}")),
    }
}

/// JSON -> one OPC UA scalar of the given type. A value the type cannot hold is an error.
fn scalar(v: &Value, ty: VariantScalarTypeId) -> Result<Variant, Error> {
    use VariantScalarTypeId as T;
    let no = || Error::new(format!("{v} cannot be written as {ty}"));
    let int = |lo: f64, hi: f64| {
        let x = v.as_f64().ok_or_else(no)?;
        if x.fract() != 0.0 || x < lo || x > hi {
            Err(no())
        } else {
            Ok(x)
        }
    };
    // a whole number written as a float (20.0), from `lo` up to but not including `hi`
    let whole = |lo: f64, hi: f64| v.as_f64().filter(|x| !v.is_i64() && !v.is_u64() && x.fract() == 0.0 && *x >= lo && *x < hi);
    Ok(match ty {
        T::Boolean => Variant::Boolean(v.as_bool().ok_or_else(no)?),
        T::SByte => Variant::SByte(int(i8::MIN as f64, i8::MAX as f64)? as i8),
        T::Byte => Variant::Byte(int(0.0, u8::MAX as f64)? as u8),
        T::Int16 => Variant::Int16(int(i16::MIN as f64, i16::MAX as f64)? as i16),
        T::UInt16 => Variant::UInt16(int(0.0, u16::MAX as f64)? as u16),
        T::Int32 => Variant::Int32(int(i32::MIN as f64, i32::MAX as f64)? as i32),
        T::UInt32 => Variant::UInt32(int(0.0, u32::MAX as f64)? as u32),
        // an integer as it is (an f64 does not hold every one of them); 5.0 is 5 here as for the smaller types
        T::Int64 => Variant::Int64(v.as_i64().or_else(|| whole(-9223372036854775808.0, 9223372036854775808.0).map(|x| x as i64)).ok_or_else(no)?),
        T::UInt64 => Variant::UInt64(v.as_u64().or_else(|| whole(0.0, 18446744073709551616.0).map(|x| x as u64)).ok_or_else(no)?),
        T::Float => {
            let x = v.as_f64().ok_or_else(no)?;
            // too large for a Float, or so small that it would be written as 0
            if x.abs() > f32::MAX as f64 || x != 0.0 && x as f32 == 0.0 {
                return Err(no());
            }
            Variant::Float(x as f32)
        }
        T::Double => Variant::Double(v.as_f64().ok_or_else(no)?),
        T::String => Variant::String(v.as_str().ok_or_else(no)?.into()),
        _ => return Err(no()),
    })
}

/// JSON -> OPC UA value of a known element type; a JSON list becomes an array of that type. Nothing is rounded, cut
/// or converted between kinds: 40000 is no Int16, 1.5 no Int32, "5" no number, 1 no Boolean. A whole number may be
/// written with a fraction of zero (20.0 as an Int16 is 20).
pub fn from_json(v: &Value, ty: VariantScalarTypeId) -> Result<Variant, Error> {
    match v {
        Value::Array(items) => {
            let values = items.iter().map(|i| scalar(i, ty)).collect::<Result<Vec<Variant>, Error>>()?;
            Array::new(ty, values).map(|a| Variant::Array(Box::new(a))).map_err(|e| Error::new(format!("{e:?}")))
        }
        one => scalar(one, ty),
    }
}

/// Without a declared type: the plainest type that holds the value.
pub(crate) fn guessed(v: &Value) -> Result<Variant, Error> {
    let ty = match v {
        Value::Bool(_) => VariantScalarTypeId::Boolean,
        Value::String(_) => VariantScalarTypeId::String,
        Value::Number(n) if n.is_f64() => VariantScalarTypeId::Double,
        Value::Number(_) => VariantScalarTypeId::Int32,
        Value::Array(a) if !a.is_empty() => {
            let vs = a.iter().map(guessed).collect::<Result<Vec<_>, _>>()?;
            let ty = vs[0].scalar_type_id().ok_or_else(|| Error::new("lists of lists cannot be sent"))?;
            return Array::new(ty, vs).map(|a| Variant::Array(Box::new(a))).map_err(|_| Error::new("a list must hold values of one type"));
        }
        other => return Err(Error::new(format!("{other} cannot be sent"))),
    };
    scalar(v, ty)
}

pub(crate) fn element_type(v: &Variant) -> Option<VariantScalarTypeId> {
    match v {
        Variant::Array(a) => Some(a.value_type),
        other => other.scalar_type_id(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opcua::types::NodeId;
    use VariantScalarTypeId as T;

    #[test]
    fn values_to_json() {
        assert_eq!(to_json(&Variant::Double(21.5)), json!(21.5));
        assert_eq!(to_json(&Variant::Float(0.1)), json!(0.1));
        assert_eq!(to_json(&Variant::Int16(-3)), json!(-3));
        assert_eq!(to_json(&Variant::UInt64(u64::MAX)), json!(u64::MAX));
        assert_eq!(to_json(&Variant::Boolean(true)), json!(true));
        assert_eq!(to_json(&Variant::String("ok".into())), json!("ok"));
        assert_eq!(to_json(&Variant::Empty), Value::Null);
        assert_eq!(to_json(&Variant::Double(f64::NAN)), Value::Null);
        assert_eq!(to_json(&from_json(&json!([1, 2, 3]), T::Int32).unwrap()), json!([1, 2, 3]));
        assert_eq!(to_json(&Variant::NodeId(Box::new(NodeId::new(2, "Line1.Speed")))), json!("ns=2;s=Line1.Speed"));
    }

    #[test]
    fn json_becomes_the_type_the_node_has() {
        assert_eq!(from_json(&json!(5), T::Double), Ok(Variant::Double(5.0)));
        assert_eq!(from_json(&json!(5), T::Float), Ok(Variant::Float(5.0)));
        assert_eq!(from_json(&json!(5.0), T::Int16), Ok(Variant::Int16(5)));
        assert_eq!(from_json(&json!(255), T::Byte), Ok(Variant::Byte(255)));
        assert_eq!(from_json(&json!(true), T::Boolean), Ok(Variant::Boolean(true)));
        assert_eq!(from_json(&json!("left"), T::String), Ok(Variant::String("left".into())));
        assert_eq!(from_json(&json!(u64::MAX), T::UInt64), Ok(Variant::UInt64(u64::MAX)));
        assert!(matches!(from_json(&json!([true, false]), T::Boolean), Ok(Variant::Array(a)) if a.values.len() == 2 && a.value_type == T::Boolean));
    }

    #[test]
    fn values_the_type_cannot_hold_are_refused() {
        for (v, ty) in [
            (json!(256), T::Byte),
            (json!(-1), T::UInt16),
            (json!(40000), T::Int16),
            (json!(1.5), T::Int32),
            (json!(1e39), T::Float),
            (json!("5"), T::Int32),
            (json!(1), T::Boolean),
            (json!(5), T::String),
            (json!(-1), T::UInt64),
            (json!("now"), T::DateTime),
            (json!([1, "a"]), T::Int32),
        ] {
            let e = from_json(&v, ty).expect_err(&format!("{v} as {ty} must be refused"));
            assert!(e.may_retry(), "refused before anything is sent");
        }
    }

    /// 20.0 is what a scaled reading or a computed value looks like: a whole number, for every integer type.
    #[test]
    fn a_whole_number_written_as_a_float_fits_the_64_bit_types_too() {
        assert_eq!(from_json(&json!(5.0), T::Int32), Ok(Variant::Int32(5)));
        assert_eq!(from_json(&json!(5.0), T::Int64), Ok(Variant::Int64(5)));
        assert_eq!(from_json(&json!(-20.0), T::Int64), Ok(Variant::Int64(-20)));
        assert_eq!(from_json(&json!(5.0), T::UInt64), Ok(Variant::UInt64(5)));
        assert_eq!(from_json(&json!([1.0, 2]), T::Int64).map(|v| to_json(&v)), Ok(json!([1, 2])));
        assert_eq!(from_json(&json!(i64::MIN), T::Int64), Ok(Variant::Int64(i64::MIN)));
        assert_eq!(from_json(&json!(-9223372036854775808.0), T::Int64), Ok(Variant::Int64(i64::MIN)));
        for (v, ty) in [
            (json!(5.5), T::Int64),
            (json!(5.5), T::UInt64),
            (json!(-1.0), T::UInt64),
            (json!(9223372036854775808.0), T::Int64),
            (json!(1e19), T::Int64),
            (json!(18446744073709551616.0), T::UInt64),
            (json!(u64::MAX), T::Int64),
            (json!(-1e300), T::Int64),
        ] {
            assert!(from_json(&v, ty).is_err(), "{v} as {ty} must be refused");
        }
    }

    /// A value that is not 0 must not be written as 0.
    #[test]
    fn a_value_too_small_for_a_float_is_refused() {
        for v in [json!(1e-60), json!(-1e-60), json!([1.5, 1e-60])] {
            assert!(from_json(&v, T::Float).is_err(), "{v} would be written as 0");
        }
        assert_eq!(from_json(&json!(0), T::Float), Ok(Variant::Float(0.0)));
        assert_eq!(from_json(&json!(0.0), T::Float), Ok(Variant::Float(0.0)));
        assert_eq!(from_json(&json!(1e-40), T::Float), Ok(Variant::Float(1e-40)), "a subnormal is still a number");
        assert_eq!(from_json(&json!(1e-60), T::Double), Ok(Variant::Double(1e-60)));
    }

    #[test]
    fn undeclared_inputs_take_the_plainest_type() {
        assert_eq!(guessed(&json!(5)), Ok(Variant::Int32(5)));
        assert_eq!(guessed(&json!(5.5)), Ok(Variant::Double(5.5)));
        assert_eq!(guessed(&json!("a")), Ok(Variant::String("a".into())));
        assert!(matches!(guessed(&json!([1, 2])), Ok(Variant::Array(a)) if a.value_type == T::Int32));
        assert!(guessed(&json!([1, "a"])).is_err() && guessed(&json!({"a": 1})).is_err() && guessed(&Value::Null).is_err());
    }

    #[test]
    fn every_scalar_goes_to_json_and_back_unchanged() {
        let mut x = 0x0BAD_CAFE_F00D_0001u64;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..20_000 {
            let b = next();
            let mut values = vec![
                Variant::Boolean(b & 1 == 0),
                Variant::SByte(b as i8),
                Variant::Byte(b as u8),
                Variant::Int16(b as i16),
                Variant::UInt16(b as u16),
                Variant::Int32(b as i32),
                Variant::UInt32(b as u32),
                Variant::Int64(b as i64),
                Variant::UInt64(b),
                Variant::String(format!("s{b:x}").into()),
            ];
            let (f, d) = (f32::from_bits(b as u32), f64::from_bits(b));
            if f.is_finite() {
                values.push(Variant::Float(f));
            }
            if d.is_finite() {
                values.push(Variant::Double(d));
            }
            for v in values {
                let ty = v.scalar_type_id().unwrap();
                assert_eq!(from_json(&to_json(&v), ty), Ok(v.clone()), "{ty}");
            }
        }
    }

    #[test]
    fn lists_keep_their_element_type() {
        for ty in [T::Boolean, T::Byte, T::Int16, T::UInt32, T::Int64, T::Float, T::Double, T::String] {
            let items = match ty {
                T::Boolean => json!([true, false]),
                T::String => json!(["a", "b"]),
                T::Float | T::Double => json!([1.5, -2.25]),
                _ => json!([1, 2, 3]),
            };
            let v = from_json(&items, ty).unwrap();
            assert_eq!(element_type(&v), Some(ty));
            assert_eq!(to_json(&v), items);
        }
        assert!(matches!(from_json(&json!([]), T::Int32), Ok(Variant::Array(a)) if a.values.is_empty() && a.value_type == T::Int32), "an empty list keeps the node's type");
    }
}
