use super::*;
use std::borrow::Cow;

// Match json.loads(bytes) without allocating for ordinary UTF-8.
pub fn utf8(data: &[u8]) -> Option<Cow<'_, [u8]>> {
    let (width, le, skip) = match data {
        [0, 0, 254, 255, ..] => (4, false, 4),
        [255, 254, 0, 0, ..] => (4, true, 4),
        [0, 0, 0, _, ..] => (4, false, 0),
        [_, 0, 0, 0, ..] => (4, true, 0),
        [254, 255, ..] => (2, false, 2),
        [255, 254, ..] => (2, true, 2),
        [0, _, ..] => (2, false, 0),
        [_, 0, ..] => (2, true, 0),
        _ => {
            return Some(Cow::Borrowed(
                data.strip_prefix(&[239, 187, 191]).unwrap_or(data),
            ))
        }
    };
    let chunks = data[skip..].chunks_exact(width);
    if !chunks.remainder().is_empty() {
        return None;
    }
    let mut out = String::new();
    if width == 2 {
        for ch in char::decode_utf16(chunks.map(|b| {
            if le {
                u16::from_le_bytes([b[0], b[1]])
            } else {
                u16::from_be_bytes([b[0], b[1]])
            }
        })) {
            out.push(ch.ok()?);
        }
    } else {
        for b in chunks {
            let n = b.try_into().ok()?;
            out.push(char::from_u32(if le {
                u32::from_le_bytes(n)
            } else {
                u32::from_be_bytes(n)
            })?);
        }
    }
    Some(Cow::Owned(out.into_bytes()))
}
pub fn equivalent(a: &Value, b: &Value) -> bool {
    if a == b {
        return true;
    }
    match (a, b) {
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(x, y)| equivalent(x, y))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(k, x)| b.get(k).is_some_and(|y| equivalent(x, y)))
        }
        (Value::Bool(x), Value::Number(n)) | (Value::Number(n), Value::Bool(x)) => {
            n.as_f64() == Some(u8::from(*x) as f64)
        }
        (Value::Number(x), Value::Number(y)) => {
            let float = |n: &serde_json::Number| n.as_str().contains(['.', 'e', 'E']);
            match (float(x), float(y)) {
                (false, false) => false,
                (true, true) => x.as_f64().zip(y.as_f64()).is_some_and(|(x, y)| x == y),
                _ => {
                    let (f, i) = if float(x) { (x, y) } else { (y, x) };
                    f.as_f64()
                        .is_some_and(|n| n.fract() == 0.0 && format!("{n:.0}") == i.as_str())
                }
            }
        }
        _ => false,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn numeric_identity() {
        let id = |s: &str| serde_json::from_str::<Value>(s).unwrap();
        assert!(!equivalent(
            &id("18446744073709551618"),
            &id("18446744073709551619")
        ));
        assert!(equivalent(&id("[1,2.0]"), &id("[true,2]")));
        assert!(!equivalent(
            &id("9007199254740993"),
            &id("9007199254740992.0")
        ));
    }
    #[test]
    fn encodings() {
        assert_eq!(utf8(&[0, 0, 0, 123, 0, 0, 0, 125]).unwrap().as_ref(), b"{}");
        assert!(utf8(&[255, 254, 123]).is_none());
    }
}
