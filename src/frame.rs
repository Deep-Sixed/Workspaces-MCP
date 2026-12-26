//! Bounded newline-delimited JSON, used on worker pipes and client sockets.

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::io::{self, BufRead, Read};

#[derive(Debug, PartialEq)]
pub enum Line {
    Data(Vec<u8>),
    TooLong,
    /// The stream ended in the middle of a line.
    Truncated,
    Eof,
}

pub fn read_line(reader: &mut impl BufRead, max: usize) -> io::Result<Line> {
    let mut buf = Vec::new();
    reader
        .by_ref()
        .take(max as u64 + 1)
        .read_until(b'\n', &mut buf)?;
    if buf.last() == Some(&b'\n') {
        buf.pop();
        return Ok(Line::Data(buf));
    }
    Ok(match buf.len() {
        0 => Line::Eof,
        n if n > max => Line::TooLong,
        _ => Line::Truncated,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    Control,
    Mcp,
    ApiProxy,
    Relay,
}

/// Duplicate and unknown fields are both errors.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope<'a> {
    pub channel: Channel,
    pub id: u64,
    #[serde(borrow)]
    pub payload: &'a RawValue,
}

#[derive(Serialize)]
struct Outgoing<'a, T> {
    channel: Channel,
    id: u64,
    payload: &'a T,
}

pub fn encode<T: Serialize>(
    channel: Channel,
    id: u64,
    payload: &T,
    max: usize,
) -> Result<Vec<u8>, &'static str> {
    let mut out = serde_json::to_vec(&Outgoing {
        channel,
        id,
        payload,
    })
    .map_err(|_| "cannot encode frame")?;
    if out.len() > max {
        return Err("message is too large");
    }
    out.push(b'\n');
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_bounded() {
        let mut r = &b"abcd\n\nabcde\n"[..];
        assert_eq!(read_line(&mut r, 4).unwrap(), Line::Data(b"abcd".to_vec()));
        assert_eq!(read_line(&mut r, 4).unwrap(), Line::Data(vec![]));
        assert_eq!(read_line(&mut r, 4).unwrap(), Line::TooLong);
        assert_eq!(read_line(&mut &b"ab"[..], 4).unwrap(), Line::Truncated);
        assert_eq!(read_line(&mut &b""[..], 4).unwrap(), Line::Eof);
    }

    #[test]
    fn ambiguous_envelopes_are_rejected() {
        let ok = |s: &str| serde_json::from_str::<Envelope>(s).is_ok();
        assert!(ok(r#"{"channel":"mcp","id":1,"payload":{}}"#));
        assert!(!ok(r#"{"channel":"mcp","id":1,"id":2,"payload":{}}"#));
        assert!(!ok(
            r#"{"channel":"mcp","id":1,"payload":{},"workspace":"b"}"#
        ));
        assert!(!ok(r#"{"channel":"other","id":1,"payload":{}}"#));
        assert!(!ok(r#"{"channel":"mcp","id":"1","payload":{}}"#));
        assert!(!ok(r#"{"channel":"mcp","id":1,"payload":{}} x"#));
    }
}
