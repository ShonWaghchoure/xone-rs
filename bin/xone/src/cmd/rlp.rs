//! `xone rlp decode|encode`: inspect or build RLP offline. No datadir, no network.

use std::io::Read;

use alloy_primitives::hex;
use alloy_rlp::Header;
use clap::ArgMatches;
use serde_json::Value;
use std::process::ExitCode;

use super::fail;

const MAX_DEPTH: usize = 64;

fn input(m: &ArgMatches, name: &str) -> Result<String, String> {
    let v = m.get_one::<String>(name).map_or("-", String::as_str);
    if v != "-" {
        return Ok(v.to_string());
    }
    let mut s = String::new();
    std::io::stdin()
        .read_to_string(&mut s)
        .map_err(|e| e.to_string())?;
    Ok(s)
}

/// One RLP item to nested JSON: a string is `0x` hex, a list is an array.
pub(crate) fn decode(buf: &mut &[u8], depth: usize) -> Result<Value, String> {
    if depth > MAX_DEPTH {
        return Err(format!("nesting deeper than {MAX_DEPTH}"));
    }
    let h = Header::decode(buf).map_err(|e| e.to_string())?;
    if h.payload_length > buf.len() {
        return Err("truncated RLP".into());
    }
    let (mut payload, rest) = buf.split_at(h.payload_length);
    *buf = rest;
    if !h.list {
        return Ok(Value::String(format!("0x{}", hex::encode(payload))));
    }
    let mut items = Vec::new();
    while !payload.is_empty() {
        items.push(decode(&mut payload, depth + 1)?);
    }
    Ok(Value::Array(items))
}

pub(crate) fn encode(v: &Value, depth: usize, out: &mut Vec<u8>) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err(format!("nesting deeper than {MAX_DEPTH}"));
    }
    match v {
        Value::String(s) => {
            let b = hex::decode(s).map_err(|e| format!("bad hex {s:?}: {e}"))?;
            alloy_rlp::Encodable::encode(&b[..], out);
        }
        Value::Array(a) => {
            let mut body = Vec::new();
            for x in a {
                encode(x, depth + 1, &mut body)?;
            }
            Header {
                list: true,
                payload_length: body.len(),
            }
            .encode(out);
            out.extend(body);
        }
        _ => return Err("only hex strings and arrays are allowed".into()),
    }
    Ok(())
}

fn run(m: &ArgMatches) -> Result<String, String> {
    match m.subcommand() {
        Some(("decode", s)) => {
            let raw =
                hex::decode(input(s, "input")?.trim()).map_err(|e| format!("bad hex: {e}"))?;
            let mut b = &raw[..];
            let v = decode(&mut b, 0)?;
            if !b.is_empty() {
                return Err(format!("{} trailing bytes after the item", b.len()));
            }
            Ok(v.to_string())
        }
        Some(("encode", s)) => {
            let v: Value =
                serde_json::from_str(input(s, "input")?.trim()).map_err(|e| e.to_string())?;
            let mut out = Vec::new();
            encode(&v, 0, &mut out)?;
            Ok(format!("0x{}", hex::encode(out)))
        }
        _ => Err("use decode or encode".into()),
    }
}

pub fn rlp(m: &ArgMatches) -> ExitCode {
    match run(m) {
        Ok(s) => {
            println!("{s}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_bad_input() {
        let v: Value = serde_json::from_str(r#"["0x01",["0x","0xdeadbeef"],"0x"]"#).unwrap();
        let mut o = Vec::new();
        encode(&v, 0, &mut o).unwrap();
        let mut b = &o[..];
        assert_eq!(decode(&mut b, 0).unwrap(), v);
        assert!(b.is_empty());
        // truncated: list header says 5 bytes, 1 follows
        assert!(decode(&mut &[0xc5u8, 0x01][..], 0).is_err());
        // too deep
        let mut deep = vec![0xc0u8];
        for _ in 0..100 {
            let mut n = Vec::new();
            Header {
                list: true,
                payload_length: deep.len(),
            }
            .encode(&mut n);
            n.extend(&deep);
            deep = n;
        }
        assert!(decode(&mut &deep[..], 0).is_err());
        assert!(encode(&Value::Null, 0, &mut Vec::new()).is_err());
    }
}
