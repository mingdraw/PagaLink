//! Bounded HTTP/1 response parsing for the two pipelined HTTPS requests.
//! Only the first body needs draining to reach the second status line.
use crate::{Error, Result, probe::transport_failure, xml::MAX_XML_BYTES};
use std::io::{BufRead, BufReader, Read};
use zeroize::Zeroizing;

const STAGE: &str = "tunnel_token";
const MAX_HEADERS: usize = 32 * 1024;
const INVALID: Error = Error::Response(STAGE);

fn line(input: &mut impl BufRead, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(Vec::new());
    input
        .take(limit as u64)
        .read_until(b'\n', &mut buf)
        .map_err(|err| transport_failure(&err))?;
    if !buf.ends_with(b"\r\n") {
        return Err(INVALID);
    }
    Ok(buf)
}

fn skip(input: &mut impl BufRead, mut len: usize) -> Result<()> {
    while len > 0 {
        let available = input
            .fill_buf()
            .map_err(|err| transport_failure(&err))?
            .len();
        if available == 0 {
            return Err(INVALID);
        }
        let chunk = available.min(len);
        input.consume(chunk);
        len -= chunk;
    }
    Ok(())
}

fn chunks(input: &mut impl BufRead) -> Result<()> {
    let mut remaining = MAX_XML_BYTES;
    let mut metadata = MAX_HEADERS;
    loop {
        let header = line(input, metadata)?;
        metadata -= header.len();
        let (len, used) = match httparse::parse_chunk_size(&header).map_err(|_| INVALID)? {
            httparse::Status::Complete((used, len)) => {
                (usize::try_from(len).map_err(|_| INVALID)?, used)
            }
            httparse::Status::Partial => return Err(INVALID),
        };
        if used != header.len() || len > remaining {
            return Err(INVALID);
        }
        if len == 0 {
            // Bounded trailers. Never use their contents as response headers.
            loop {
                let trailer = line(input, metadata)?;
                metadata -= trailer.len();
                if trailer.len() == 2 {
                    return Ok(());
                }
            }
        }
        remaining -= len;
        skip(input, len)?;
        if line(input, 2)?.as_slice() != b"\r\n" {
            return Err(INVALID);
        }
    }
}

fn response(input: &mut impl BufRead, first: bool) -> Result<()> {
    let mut buf = Zeroizing::new(Vec::new());
    loop {
        let field = line(input, MAX_HEADERS - buf.len())?;
        buf.extend_from_slice(&field);
        if field.len() == 2 {
            break;
        }
    }
    let mut fields = [httparse::EMPTY_HEADER; 96];
    let mut head = httparse::Response::new(&mut fields);
    if !matches!(head.parse(&buf), Ok(httparse::Status::Complete(n)) if n == buf.len()) {
        return Err(INVALID);
    }
    let status = head.code.ok_or(INVALID)?;
    if !(200..300).contains(&status) {
        return Err(Error::Http(STAGE, status));
    }
    if !first {
        return Ok(());
    }

    let mut length = None;
    let mut chunked = false;
    for header in head.headers.iter() {
        if header.name.eq_ignore_ascii_case("content-length") {
            if length.is_some() || !header.value.iter().all(u8::is_ascii_digit) {
                return Err(INVALID);
            }
            let n = std::str::from_utf8(header.value)
                .map_err(|_| INVALID)?
                .parse::<usize>()
                .map_err(|_| INVALID)?;
            length = Some(n);
        } else if header.name.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !header.value.eq_ignore_ascii_case(b"chunked") {
                return Err(INVALID);
            }
            chunked = true;
        }
    }
    match (length, chunked) {
        (Some(n), false) if n <= MAX_XML_BYTES => skip(input, n),
        (None, true) => chunks(input),
        (None, false) if status == 204 => Ok(()),
        _ => Err(INVALID),
    }
}

pub(crate) fn verify(input: impl Read) -> Result<()> {
    let mut reader = BufReader::new(input);
    response(&mut reader, true)?;
    response(&mut reader, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_framed_responses_and_rejects_either_denial() {
        let ok = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody";
        let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\n";
        let denied = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
        for first in [ok, chunked] {
            assert!(verify(format!("{first}{ok}").as_bytes()).is_ok());
            assert!(matches!(
                verify(format!("{first}{denied}").as_bytes()),
                Err(Error::Http(STAGE, 403))
            ));
        }
        assert!(matches!(
            verify(denied.as_bytes()),
            Err(Error::Http(STAGE, 403))
        ));
    }

    #[test]
    fn rejects_truncated_ambiguous_and_oversized_responses() {
        for first in [
            "HTTP/1.",
            "NOT-HTTP\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nx",
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFFFFFFFFF\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 9999999\r\n\r\n",
        ] {
            assert!(verify(format!("{first}HTTP/1.1 200 OK\r\n\r\n").as_bytes()).is_err());
        }
        assert!(verify(vec![b'x'; MAX_HEADERS + 1].as_slice()).is_err());
    }
}
