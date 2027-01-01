//! Shared HTTP/1.1 wire reader powered by `httparse`.
//!
//! Single implementation used by both the outbound DLP/Broker proxy (`src/proxy/http.rs`)
//! and the remote HTTP/SSE MCP proxy (`src/mcp_http/inspect.rs`) to eliminate duplicate
//! hand-rolled parsers and guarantee bounded header/body limits + chunked decoding.

use std::io::{BufRead, BufReader, Read};
use std::net::TcpStream;

use anyhow::{bail, Result};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_HEADERS: usize = 64;

pub struct HttpWireRequest {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub enum HttpReadOutcome {
    Eof,
    Malformed,
    TooLarge,
    Ready(HttpWireRequest),
}

/// Read and parse a single HTTP/1.1 request from `client` using `httparse` with strict
/// header and body bounds (supports both `Content-Length` and `Transfer-Encoding: chunked`).
pub fn read_http1_request(
    client: &mut TcpStream,
    max_body_bytes: usize,
) -> Result<HttpReadOutcome> {
    read_http1_from_reader(client.try_clone()?, max_body_bytes)
}

/// Core transport-agnostic HTTP/1.1 reader (also testable in-memory without loopback sockets).
pub fn read_http1_from_reader<R: Read>(
    stream: R,
    max_body_bytes: usize,
) -> Result<HttpReadOutcome> {
    let mut reader = BufReader::new(stream);
    let mut raw_head = Vec::with_capacity(1024);

    loop {
        let mut line = Vec::new();
        let n = reader.read_until(b'\n', &mut line)?;
        if n == 0 {
            return Ok(if raw_head.is_empty() {
                HttpReadOutcome::Eof
            } else {
                HttpReadOutcome::Malformed
            });
        }
        raw_head.extend_from_slice(&line);
        if raw_head.len() > MAX_HEADER_BYTES {
            return Ok(HttpReadOutcome::TooLarge);
        }
        if raw_head.ends_with(b"\r\n\r\n") || raw_head.ends_with(b"\n\n") {
            break;
        }
    }

    let mut parsed_headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut parsed_headers);
    match req.parse(&raw_head) {
        Ok(httparse::Status::Complete(_)) => {}
        _ => return Ok(HttpReadOutcome::Malformed),
    }

    let (Some(method), Some(path)) = (req.method, req.path) else {
        return Ok(HttpReadOutcome::Malformed);
    };

    let mut headers = Vec::with_capacity(req.headers.len());
    let mut content_length: usize = 0;
    let mut is_chunked = false;

    for h in req.headers.iter() {
        let key = h.name.trim().to_string();
        let val = String::from_utf8_lossy(h.value).trim().to_string();
        if key.eq_ignore_ascii_case("content-length") {
            let Ok(cl) = val.parse::<usize>() else {
                return Ok(HttpReadOutcome::Malformed);
            };
            content_length = cl;
        } else if key.eq_ignore_ascii_case("transfer-encoding")
            && val.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        }
        headers.push((key, val));
    }

    let body = if is_chunked {
        match read_chunked_body(&mut reader, max_body_bytes)? {
            Some(b) => b,
            None => return Ok(HttpReadOutcome::TooLarge),
        }
    } else if content_length > 0 {
        if content_length > max_body_bytes {
            return Ok(HttpReadOutcome::TooLarge);
        }
        let mut buf = vec![0u8; content_length];
        reader.read_exact(&mut buf)?;
        buf
    } else {
        Vec::new()
    };

    Ok(HttpReadOutcome::Ready(HttpWireRequest {
        method: method.to_string(),
        path: path.to_string(),
        headers,
        body,
    }))
}

fn read_chunked_body<R: BufRead>(reader: &mut R, max_bytes: usize) -> Result<Option<Vec<u8>>> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        if reader.read_line(&mut size_line)? == 0 {
            break;
        }
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| anyhow::anyhow!("invalid chunk size '{size_hex}'"))?;
        if chunk_len == 0 {
            let mut trailer = String::new();
            let _ = reader.read_line(&mut trailer);
            break;
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Ok(None);
        }
        let start = out.len();
        out.resize(start + chunk_len, 0);
        reader.read_exact(&mut out[start..])?;
        let mut crlf = [0u8; 2];
        let _ = reader.read_exact(&mut crlf);
    }
    Ok(Some(out))
}

#[allow(dead_code)]
pub fn validate_http_target(target: &str) -> Result<()> {
    if target.trim().is_empty() || target.contains(['\r', '\n']) {
        bail!("invalid HTTP target");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn httparse_reader_handles_content_length_chunked_and_bounds() {
        let chunked = b"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        match read_http1_from_reader(Cursor::new(chunked.as_slice()), 1024).unwrap() {
            HttpReadOutcome::Ready(req) => {
                assert_eq!(req.method, "POST");
                assert_eq!(req.path, "/v1/messages");
                assert_eq!(req.body, b"hello");
            }
            _ => panic!("expected Ready outcome for chunked request"),
        }

        let fixed = b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n{}";
        match read_http1_from_reader(Cursor::new(fixed.as_slice()), 1024).unwrap() {
            HttpReadOutcome::Ready(req) => assert_eq!(req.body, b"{}"),
            _ => panic!("expected Ready outcome for fixed-length request"),
        }

        let too_big = b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 9999\r\n\r\n";
        assert!(matches!(
            read_http1_from_reader(Cursor::new(too_big.as_slice()), 64).unwrap(),
            HttpReadOutcome::TooLarge
        ));

        assert!(matches!(
            read_http1_from_reader(Cursor::new(b"".as_slice()), 64).unwrap(),
            HttpReadOutcome::Eof
        ));
    }
}
