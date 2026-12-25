//! A bounded HTTP/1.1 exchange on the same verified TLS origin. Keep unread
//! bytes buffered across the switch to the VPN framing protocol.
use crate::{Connection, Gateway};
use pagalink_contracts::{Fault, Profile, Result};
use pagalink_transport::Prompts;
use std::{collections::BTreeMap, fmt::Write, time::Duration};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    time::timeout,
};
use zeroize::Zeroizing;

pub type Socket = BufReader<Connection>;
const LIMIT: usize = 1024 * 1024;
const HEADER: usize = 64 * 1024;

pub struct Response {
    pub status: u16,
    headers: Vec<(String, Zeroizing<String>)>,
    pub body: Zeroizing<Vec<u8>>,
}

impl Response {
    pub fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    pub fn one(&self, name: &str) -> Result<Option<&str>> {
        let mut matching = self
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name));
        let first = matching.next().map(|(_, s)| s.as_str());
        if matching.next().is_some() {
            return Err(Fault::GatewayTransfer);
        }
        Ok(first)
    }
    pub fn text(&self) -> Result<&str> {
        std::str::from_utf8(&self.body).map_err(|_| Fault::GatewayTransfer)
    }
    pub fn ok(&self) -> Result<()> {
        match self.status {
            200 => Ok(()),
            401 | 403 => Err(Fault::Authentication),
            300..=399 => Err(Fault::LoginForm),
            _ => Err(Fault::GatewayTransfer),
        }
    }
}

async fn line(
    r: &mut (impl AsyncBufRead + Unpin),
    remaining: &mut usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut data = Zeroizing::new(Vec::new());
    let read = r
        .take(*remaining as u64)
        .read_until(b'\n', &mut data)
        .await
        .map_err(|_| Fault::GatewayTransfer)?;
    if !data.ends_with(b"\r\n") {
        return Err(Fault::GatewayTransfer);
    }
    *remaining -= read;
    data.truncate(read - 2);
    Ok(data)
}

pub async fn headers(r: &mut (impl AsyncBufRead + Unpin)) -> Result<Response> {
    let mut buf = Zeroizing::new(Vec::new());
    let mut remaining = HEADER;
    loop {
        let next = line(r, &mut remaining).await?;
        buf.extend_from_slice(&next);
        buf.extend_from_slice(b"\r\n");
        if next.is_empty() {
            break;
        }
    }
    let mut scratch = vec![httparse::EMPTY_HEADER; 1024];
    let mut reply = httparse::Response::new(&mut scratch);
    if !reply
        .parse(&buf)
        .map_err(|_| Fault::GatewayTransfer)?
        .is_complete()
    {
        return Err(Fault::GatewayTransfer);
    }
    let mut fields = vec![];
    for h in reply.headers.iter() {
        let value = std::str::from_utf8(h.value).map_err(|_| Fault::GatewayTransfer)?;
        fields.push((
            h.name.to_ascii_lowercase(),
            Zeroizing::new(value.trim().to_owned()),
        ));
    }
    Ok(Response {
        status: reply.code.ok_or(Fault::GatewayTransfer)?,
        headers: fields,
        body: Zeroizing::new(Vec::new()),
    })
}

/// Returns true if a new request may reuse this connection.
async fn read_body(r: &mut (impl AsyncBufRead + Unpin), reply: &mut Response) -> Result<bool> {
    let close = reply
        .values("connection")
        .flat_map(|v| v.split(','))
        .any(|v| v.trim().eq_ignore_ascii_case("close"));
    let len = reply
        .one("content-length")?
        .map(|v| v.parse::<usize>().map_err(|_| Fault::GatewayTransfer))
        .transpose()?;
    if let Some(encoding) = reply.one("transfer-encoding")? {
        if len.is_some() || !encoding.eq_ignore_ascii_case("chunked") {
            return Err(Fault::GatewayTransfer);
        }
        let mut total = HEADER;
        loop {
            let raw = line(r, &mut total).await?;
            // Some SSL VPN portals pad the hex size before CRLF or a chunk
            // extension. Only allow horizontal padding after the digits.
            let token = raw.split(|&b| b == b';').next().unwrap();
            let hex = std::str::from_utf8(token)
                .map_err(|_| Fault::GatewayTransfer)?
                .trim_end_matches([' ', '\t']);
            if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(Fault::GatewayTransfer);
            }
            let size = usize::from_str_radix(hex, 16).map_err(|_| Fault::GatewayTransfer)?;
            if size == 0 {
                while !line(r, &mut total).await?.is_empty() {}
                break;
            }
            let before = reply.body.len();
            if size > LIMIT - before {
                return Err(Fault::GatewayTransfer);
            }
            reply.body.resize(before + size, 0);
            r.read_exact(&mut reply.body[before..]).await?;
            if r.read_u16().await? != 0x0d0a {
                return Err(Fault::GatewayTransfer);
            }
        }
    } else if let Some(size) = len {
        if size > LIMIT {
            return Err(Fault::GatewayTransfer);
        }
        reply.body.resize(size, 0);
        r.read_exact(&mut reply.body).await?;
    } else if !matches!(reply.status, 204 | 304) {
        r.take((LIMIT + 1) as u64)
            .read_to_end(&mut reply.body)
            .await?;
        if reply.body.len() > LIMIT {
            return Err(Fault::GatewayTransfer);
        }
        return Ok(false);
    }
    Ok(!close)
}

pub struct Portal {
    gateway: Gateway,
    agent: &'static str,
    cookies: BTreeMap<String, Zeroizing<String>>,
    socket: Option<Socket>,
}

impl Portal {
    pub async fn new(profile: &Profile, prompts: &Prompts, agent: &'static str) -> Result<Self> {
        let (gateway, socket) = Gateway::login(profile, prompts).await?;
        Ok(Self {
            gateway,
            agent,
            cookies: BTreeMap::new(),
            socket: Some(BufReader::new(socket)),
        })
    }
    pub fn origin(&self) -> String {
        let ep = self.gateway.endpoint();
        if ep.port == 443 {
            format!("https://{}", ep.host)
        } else {
            format!("https://{ep}")
        }
    }
    pub fn cookie(&self, name: &str) -> Option<&str> {
        self.cookies.get(name).map(|s| s.as_str())
    }
    pub fn set_cookie(&mut self, name: &str, value: &str) -> Result<()> {
        if name.is_empty()
            || name.len() > 128
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            || value.len() > 16384
            || !value.bytes().all(|b| b.is_ascii_graphic() && b != b';')
        {
            return Err(Fault::GatewayTransfer);
        }
        if value.is_empty() || value.eq_ignore_ascii_case("deleted") {
            self.cookies.remove(name);
        } else {
            self.cookies
                .insert(name.to_owned(), Zeroizing::new(value.to_owned()));
        }
        if self.cookies.len() > 48 {
            return Err(Fault::GatewayTransfer);
        }
        Ok(())
    }
    pub fn disconnect(&mut self) {
        self.socket.take();
    }
    pub async fn take_socket(&mut self) -> Result<Socket> {
        match self.socket.take() {
            Some(s) => Ok(s),
            None => Ok(BufReader::new(self.gateway.connect().await?)),
        }
    }
    pub async fn send(
        &mut self,
        method: &str,
        path: &str,
        extra: &[(&str, &str)],
        body: &str,
    ) -> Result<Socket> {
        if !matches!(method, "GET" | "POST" | "CONNECT")
            || !path.starts_with('/')
            || path.starts_with("//")
            || path.len() > 2048
            || !path.bytes().all(|b| b.is_ascii_graphic() && b != b'\\')
            || body.len() > LIMIT
        {
            return Err(Fault::InvalidGateway);
        }
        let mut socket = self.take_socket().await?;
        let mut request = Zeroizing::new(format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: */*\r\n",
            &self.origin()[8..],
            self.agent
        ));
        if !self.cookies.is_empty() {
            request.push_str("Cookie: ");
            for (i, (name, value)) in self.cookies.iter().enumerate() {
                if i > 0 {
                    request.push_str("; ");
                }
                request.push_str(name);
                request.push('=');
                request.push_str(value);
            }
            request.push_str("\r\n");
        }
        for (name, value) in extra {
            if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                || value.chars().any(char::is_control)
            {
                return Err(Fault::Protocol);
            }
            write!(request, "{name}: {value}\r\n").unwrap();
        }
        if method == "POST" {
            write!(request, "Content-Length: {}\r\n", body.len()).unwrap();
        }
        request.push_str("\r\n");
        if request.len() > HEADER {
            return Err(Fault::GatewayTransfer);
        }
        request.push_str(body);
        socket
            .write_all(request.as_bytes())
            .await
            .map_err(|_| Fault::GatewayTransfer)?;
        socket.flush().await.map_err(|_| Fault::GatewayTransfer)?;
        Ok(socket)
    }

    pub async fn request(
        &mut self,
        method: &str,
        path: &str,
        extra: &[(&str, &str)],
        body: &str,
    ) -> Result<Response> {
        timeout(Duration::from_secs(15), async {
            let mut socket = self.send(method, path, extra, body).await?;
            let mut reply = headers(&mut socket).await?;
            let reuse = read_body(&mut socket, &mut reply).await?;
            for cookie in reply.values("set-cookie") {
                if let Some((k, v)) = cookie.split(';').next().unwrap().split_once('=') {
                    self.set_cookie(k.trim(), v.trim())?;
                }
            }
            if reuse {
                self.socket = Some(socket);
            }
            Ok(reply)
        })
        .await
        .map_err(|_| Fault::GatewayTimeout)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn padded_chunk_sizes_are_bounded_and_do_not_consume_the_next_response() {
        let mut input = &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0005    \r\nret=1\r\n4 \t;ext=x\r\n,ok=\r\n0  \r\n\r\nNEXT"[..];
        let mut response = headers(&mut input).await.unwrap();
        assert!(read_body(&mut input, &mut response).await.unwrap());
        assert_eq!(response.text().unwrap(), "ret=1,ok=");
        assert_eq!(input, b"NEXT");
        for invalid in ["+1", "-1", "1 z", "1 0", "0x1", "100001", " ", "1\r"] {
            let response = format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{invalid}\r\nx\r\n0\r\n\r\n"
            );
            let mut bytes = response.as_bytes();
            let mut reply = headers(&mut bytes).await.unwrap();
            assert!(read_body(&mut bytes, &mut reply).await.is_err());
        }
    }

    #[tokio::test]
    async fn chunk_limits_and_switch_preserve_surplus() {
        let mut input =
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\nSTF"[..];
        let mut response = headers(&mut input).await.unwrap();
        assert!(read_body(&mut input, &mut response).await.unwrap());
        assert_eq!(response.text().unwrap(), "ok");
        assert_eq!(input, b"STF");
        for bad in [
            "Content-Length: 999999999",
            "Transfer-Encoding: chunked\r\nContent-Length: 0",
            "Content-Length: 0\r\nContent-Length: 0",
        ] {
            let req = format!("HTTP/1.1 200 OK\r\n{bad}\r\n\r\n");
            let mut bytes = req.as_bytes();
            let mut r = headers(&mut bytes).await.unwrap();
            assert!(read_body(&mut bytes, &mut r).await.is_err());
        }
    }
}
