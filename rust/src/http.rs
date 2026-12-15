//! HTTP and WebSocket worker-loop carrier types mirroring `include/holt/holt.h` (`holt_http_*`,
//! `holt_ws_*`) and `src/c/holt.c`.

use crate::HoltError;

#[derive(Clone, Copy, Debug)]
pub struct HttpHeader<'a> {
    pub name: &'a str,
    pub value: &'a str,
}

#[derive(Clone, Copy, Debug)]
pub struct HttpReq<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub host: &'a str,
    pub client_ip: &'a str,
    pub headers: &'a [HttpHeader<'a>],
    pub body: &'a [u8],
}

impl<'a> HttpReq<'a> {
    pub fn header(&self, name: &str) -> Option<&'a str> {
        self.headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value)
    }
}

#[derive(Clone, Debug)]
pub struct HttpResp {
    pub status: u16,
    pub content_type: String,
    pub extra_headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Default for HttpResp {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpResp {
    pub fn new() -> Self {
        Self {
            status: 200,
            content_type: "text/plain; charset=utf-8".to_string(),
            extra_headers: Vec::new(),
            body: Vec::new(),
        }
    }

    pub fn set_header(&mut self, name: &str, value: &str) {
        self.extra_headers.push((name.to_string(), value.to_string()));
    }

    pub fn set_body(&mut self, data: &[u8]) {
        self.body.clear();
        self.body.extend_from_slice(data);
    }

    pub fn set_json(&mut self, status: u16, json: &str) {
        self.status = status;
        self.content_type = "application/json; charset=utf-8".to_string();
        self.set_header("Cache-Control", "private, no-store");
        self.set_header("X-Content-Type-Options", "nosniff");
        self.set_body(json.as_bytes());
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WsOpcode {
    Open = 0,
    Text = 1,
    Binary = 2,
    Close = 8,
    Ping = 9,
    Pong = 10,
}

#[derive(Clone, Copy, Debug)]
pub struct WsFrame<'a> {
    pub opcode: WsOpcode,
    pub data: &'a [u8],
}

pub trait WsConn: Send + Sync {
    fn conn_id(&self) -> u64;
    fn path(&self) -> &str;
    fn client_ip(&self) -> &str;
    fn bearer_token(&self) -> Option<&str>;
    fn license_hdr(&self) -> Option<&str>;
    fn send(&self, opcode: WsOpcode, data: &[u8]) -> Result<(), HoltError>;
    fn close(&self, code: u16, reason: &str);
}
