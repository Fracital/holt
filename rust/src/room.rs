//! Thread-safe `/room/` and `/<platform>/_holt/api/rt` WebSocket session manager
//! mirroring `src/c/room.c` 1:1.

use std::sync::{Arc, Mutex};

use crate::crypto::{json_escape, json_get_string};
use crate::http::{HttpResp, WsConn, WsFrame, WsOpcode};
use crate::{HoltCtx, HoltError, HOLT_MAX_ROOMS, HOLT_MAX_ROOM_MEMBERS};

struct RoomMember {
    conn: Arc<dyn WsConn>,
    principal_key: String,
    client_ip: String,
}

struct Room {
    id: String,
    members: Vec<RoomMember>,
    seq: u64,
}

pub struct RoomMgr {
    rooms: Mutex<Vec<Room>>,
}

impl Default for RoomMgr {
    fn default() -> Self {
        Self::new()
    }
}

impl RoomMgr {
    pub fn new() -> Self {
        Self {
            rooms: Mutex::new(Vec::new()),
        }
    }

    pub fn http_state(&self, room_id: &str, resp: &mut HttpResp) {
        let rooms = self.rooms.lock().unwrap();
        let (members, seq) = rooms
            .iter()
            .find(|r| r.id == room_id)
            .map(|r| (r.members.len(), r.seq))
            .unwrap_or((0, 0));
        let json = format!(
            "{{\"room\":\"{}\",\"members\":{},\"seq\":{}}}",
            json_escape(room_id),
            members,
            seq
        );
        resp.set_json(200, &json);
    }

    pub fn on_ws(
        &self,
        ctx: &HoltCtx,
        room_id: &str,
        expected_platform: Option<&str>,
        is_rt_stream: bool,
        conn: &Arc<dyn WsConn>,
        frame: &WsFrame<'_>,
    ) -> Result<bool, HoltError> {
        match frame.opcode {
            WsOpcode::Open => {
                if ctx.is_ip_banned(conn.client_ip()).unwrap_or(false) {
                    conn.close(4003, "banned");
                    return Ok(true);
                }
                let key = match conn.bearer_token().and_then(|t| ctx.verify_session(t).ok()) {
                    Some(p)
                        if expected_platform
                            .map(|ep| p.platform_id == ep)
                            .unwrap_or(true) =>
                    {
                        p.key
                    }
                    _ => format!(
                        "guest:{}",
                        if conn.client_ip().is_empty() {
                            "unknown"
                        } else {
                            conn.client_ip()
                        }
                    ),
                };

                let (count, seq) = {
                    let mut rooms = self.rooms.lock().unwrap();
                    let idx = if let Some(i) = rooms.iter().position(|r| r.id == room_id) {
                        i
                    } else if rooms.len() < HOLT_MAX_ROOMS {
                        rooms.push(Room {
                            id: room_id.to_string(),
                            members: Vec::new(),
                            seq: 0,
                        });
                        rooms.len() - 1
                    } else if let Some(empty_i) = rooms.iter().position(|r| r.members.is_empty()) {
                        rooms[empty_i] = Room {
                            id: room_id.to_string(),
                            members: Vec::new(),
                            seq: 0,
                        };
                        empty_i
                    } else {
                        conn.close(1013, "room limit reached");
                        return Ok(true);
                    };

                    let rm = &mut rooms[idx];
                    if let Some(m) = rm.members.iter_mut().find(|m| m.conn.conn_id() == conn.conn_id())
                    {
                        m.conn = Arc::clone(conn);
                        m.principal_key = key.clone();
                        m.client_ip = conn.client_ip().to_string();
                    } else {
                        if rm.members.len() >= HOLT_MAX_ROOM_MEMBERS {
                            conn.close(1013, "room full");
                            return Ok(true);
                        }
                        rm.members.push(RoomMember {
                            conn: Arc::clone(conn),
                            principal_key: key.clone(),
                            client_ip: conn.client_ip().to_string(),
                        });
                    }
                    (rm.members.len(), rm.seq)
                };

                let msg = if is_rt_stream {
                    format!(
                        "{{\"type\":\"bridge.sync\",\"room\":\"{}\",\"key\":\"{}\",\"seq\":{},\"members\":{}}}",
                        json_escape(room_id),
                        json_escape(&key),
                        seq,
                        count
                    )
                } else {
                    format!(
                        "{{\"type\":\"hello\",\"room\":\"{}\",\"key\":\"{}\",\"members\":{}}}",
                        json_escape(room_id),
                        json_escape(&key),
                        count
                    )
                };
                let _ = conn.send(WsOpcode::Text, msg.as_bytes());
                Ok(true)
            }
            WsOpcode::Ping => {
                let _ = conn.send(WsOpcode::Pong, frame.data);
                Ok(true)
            }
            WsOpcode::Close => {
                let mut rooms = self.rooms.lock().unwrap();
                if let Some(rm) = rooms.iter_mut().find(|r| r.id == room_id) {
                    rm.members.retain(|m| m.conn.conn_id() != conn.conn_id());
                }
                Ok(true)
            }
            WsOpcode::Text | WsOpcode::Binary => {
                if is_rt_stream {
                    if frame.opcode == WsOpcode::Text {
                        if let Ok(text) = std::str::from_utf8(frame.data) {
                            let cmd = json_get_string(text, "type");
                            if matches!(cmd.as_deref(), Some("bridge.resync" | "resync")) {
                                let seq = self
                                    .rooms
                                    .lock()
                                    .unwrap()
                                    .iter()
                                    .find(|r| r.id == room_id)
                                    .map(|r| r.seq)
                                    .unwrap_or(0);
                                let ack = format!("{{\"type\":\"bridge.sync\",\"seq\":{seq}}}");
                                let _ = conn.send(WsOpcode::Text, ack.as_bytes());
                            }
                        }
                    }
                    return Ok(true);
                }

                let mut rooms = self.rooms.lock().unwrap();
                if let Some(rm) = rooms.iter_mut().find(|r| r.id == room_id) {
                    rm.seq += 1;
                    for m in &rm.members {
                        let _ = m.conn.send(frame.opcode, frame.data);
                    }
                }
                Ok(true)
            }
            WsOpcode::Pong => Ok(true),
        }
    }
}
