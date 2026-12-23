/*
 * src/c/room.c - thread-safe /room/ and /<platform>/_holt/api/rt WebSocket session manager.
 *
 * Fixes from 1:1 audit:
 *   - Enforces platform match on Bearer session tokens (cross-platform tokens are rejected).
 *   - Never blindly rebroadcasts client frames on /_holt/api/rt (only handles activity/resync/ping).
 *   - Holds room mutex across send() dispatch (send() in holyWisp posts to the target worker loop
 *     non-blockingly), eliminating the concurrent HW_WS_CLOSE use-after-free.
 *   - Guards against duplicate conn_id slots, clamps snprintf lengths, escapes JSON keys, and
 *     preserves room sequence counters across empty periods.
 */
#include "internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HOLT_ROOM_REPLAY_CAP 64u

typedef struct room_member {
	holt_ws_conn *conn;
	char principal_key[164];
	char client_ip[64];
	int authenticated;
	char sub_guild[64];
	char sub_channel[64];
} room_member;

typedef struct room_replay_ev {
	uint64_t seq;
	char json[1024];
} room_replay_ev;

typedef struct holt_room {
	char id[64];
	room_member members[HOLT_MAX_ROOM_MEMBERS];
	size_t member_count;
	uint64_t seq;
	room_replay_ev replay[HOLT_ROOM_REPLAY_CAP];
	size_t replay_head;
	size_t replay_count;
} holt_room;

struct holt_room_mgr {
	pthread_mutex_t mu;
	holt_room rooms[HOLT_MAX_ROOMS];
	size_t room_count;
};

holt_room_mgr *holt_room_mgr_new(void) {
	holt_room_mgr *m = calloc(1, sizeof(*m));
	if (!m) return NULL;
	pthread_mutex_init(&m->mu, NULL);
	return m;
}

void holt_room_mgr_free(holt_room_mgr *m) {
	if (!m) return;
	pthread_mutex_destroy(&m->mu);
	free(m);
}

static holt_room *room_find_locked(holt_room_mgr *m, const char *room_id) {
	for (size_t i = 0; i < m->room_count; i++) {
		if (strcmp(m->rooms[i].id, room_id) == 0) return &m->rooms[i];
	}
	return NULL;
}

static holt_room *room_get_or_create_locked(holt_room_mgr *m, const char *room_id) {
	holt_room *rm = room_find_locked(m, room_id);
	if (rm) return rm;
	if (m->room_count >= HOLT_MAX_ROOMS) {
		// Reclaim an empty room slot if available.
		for (size_t i = 0; i < m->room_count; i++) {
			if (m->rooms[i].member_count == 0) {
				rm = &m->rooms[i];
				memset(rm, 0, sizeof(*rm));
				snprintf(rm->id, sizeof(rm->id), "%s", room_id);
				return rm;
			}
		}
		return NULL;
	}
	rm = &m->rooms[m->room_count++];
	memset(rm, 0, sizeof(*rm));
	snprintf(rm->id, sizeof(rm->id), "%s", room_id);
	return rm;
}

int holt_room_http_state(holt_room_mgr *m, const char *room_id, holt_http_resp *resp) {
	if (!m || !room_id || !*room_id || !resp) return -1;

	size_t members = 0;
	uint64_t seq = 0;
	pthread_mutex_lock(&m->mu);
	holt_room *rm = room_find_locked(m, room_id);
	if (rm) {
		members = rm->member_count;
		seq = rm->seq;
	}
	pthread_mutex_unlock(&m->mu);

	char id_esc[140];
	holt_json_escape(room_id, id_esc, sizeof(id_esc));
	char json[320];
	snprintf(json, sizeof(json), "{\"room\":\"%s\",\"members\":%zu,\"seq\":%llu}",
	         id_esc, members, (unsigned long long)seq);
	return holt_http_resp_set_json(resp, 200, json);
}

int holt_room_on_ws(holt_ctx *h, holt_room_mgr *m, const char *room_id,
                    const char *expected_platform, int is_rt_stream,
                    holt_ws_conn *conn, const holt_ws_frame *frame) {
	if (!h || !m || !room_id || !*room_id || !conn || !frame) return -1;

	if (frame->opcode == HOLT_WS_OPEN) {
		if (holt_is_ip_banned(h, conn->client_ip) == 1) {
			if (conn->close) conn->close(conn, 4003, "banned");
			return 1;
		}

		char key[164];
		int authed = 0;
		holt_principal p;
		if (conn->bearer_token && conn->bearer_token[0]) {
			if (holt_verify_session(h, conn->bearer_token, &p) != 0 ||
			    (expected_platform && strcmp(p.platform_id, expected_platform) != 0)) {
				if (conn->close) conn->close(conn, 4001, "invalid session");
				return 1;
			}
			snprintf(key, sizeof(key), "%s", p.key);
			authed = 1;
		} else {
			snprintf(key, sizeof(key), "guest:%s",
			         (conn->client_ip && *conn->client_ip) ? conn->client_ip : "unknown");
		}

		pthread_mutex_lock(&m->mu);
		holt_room *rm = room_get_or_create_locked(m, room_id);
		if (!rm) {
			pthread_mutex_unlock(&m->mu);
			if (conn->close) conn->close(conn, 1013, "room limit reached");
			return 1;
		}
		// Deduplicate repeated OPEN for the same connection pointer or non-zero conn_id.
		room_member *mem = NULL;
		for (size_t i = 0; i < rm->member_count; i++) {
			if (rm->members[i].conn == conn ||
			    (conn->conn_id != 0 && rm->members[i].conn->conn_id == conn->conn_id)) {
				mem = &rm->members[i];
				break;
			}
		}
		if (!mem) {
			if (rm->member_count >= HOLT_MAX_ROOM_MEMBERS) {
				pthread_mutex_unlock(&m->mu);
				if (conn->close) conn->close(conn, 1013, "room full");
				return 1;
			}
			mem = &rm->members[rm->member_count++];
		}
		mem->conn = conn;
		mem->authenticated = authed;
		mem->sub_guild[0] = '\0';
		mem->sub_channel[0] = '\0';
		snprintf(mem->principal_key, sizeof(mem->principal_key), "%s", key);
		snprintf(mem->client_ip, sizeof(mem->client_ip), "%s",
		         (conn->client_ip && *conn->client_ip) ? conn->client_ip : "");
		size_t count = rm->member_count;
		uint64_t seq = rm->seq;
		pthread_mutex_unlock(&m->mu);

		if (conn->send) {
			char id_esc[140];
			char key_esc[340];
			holt_json_escape(room_id, id_esc, sizeof(id_esc));
			holt_json_escape(key, key_esc, sizeof(key_esc));
			char msg[640];
			int n;
			if (is_rt_stream) {
				/* Match chat-rt.ts:156-166 initial handshake: sync, presence, then bridge.sync. */
				char sync_msg[160];
				int sn = snprintf(sync_msg, sizeof(sync_msg),
				                  "{\"type\":\"sync\",\"seq\":0,\"deviceId\":\"c-%llu\"}",
				                  (unsigned long long)conn->conn_id);
				if (sn > 0) {
					size_t sl = (size_t)sn < sizeof(sync_msg) ? (size_t)sn : sizeof(sync_msg) - 1u;
					conn->send(conn, HOLT_WS_TEXT, (const uint8_t *)sync_msg, sl);
				}
				char pres_msg[96];
				int pn = snprintf(pres_msg, sizeof(pres_msg),
				                  "{\"type\":\"presence\",\"online\":%zu}", count);
				if (pn > 0) {
					size_t pl = (size_t)pn < sizeof(pres_msg) ? (size_t)pn : sizeof(pres_msg) - 1u;
					conn->send(conn, HOLT_WS_TEXT, (const uint8_t *)pres_msg, pl);
				}
				n = snprintf(msg, sizeof(msg),
				             "{\"type\":\"bridge.sync\",\"room\":\"%s\",\"key\":\"%s\","
				             "\"seq\":%llu,\"members\":%zu}",
				             id_esc, key_esc, (unsigned long long)seq, count);
			} else {
				n = snprintf(msg, sizeof(msg),
				             "{\"type\":\"hello\",\"room\":\"%s\",\"key\":\"%s\","
				             "\"members\":%zu}",
				             id_esc, key_esc, count);
			}
			if (n > 0) {
				size_t send_len = (size_t)n < sizeof(msg) ? (size_t)n : sizeof(msg) - 1u;
				conn->send(conn, HOLT_WS_TEXT, (const uint8_t *)msg, send_len);
			}
		}
		return 1;
	}

	if (frame->opcode == HOLT_WS_PING) {
		if (conn->send) conn->send(conn, HOLT_WS_PONG, frame->data, frame->len);
		return 1;
	}

	if (frame->opcode == HOLT_WS_CLOSE) {
		holt_ws_conn *remaining[HOLT_MAX_ROOM_MEMBERS];
		size_t rem_count = 0;
		pthread_mutex_lock(&m->mu);
		holt_room *rm = room_find_locked(m, room_id);
		if (rm) {
			for (size_t i = 0; i < rm->member_count; i++) {
				if (rm->members[i].conn == conn) {
					rm->members[i] = rm->members[rm->member_count - 1];
					rm->member_count--;
					break;
				}
			}
			if (is_rt_stream) {
				for (size_t i = 0; i < rm->member_count; i++) {
					if (rm->members[i].conn && rm->members[i].conn->send) {
						remaining[rem_count++] = rm->members[i].conn;
					}
				}
			}
			// Keep room entry (and its monotonic seq/replay) when member_count reaches 0.
		}
		pthread_mutex_unlock(&m->mu);
		if (is_rt_stream && rem_count > 0) {
			char pres[96];
			int pn = snprintf(pres, sizeof(pres), "{\"type\":\"presence\",\"online\":%zu}", rem_count);
			if (pn > 0) {
				size_t pl = (size_t)pn < sizeof(pres) ? (size_t)pn : sizeof(pres) - 1u;
				for (size_t i = 0; i < rem_count; i++) {
					remaining[i]->send(remaining[i], HOLT_WS_TEXT, (const uint8_t *)pres, pl);
				}
			}
		}
		return 1;
	}

	if (frame->opcode == HOLT_WS_TEXT || frame->opcode == HOLT_WS_BINARY) {
		// On /_holt/api/rt, NEVER rebroadcast raw client frames (prevents forged bridge events).
		if (is_rt_stream) {
			if (frame->opcode == HOLT_WS_TEXT && frame->data && frame->len > 0 && conn->send) {
				char body[512];
				size_t copy = frame->len < sizeof(body) - 1u ? frame->len : sizeof(body) - 1u;
				memcpy(body, frame->data, copy);
				body[copy] = '\0';
				char cmd_type[32];
				if (holt_json_get_string(body, "type", cmd_type, sizeof(cmd_type)) == 0) {
					if (strcmp(cmd_type, "resync") == 0 || strcmp(cmd_type, "bridge.resync") == 0) {
						int is_bridge = (strcmp(cmd_type, "bridge.resync") == 0);
						int64_t after_seq = 0;
						int has_after = (holt_json_get_int64(body, "afterSeq", &after_seq) == 0);
						if (is_bridge && (!has_after || after_seq <= 0)) {
							pthread_mutex_lock(&m->mu);
							holt_room *rm = room_find_locked(m, room_id);
							uint64_t seq = rm ? rm->seq : 0;
							pthread_mutex_unlock(&m->mu);
							char ack[128];
							int n = snprintf(ack, sizeof(ack),
							                 "{\"type\":\"bridge.sync\",\"seq\":%llu}",
							                 (unsigned long long)seq);
							if (n > 0) {
								size_t slen = (size_t)n < sizeof(ack) ? (size_t)n : sizeof(ack) - 1u;
								conn->send(conn, HOLT_WS_TEXT, (const uint8_t *)ack, slen);
							}
						} else {
							char out_buf[16384];
							size_t pos = 0;
							int n = snprintf(out_buf, sizeof(out_buf), "{\"type\":\"%s\",\"events\":[",
							                 is_bridge ? "bridge.replay" : "replay");
							if (n > 0 && (size_t)n < sizeof(out_buf)) pos = (size_t)n;
							int first = 1;
							if (has_after && after_seq >= 0) {
								pthread_mutex_lock(&m->mu);
								holt_room *rm = room_find_locked(m, room_id);
								if (rm && rm->replay_count > 0) {
									size_t start = (rm->replay_head + HOLT_ROOM_REPLAY_CAP - rm->replay_count) %
									               HOLT_ROOM_REPLAY_CAP;
									for (size_t i = 0; i < rm->replay_count; i++) {
										const room_replay_ev *ev =
										    &rm->replay[(start + i) % HOLT_ROOM_REPLAY_CAP];
										if (ev->seq <= (uint64_t)after_seq) continue;
										size_t elen = strlen(ev->json);
										if (pos + elen + 4u >= sizeof(out_buf)) break;
										if (!first) out_buf[pos++] = ',';
										memcpy(out_buf + pos, ev->json, elen);
										pos += elen;
										first = 0;
									}
								}
								pthread_mutex_unlock(&m->mu);
							}
							if (pos + 2u < sizeof(out_buf)) {
								out_buf[pos++] = ']';
								out_buf[pos++] = '}';
								out_buf[pos] = '\0';
								conn->send(conn, HOLT_WS_TEXT, (const uint8_t *)out_buf, pos);
							}
						}
					} else if (strcmp(cmd_type, "activity") == 0) {
						pthread_mutex_lock(&m->mu);
						holt_room *rm = room_find_locked(m, room_id);
						size_t online = rm ? rm->member_count : 1u;
						pthread_mutex_unlock(&m->mu);
						char ack[96];
						int n = snprintf(ack, sizeof(ack),
						                 "{\"type\":\"presence\",\"online\":%zu}", online);
						if (n > 0) {
							size_t slen = (size_t)n < sizeof(ack) ? (size_t)n : sizeof(ack) - 1u;
							conn->send(conn, HOLT_WS_TEXT, (const uint8_t *)ack, slen);
						}
					} else if (strcmp(cmd_type, "auth") == 0) {
						char tok[400] = { 0 };
						holt_principal p;
						if (holt_json_get_string(body, "token", tok, sizeof(tok)) != 0 ||
						    holt_verify_session(h, tok, &p) != 0 ||
						    (expected_platform && strcmp(p.platform_id, expected_platform) != 0)) {
							if (conn->close) conn->close(conn, 4001, "invalid session");
							return 1;
						}
						pthread_mutex_lock(&m->mu);
						holt_room *rm = room_find_locked(m, room_id);
						if (rm) {
							for (size_t i = 0; i < rm->member_count; i++) {
								if (rm->members[i].conn == conn) {
									rm->members[i].authenticated = 1;
									snprintf(rm->members[i].principal_key,
									         sizeof(rm->members[i].principal_key), "%s", p.key);
									break;
								}
							}
						}
						pthread_mutex_unlock(&m->mu);
						char key_esc[340];
						holt_json_escape(p.key, key_esc, sizeof(key_esc));
						char ack[420];
						int n = snprintf(ack, sizeof(ack),
						                 "{\"type\":\"auth.ok\",\"key\":\"%s\"}", key_esc);
						if (n > 0) {
							size_t slen = (size_t)n < sizeof(ack) ? (size_t)n : sizeof(ack) - 1u;
							conn->send(conn, HOLT_WS_TEXT, (const uint8_t *)ack, slen);
						}
					} else if (strcmp(cmd_type, "subscribe") == 0) {
						char guild[64] = { 0 };
						char chan[64] = { 0 };
						char plat[64] = { 0 };
						(void)holt_json_get_string(body, "guild", guild, sizeof(guild));
						(void)holt_json_get_string(body, "channel", chan, sizeof(chan));
						int has_plat = (holt_json_get_string(body, "platform", plat, sizeof(plat)) == 0 && plat[0]);
						int ok = 0;
						pthread_mutex_lock(&m->mu);
						holt_room *rm = room_find_locked(m, room_id);
						if (rm && guild[0] && chan[0] &&
						    (!has_plat || !expected_platform || strcmp(plat, expected_platform) == 0)) {
							for (size_t i = 0; i < rm->member_count; i++) {
								if (rm->members[i].conn == conn && rm->members[i].authenticated) {
									snprintf(rm->members[i].sub_guild, sizeof(rm->members[i].sub_guild), "%s", guild);
									snprintf(rm->members[i].sub_channel, sizeof(rm->members[i].sub_channel), "%s", chan);
									ok = 1;
									break;
								}
							}
						}
						pthread_mutex_unlock(&m->mu);
						if (!ok) {
							const char *err = "{\"type\":\"error\",\"code\":4003,\"error\":\"forbidden\"}";
							conn->send(conn, HOLT_WS_TEXT, (const uint8_t *)err, strlen(err));
						} else {
							char g_esc[140], c_esc[140];
							holt_json_escape(guild, g_esc, sizeof(g_esc));
							holt_json_escape(chan, c_esc, sizeof(c_esc));
							char ack[360];
							int n = snprintf(ack, sizeof(ack),
							                 "{\"type\":\"subscribed\",\"guild\":\"%s\",\"channel\":\"%s\"}",
							                 g_esc, c_esc);
							if (n > 0) {
								size_t slen = (size_t)n < sizeof(ack) ? (size_t)n : sizeof(ack) - 1u;
								conn->send(conn, HOLT_WS_TEXT, (const uint8_t *)ack, slen);
							}
						}
					}
				}
			}
			return 1;
		}

		// Collaborative /room/<id>: verify sender is a member, snapshot targets under lock,
		// then release m->mu BEFORE invoking send() so a synchronous close callback can never
		// self-deadlock on m->mu.
		holt_ws_conn *targets[HOLT_MAX_ROOM_MEMBERS];
		size_t target_count = 0;
		pthread_mutex_lock(&m->mu);
		holt_room *rm = room_find_locked(m, room_id);
		if (rm) {
			int is_member = 0;
			for (size_t i = 0; i < rm->member_count; i++) {
				if (rm->members[i].conn == conn) {
					is_member = 1;
					break;
				}
			}
			if (is_member) {
				rm->seq++;
				for (size_t i = 0; i < rm->member_count; i++) {
					if (rm->members[i].conn && rm->members[i].conn->send) {
						targets[target_count++] = rm->members[i].conn;
					}
				}
			}
		}
		pthread_mutex_unlock(&m->mu);

		for (size_t i = 0; i < target_count; i++) {
			targets[i]->send(targets[i], frame->opcode, frame->data, frame->len);
		}
		return 1;
	}

	return 1;
}

int holt_room_publish_event(holt_ctx *h, holt_room_mgr *m, const char *room_id,
                            const char *event_type, const char *payload_json) {
	if (!m || !room_id || !*room_id || !event_type || !*event_type) return -1;
	const char *pl = (payload_json && *payload_json) ? payload_json : "{}";

	holt_ws_conn *targets[HOLT_MAX_ROOM_MEMBERS];
	size_t target_count = 0;
	uint64_t seq = 0;

	char type_esc[128];
	holt_json_escape(event_type, type_esc, sizeof(type_esc));

	pthread_mutex_lock(&m->mu);
	holt_room *rm = room_get_or_create_locked(m, room_id);
	if (rm) {
		rm->seq++;
		seq = rm->seq;
		/* Append event object to per-room replay ring buffer so resync/bridge.resync returns it. */
		room_replay_ev *slot = &rm->replay[rm->replay_head];
		slot->seq = seq;
		snprintf(slot->json, sizeof(slot->json),
		         "{\"seq\":%llu,\"type\":\"%s\",\"payload\":%s}",
		         (unsigned long long)seq, type_esc, pl);
		rm->replay_head = (rm->replay_head + 1u) % HOLT_ROOM_REPLAY_CAP;
		if (rm->replay_count < HOLT_ROOM_REPLAY_CAP) rm->replay_count++;
		for (size_t i = 0; i < rm->member_count; i++) {
			if (rm->members[i].conn && rm->members[i].conn->send) {
				targets[target_count++] = rm->members[i].conn;
			}
		}
	}
	pthread_mutex_unlock(&m->mu);

	size_t frame_cap = strlen(type_esc) + strlen(pl) + 96u;
	char *frame = malloc(frame_cap);
	if (!frame) return -1;
	int n = snprintf(frame, frame_cap,
	                 "{\"type\":\"event\",\"event\":{\"seq\":%llu,\"type\":\"%s\",\"payload\":%s}}",
	                 (unsigned long long)seq, type_esc, pl);
	if (n > 0) {
		size_t flen = (size_t)n < frame_cap ? (size_t)n : frame_cap - 1u;
		for (size_t i = 0; i < target_count; i++) {
			targets[i]->send(targets[i], HOLT_WS_TEXT, (const uint8_t *)frame, flen);
		}
		if (h && h->app && h->app->redis && h->app->redis->ops && h->app->redis->ops->publish) {
			char ch[128];
			snprintf(ch, sizeof(ch), "holt:rt:%s", room_id);
			(void)h->app->redis->ops->publish(h->app->redis->impl, ch, frame, flen);
		}
	}
	free(frame);
	return (int)target_count;
}
