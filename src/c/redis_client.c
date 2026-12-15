/*
 * src/c/redis_client.c - pure C11 RESP2/RESP3 TCP Redis client (standalone fallback with
 * TCP_NODELAY, single-buffer command writes, and stale keepalive reconnect retry) plus
 * zero-copy wrapper for holyWisp's injected hw_redis client.
 */
#include "internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

hw_redis_client *hw_redis_client_wrap(void *impl, const hw_redis_ops *ops, int owns_impl) {
	if (!ops || !ops->hmget || !ops->get) return NULL;
	hw_redis_client *rc = calloc(1, sizeof(*rc));
	if (!rc) return NULL;
	rc->impl = impl;
	rc->ops = ops;
	rc->owns_impl = owns_impl;
	return rc;
}

void hw_redis_client_free(hw_redis_client *rc) {
	if (!rc) return;
	if (rc->owns_impl && rc->ops && rc->ops->destroy) {
		rc->ops->destroy(rc->impl);
	}
	free(rc);
}

// ---- Standalone pure C11 TCP RESP2/RESP3 client ----------------------------------------------

typedef struct tcp_redis_impl {
	pthread_mutex_t mu;
	char host[128];
	uint16_t port;
	char password[128];
	int db;
	int timeout_ms;
	int fd;
	uint8_t rbuf[4096];
	size_t rpos;
	size_t rlen;
} tcp_redis_impl;

static void tcp_close(tcp_redis_impl *r) {
	if (r->fd >= 0) {
		close(r->fd);
		r->fd = -1;
	}
	r->rpos = 0;
	r->rlen = 0;
}

static int tcp_write_all(int fd, const void *buf, size_t len) {
	const uint8_t *p = (const uint8_t *)buf;
	while (len > 0) {
		ssize_t n = send(fd, p, len, MSG_NOSIGNAL);
		if (n <= 0) {
			if (n < 0 && errno == EINTR) continue;
			return -1;
		}
		p += (size_t)n;
		len -= (size_t)n;
	}
	return 0;
}

static int tcp_fill_buf(tcp_redis_impl *r) {
	r->rpos = 0;
	r->rlen = 0;
	for (;;) {
		ssize_t n = recv(r->fd, r->rbuf, sizeof(r->rbuf), 0);
		if (n < 0 && errno == EINTR) continue;
		if (n <= 0) return -1;
		r->rlen = (size_t)n;
		return 0;
	}
}

static int tcp_read_line(tcp_redis_impl *r, char *out, size_t cap) {
	size_t len = 0;
	while (len + 1u < cap) {
		if (r->rpos >= r->rlen && tcp_fill_buf(r) != 0) return -1;
		char ch = (char)r->rbuf[r->rpos++];
		out[len++] = ch;
		if (len >= 2u && out[len - 2] == '\r' && out[len - 1] == '\n') {
			out[len - 2] = '\0';
			return (int)(len - 2u);
		}
	}
	return -1;
}

static int tcp_read_exact(tcp_redis_impl *r, void *buf, size_t len) {
	uint8_t *p = (uint8_t *)buf;
	while (len > 0) {
		if (r->rpos >= r->rlen && tcp_fill_buf(r) != 0) return -1;
		size_t avail = r->rlen - r->rpos;
		size_t take = avail < len ? avail : len;
		memcpy(p, r->rbuf + r->rpos, take);
		r->rpos += take;
		p += take;
		len -= take;
	}
	return 0;
}

static int parse_strict_i64(const char *s, int64_t *out) {
	if (!s || !*s) return -1;
	errno = 0;
	char *end = NULL;
	long long v = strtoll(s, &end, 10);
	if (end == s || *end != '\0' || errno == ERANGE) return -1;
	*out = (int64_t)v;
	return 0;
}

// Assemble the full RESP array into a 1 KiB stack fast-path buffer (heap fallback for large cmds).
static int tcp_send_cmd(int fd, int argc, const char *const *argv, const size_t *lens) {
	size_t total = 32;
	for (int i = 0; i < argc; i++) {
		size_t alen = lens ? lens[i] : strlen(argv[i]);
		if (alen > SIZE_MAX - 32u - total) return -1;
		total += 32u + alen;
	}
	char stack_buf[1024];
	char *buf = (total <= sizeof(stack_buf)) ? stack_buf : malloc(total);
	if (!buf) return -1;

	int n = snprintf(buf, total, "*%d\r\n", argc);
	if (n < 0 || (size_t)n >= total) {
		if (buf != stack_buf) free(buf);
		return -1;
	}
	size_t pos = (size_t)n;
	for (int i = 0; i < argc; i++) {
		size_t alen = lens ? lens[i] : strlen(argv[i]);
		n = snprintf(buf + pos, total - pos, "$%zu\r\n", alen);
		if (n < 0 || (size_t)n >= total - pos) {
			if (buf != stack_buf) free(buf);
			return -1;
		}
		pos += (size_t)n;
		if (alen > total - pos || (total - pos - alen) < 2u) {
			if (buf != stack_buf) free(buf);
			return -1;
		}
		if (alen > 0) {
			memcpy(buf + pos, argv[i], alen);
			pos += alen;
		}
		buf[pos++] = '\r';
		buf[pos++] = '\n';
	}
	int rc = tcp_write_all(fd, buf, pos);
	if (buf != stack_buf) free(buf);
	return rc;
}

static int tcp_connect(tcp_redis_impl *r) {
	if (r->fd >= 0) return 0;

	struct addrinfo hints;
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;

	char port_str[16];
	snprintf(port_str, sizeof(port_str), "%u", (unsigned)r->port);
	struct addrinfo *res = NULL;
	if (getaddrinfo(r->host, port_str, &hints, &res) != 0 || !res) return -1;

	int fd = -1;
	for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
		fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
		if (fd < 0) continue;
		int one = 1;
		setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
		struct timeval tv;
		tv.tv_sec = r->timeout_ms / 1000;
		tv.tv_usec = (r->timeout_ms % 1000) * 1000;
		setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
		setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
		if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
		close(fd);
		fd = -1;
	}
	freeaddrinfo(res);
	if (fd < 0) return -1;

	r->fd = fd;
	r->rpos = 0;
	r->rlen = 0;

	char line[256];
	if (r->password[0]) {
		const char *argv[2] = { "AUTH", r->password };
		if (tcp_send_cmd(fd, 2, argv, NULL) != 0 || tcp_read_line(r, line, sizeof(line)) < 0 ||
		    strcmp(line, "+OK") != 0) {
			tcp_close(r);
			return -1;
		}
	}
	if (r->db != 0) {
		char db_str[16];
		snprintf(db_str, sizeof(db_str), "%d", r->db);
		const char *argv[2] = { "SELECT", db_str };
		if (tcp_send_cmd(fd, 2, argv, NULL) != 0 || tcp_read_line(r, line, sizeof(line)) < 0 ||
		    strcmp(line, "+OK") != 0) {
			tcp_close(r);
			return -1;
		}
	}

	return 0;
}

static int tcp_read_bulk(tcp_redis_impl *r, char **val_out, size_t *len_out) {
	char line[256];
	if (tcp_read_line(r, line, sizeof(line)) < 0) return -1;
	if (line[0] == '_' && line[1] == '\0') {
		// RESP3 null.
		*val_out = NULL;
		if (len_out) *len_out = 0;
		return 0;
	}
	if (line[0] != '$') return -1;
	int64_t blen = 0;
	if (parse_strict_i64(line + 1, &blen) != 0) return -1;
	if (blen == -1) {
		*val_out = NULL;
		if (len_out) *len_out = 0;
		return 0;
	}
	if (blen < 0 || blen > 4 * 1024 * 1024) return -1;

	char *buf = malloc((size_t)blen + 1u);
	if (!buf) return -1;
	if (blen > 0 && tcp_read_exact(r, buf, (size_t)blen) != 0) {
		free(buf);
		return -1;
	}
	char crlf[2];
	if (tcp_read_exact(r, crlf, 2) != 0 || crlf[0] != '\r' || crlf[1] != '\n') {
		free(buf);
		return -1;
	}
	buf[blen] = '\0';
	*val_out = buf;
	if (len_out) *len_out = (size_t)blen;
	return 1;
}

static int tcp_hmget(void *impl, const char *key, const char *const *fields, size_t field_count,
                     char **vals_out, size_t *lens_out) {
	tcp_redis_impl *r = (tcp_redis_impl *)impl;
	if (!r || !key || !fields || field_count == 0 || field_count > 32) return -1;
	memset(vals_out, 0, field_count * sizeof(char *));
	if (lens_out) memset(lens_out, 0, field_count * sizeof(size_t));

	const char *argv[34];
	argv[0] = "HMGET";
	argv[1] = key;
	for (size_t i = 0; i < field_count; i++) argv[2 + i] = fields[i];

	pthread_mutex_lock(&r->mu);
	for (int attempt = 0; attempt < 2; attempt++) {
		int was_connected = (r->fd >= 0);
		if (tcp_connect(r) != 0) break;

		char line[256];
		int64_t n = 0;
		if (tcp_send_cmd(r->fd, (int)(2 + field_count), argv, NULL) != 0 ||
		    tcp_read_line(r, line, sizeof(line)) < 0 || line[0] != '*' ||
		    parse_strict_i64(line + 1, &n) != 0 || n != (int64_t)field_count) {
			tcp_close(r);
			if (was_connected && attempt == 0) continue;
			pthread_mutex_unlock(&r->mu);
			return -1;
		}
		int ok = 1;
		for (size_t i = 0; i < field_count; i++) {
			size_t vlen = 0;
			if (tcp_read_bulk(r, &vals_out[i], &vlen) < 0) {
				for (size_t j = 0; j < i; j++) {
					free(vals_out[j]);
					vals_out[j] = NULL;
				}
				tcp_close(r);
				ok = 0;
				break;
			}
			if (lens_out) lens_out[i] = vlen;
		}
		if (ok) {
			pthread_mutex_unlock(&r->mu);
			return 0;
		}
		if (!was_connected || attempt > 0) break;
	}
	pthread_mutex_unlock(&r->mu);
	return -1;
}

static int tcp_get(void *impl, const char *key, char **val_out, size_t *len_out) {
	tcp_redis_impl *r = (tcp_redis_impl *)impl;
	if (!r || !key || !val_out) return -1;
	*val_out = NULL;
	if (len_out) *len_out = 0;

	const char *argv[2] = { "GET", key };
	pthread_mutex_lock(&r->mu);
	for (int attempt = 0; attempt < 2; attempt++) {
		int was_connected = (r->fd >= 0);
		if (tcp_connect(r) != 0) break;
		if (tcp_send_cmd(r->fd, 2, argv, NULL) != 0) {
			tcp_close(r);
			if (was_connected && attempt == 0) continue;
			break;
		}
		int rc = tcp_read_bulk(r, val_out, len_out);
		if (rc >= 0) {
			pthread_mutex_unlock(&r->mu);
			return rc;
		}
		tcp_close(r);
		if (!was_connected || attempt > 0) break;
	}
	pthread_mutex_unlock(&r->mu);
	return -1;
}

static int tcp_set(void *impl, const char *key, const void *val, size_t len, uint64_t ttl_ms) {
	tcp_redis_impl *r = (tcp_redis_impl *)impl;
	if (!r || !key || (!val && len > 0)) return -1;

	char ttl_str[32];
	const char *argv[5];
	size_t lens[5];
	int argc = 3;
	argv[0] = "SET";
	lens[0] = 3;
	argv[1] = key;
	lens[1] = strlen(key);
	argv[2] = (const char *)val;
	lens[2] = len;
	if (ttl_ms > 0) {
		int tlen = snprintf(ttl_str, sizeof(ttl_str), "%llu", (unsigned long long)ttl_ms);
		argv[3] = "PX";
		lens[3] = 2;
		argv[4] = ttl_str;
		lens[4] = (size_t)tlen;
		argc = 5;
	}

	pthread_mutex_lock(&r->mu);
	for (int attempt = 0; attempt < 2; attempt++) {
		int was_connected = (r->fd >= 0);
		if (tcp_connect(r) != 0) break;
		char line[256];
		if (tcp_send_cmd(r->fd, argc, argv, lens) == 0 &&
		    tcp_read_line(r, line, sizeof(line)) >= 0 && strcmp(line, "+OK") == 0) {
			pthread_mutex_unlock(&r->mu);
			return 0;
		}
		tcp_close(r);
		if (!was_connected || attempt > 0) break;
	}
	pthread_mutex_unlock(&r->mu);
	return -1;
}

static int tcp_del(void *impl, const char *key) {
	tcp_redis_impl *r = (tcp_redis_impl *)impl;
	if (!r || !key) return -1;

	const char *argv[2] = { "DEL", key };
	pthread_mutex_lock(&r->mu);
	for (int attempt = 0; attempt < 2; attempt++) {
		int was_connected = (r->fd >= 0);
		if (tcp_connect(r) != 0) break;
		char line[256];
		int64_t count = 0;
		if (tcp_send_cmd(r->fd, 2, argv, NULL) == 0 &&
		    tcp_read_line(r, line, sizeof(line)) >= 0 && line[0] == ':' &&
		    parse_strict_i64(line + 1, &count) == 0 && count >= 0 && count <= INT_MAX) {
			pthread_mutex_unlock(&r->mu);
			return (int)count;
		}
		tcp_close(r);
		if (!was_connected || attempt > 0) break;
	}
	pthread_mutex_unlock(&r->mu);
	return -1;
}

static int tcp_publish(void *impl, const char *channel, const void *msg, size_t len) {
	tcp_redis_impl *r = (tcp_redis_impl *)impl;
	if (!r || !channel || (!msg && len > 0)) return -1;

	const char *argv[3] = { "PUBLISH", channel, (const char *)msg };
	size_t lens[3] = { 7, strlen(channel), len };
	pthread_mutex_lock(&r->mu);
	for (int attempt = 0; attempt < 2; attempt++) {
		int was_connected = (r->fd >= 0);
		if (tcp_connect(r) != 0) break;
		char line[256];
		int64_t subs = 0;
		if (tcp_send_cmd(r->fd, 3, argv, lens) == 0 &&
		    tcp_read_line(r, line, sizeof(line)) >= 0 && line[0] == ':' &&
		    parse_strict_i64(line + 1, &subs) == 0 && subs >= 0 && subs <= INT_MAX) {
			pthread_mutex_unlock(&r->mu);
			return (int)subs;
		}
		tcp_close(r);
		if (!was_connected || attempt > 0) break;
	}
	pthread_mutex_unlock(&r->mu);
	return -1;
}

static void tcp_destroy(void *impl) {
	tcp_redis_impl *r = (tcp_redis_impl *)impl;
	if (!r) return;
	tcp_close(r);
	pthread_mutex_destroy(&r->mu);
	free(r);
}

static const hw_redis_ops TCP_REDIS_OPS = {
	.hmget = tcp_hmget,
	.get = tcp_get,
	.set = tcp_set,
	.del = tcp_del,
	.publish = tcp_publish,
	.subscribe = NULL,
	.unsubscribe = NULL,
	.destroy = tcp_destroy,
};

hw_redis_client *hw_redis_client_new_tcp(const char *host, uint16_t port, const char *password,
                                         int db, int timeout_ms) {
	tcp_redis_impl *r = calloc(1, sizeof(*r));
	if (!r) return NULL;
	snprintf(r->host, sizeof(r->host), "%s", (host && *host) ? host : "terp.db");
	r->port = port ? port : 6380;
	if (password && *password) snprintf(r->password, sizeof(r->password), "%s", password);
	r->db = db;
	r->timeout_ms = timeout_ms > 0 ? timeout_ms : 200;
	r->fd = -1;
	pthread_mutex_init(&r->mu, NULL);

	hw_redis_client *rc = hw_redis_client_wrap(r, &TCP_REDIS_OPS, 1);
	if (!rc) {
		tcp_destroy(r);
		return NULL;
	}
	return rc;
}
