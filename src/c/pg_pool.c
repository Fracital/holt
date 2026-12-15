/*
 * src/c/pg_pool.c - bounded thread-safe Postgres connection pool (libpq) shared across
 * Holt and holyWisp domain services, plus external pool wrapper for zero-duplicate injection.
 */
#include "internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HOLT_HAVE_LIBPQ
#include <libpq-fe.h>
#endif

void hw_pg_result_free(hw_pg_result *res) {
	if (!res) return;
	if (res->rows) {
		for (size_t i = 0; i < res->row_count; i++) {
			if (res->rows[i].cols) {
				for (size_t c = 0; c < res->rows[i].col_count; c++) {
					free(res->rows[i].cols[c]);
				}
				free(res->rows[i].cols);
			}
		}
		free(res->rows);
	}
	memset(res, 0, sizeof(*res));
}

hw_pg_pool *hw_pg_pool_wrap(void *impl, const hw_pg_pool_ops *ops, int owns_impl) {
	if (!ops || !ops->exec_params) return NULL;
	hw_pg_pool *p = calloc(1, sizeof(*p));
	if (!p) return NULL;
	p->impl = impl;
	p->ops = ops;
	p->owns_impl = owns_impl;
	return p;
}

void hw_pg_pool_free(hw_pg_pool *pool) {
	if (!pool) return;
	if (pool->owns_impl && pool->ops && pool->ops->destroy) {
		pool->ops->destroy(pool->impl);
	}
	free(pool);
}

#ifdef HOLT_HAVE_LIBPQ

typedef struct libpq_pool_impl {
	pthread_mutex_t mu;
	pthread_cond_t cv;
	char conninfo[512];
	size_t max_conns;
	size_t active;
	size_t waiters;
	size_t idle_count;
	PGconn **idle;
	int shutting_down;
} libpq_pool_impl;

static PGconn *libpq_acquire(libpq_pool_impl *p, int *from_idle_out) {
	if (from_idle_out) *from_idle_out = 0;
	pthread_mutex_lock(&p->mu);
	for (;;) {
		if (p->shutting_down) {
			pthread_mutex_unlock(&p->mu);
			return NULL;
		}
		if (p->idle_count > 0) {
			PGconn *conn = p->idle[--p->idle_count];
			p->active++;
			pthread_mutex_unlock(&p->mu);
			if (PQstatus(conn) != CONNECTION_OK) {
				PQreset(conn);
				if (PQstatus(conn) != CONNECTION_OK) {
					PQfinish(conn);
					pthread_mutex_lock(&p->mu);
					p->active--;
					pthread_cond_broadcast(&p->cv);
					continue; // Try next idle conn or open a fresh one
				}
			}
			if (from_idle_out) *from_idle_out = 1;
			return conn;
		}
		if (p->active < p->max_conns) {
			p->active++;
			pthread_mutex_unlock(&p->mu);
			PGconn *conn = PQconnectdb(p->conninfo);
			if (!conn || PQstatus(conn) != CONNECTION_OK) {
				if (conn) PQfinish(conn);
				pthread_mutex_lock(&p->mu);
				p->active--;
				pthread_cond_broadcast(&p->cv);
				pthread_mutex_unlock(&p->mu);
				return NULL;
			}
			return conn;
		}
		p->waiters++;
		pthread_cond_wait(&p->cv, &p->mu);
		p->waiters--;
		if (p->shutting_down) {
			pthread_cond_broadcast(&p->cv);
			pthread_mutex_unlock(&p->mu);
			return NULL;
		}
	}
}

static void libpq_release(libpq_pool_impl *p, PGconn *conn, int healthy) {
	int finish_outside = 0;
	pthread_mutex_lock(&p->mu);
	p->active--;
	if (healthy && !p->shutting_down && p->idle_count < p->max_conns) {
		p->idle[p->idle_count++] = conn;
	} else {
		finish_outside = 1;
	}
	pthread_cond_broadcast(&p->cv);
	pthread_mutex_unlock(&p->mu);
	// Close unhealthy/overflow connections outside the mutex to avoid blocking waiters on network I/O.
	if (finish_outside) PQfinish(conn);
}

static int libpq_exec_params(void *impl, const char *sql, int nparams, const char *const *params,
                             hw_pg_result *out) {
	libpq_pool_impl *p = (libpq_pool_impl *)impl;
	if (!p || !sql || !out) return -1;
	memset(out, 0, sizeof(*out));

	// Retry once if a pooled idle connection died before the query ran.
	for (int attempt = 0; attempt < 2; attempt++) {
		int from_idle = 0;
		PGconn *conn = libpq_acquire(p, &from_idle);
		if (!conn) {
			snprintf(out->err, sizeof(out->err), "postgres pool unavailable");
			return -1;
		}

		PGresult *res = PQexecParams(conn, sql, nparams, NULL, params, NULL, NULL, 0);
		if (!res) {
			snprintf(out->err, sizeof(out->err), "%s", PQerrorMessage(conn));
			libpq_release(p, conn, 0);
			if (from_idle && attempt == 0) continue;
			return -1;
		}

		ExecStatusType st = PQresultStatus(res);
		if (st != PGRES_TUPLES_OK && st != PGRES_COMMAND_OK) {
			int conn_ok = (PQstatus(conn) == CONNECTION_OK);
			snprintf(out->err, sizeof(out->err), "%s", PQresultErrorMessage(res));
			PQclear(res);
			libpq_release(p, conn, conn_ok);
			if (from_idle && !conn_ok && attempt == 0) continue;
			return -1;
		}

		int nrows = PQntuples(res);
		int ncols = PQnfields(res);
		out->col_count = (size_t)(ncols > 0 ? ncols : 0);
		if (nrows > 0 && ncols > 0) {
			out->rows = calloc((size_t)nrows, sizeof(*out->rows));
			if (!out->rows) {
				PQclear(res);
				libpq_release(p, conn, 1);
				return -1;
			}
			out->row_count = (size_t)nrows;
			for (int r = 0; r < nrows; r++) {
				out->rows[r].cols = calloc((size_t)ncols, sizeof(char *));
				if (!out->rows[r].cols) {
					hw_pg_result_free(out);
					PQclear(res);
					libpq_release(p, conn, 1);
					return -1;
				}
				out->rows[r].col_count = (size_t)ncols;
				for (int c = 0; c < ncols; c++) {
					if (!PQgetisnull(res, r, c)) {
						const char *v = PQgetvalue(res, r, c);
						size_t len = (size_t)PQgetlength(res, r, c);
						out->rows[r].cols[c] = malloc(len + 1u);
						if (!out->rows[r].cols[c]) {
							hw_pg_result_free(out);
							PQclear(res);
							libpq_release(p, conn, 1);
							return -1;
						}
						memcpy(out->rows[r].cols[c], v, len);
						out->rows[r].cols[c][len] = '\0';
					}
				}
			}
		}

		PQclear(res);
		libpq_release(p, conn, 1);
		return 0;
	}
	return -1;
}

static void libpq_stats(void *impl, size_t *active_out, size_t *idle_out, size_t *max_out) {
	libpq_pool_impl *p = (libpq_pool_impl *)impl;
	pthread_mutex_lock(&p->mu);
	if (active_out) *active_out = p->active;
	if (idle_out) *idle_out = p->idle_count;
	if (max_out) *max_out = p->max_conns;
	pthread_mutex_unlock(&p->mu);
}

static void libpq_destroy(void *impl) {
	libpq_pool_impl *p = (libpq_pool_impl *)impl;
	if (!p) return;
	pthread_mutex_lock(&p->mu);
	p->shutting_down = 1;
	pthread_cond_broadcast(&p->cv);
	// Drain all active queries and blocked waiters before freeing pool state.
	while (p->active > 0 || p->waiters > 0) {
		pthread_cond_wait(&p->cv, &p->mu);
	}
	for (size_t i = 0; i < p->idle_count; i++) {
		PQfinish(p->idle[i]);
	}
	p->idle_count = 0;
	pthread_mutex_unlock(&p->mu);
	free(p->idle);
	pthread_cond_destroy(&p->cv);
	pthread_mutex_destroy(&p->mu);
	free(p);
}

static const hw_pg_pool_ops LIBPQ_POOL_OPS = {
	.exec_params = libpq_exec_params,
	.stats = libpq_stats,
	.destroy = libpq_destroy,
};

hw_pg_pool *hw_pg_pool_new_libpq(const char *conninfo, size_t max_conns, int connect_timeout_s) {
	if (!conninfo || !*conninfo) return NULL;
	if (max_conns == 0) max_conns = 8;
	if (max_conns > 128) max_conns = 128;

	libpq_pool_impl *p = calloc(1, sizeof(*p));
	if (!p) return NULL;
	p->idle = calloc(max_conns, sizeof(PGconn *));
	if (!p->idle) {
		free(p);
		return NULL;
	}

	int n;
	if (connect_timeout_s > 0 && strstr(conninfo, "connect_timeout") == NULL) {
		int is_uri = (strncmp(conninfo, "postgres://", 11) == 0 ||
		              strncmp(conninfo, "postgresql://", 13) == 0);
		const char *sep = is_uri ? (strchr(conninfo, '?') ? "&" : "?") : " ";
		n = snprintf(p->conninfo, sizeof(p->conninfo), "%s%sconnect_timeout=%d",
		             conninfo, sep, connect_timeout_s);
	} else {
		n = snprintf(p->conninfo, sizeof(p->conninfo), "%s", conninfo);
	}
	if (n < 0 || (size_t)n >= sizeof(p->conninfo)) {
		free(p->idle);
		free(p);
		return NULL;
	}

	p->max_conns = max_conns;
	pthread_mutex_init(&p->mu, NULL);
	pthread_cond_init(&p->cv, NULL);

	hw_pg_pool *pool = hw_pg_pool_wrap(p, &LIBPQ_POOL_OPS, 1);
	if (!pool) {
		libpq_destroy(p);
		return NULL;
	}
	return pool;
}

#else

hw_pg_pool *hw_pg_pool_new_libpq(const char *conninfo, size_t max_conns, int connect_timeout_s) {
	(void)conninfo;
	(void)max_conns;
	(void)connect_timeout_s;
	return NULL;
}

#endif
