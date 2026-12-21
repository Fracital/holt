/*
 * tests/c/test_filter_feed_index.c - Unit tests for the offline feed index
 * reader: member hits, clean misses, parent suffix matching, and the
 * directory scan.
 *
 * The test writes its own index files so it stays hermetic and does not
 * depend on the network or on a feed having been fetched.
 */
#define _POSIX_C_SOURCE 200809L

#include "filter_feed_index.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_checks = 0;
static int g_failures = 0;

#define CHECK(cond, msg)                                                                           \
	do {                                                                                           \
		g_checks++;                                                                                \
		if (!(cond)) {                                                                             \
			fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, (msg));                        \
			g_failures++;                                                                          \
		}                                                                                          \
	} while (0)

#define CHECK_EQ(a, b, msg)                                                                        \
	do {                                                                                           \
		g_checks++;                                                                                \
		if ((a) != (b)) {                                                                          \
			fprintf(stderr, "FAIL %s:%d: %s (got %ld, want %ld)\n", __FILE__, __LINE__, (msg),     \
			        (long)(a), (long)(b));                                                         \
			g_failures++;                                                                          \
		}                                                                                          \
	} while (0)

#define CHECK_STR(a, b, msg)                                                                       \
	do {                                                                                           \
		g_checks++;                                                                                \
		if (strcmp((a), (b)) != 0) {                                                               \
			fprintf(stderr, "FAIL %s:%d: %s (got \"%s\", want \"%s\")\n", __FILE__, __LINE__,      \
			        (msg), (a), (b));                                                              \
			g_failures++;                                                                          \
		}                                                                                          \
	} while (0)

static void write_le64(unsigned char *p, uint64_t value) {
	for (int i = 0; i < 8; i++) {
		p[i] = (unsigned char)((value >> (i * 8)) & 0xffu);
	}
}

/* Write an index file in the format the indexer produces. */
static int write_index(const char *path, const char *feed_id, const char *const *hosts, size_t count) {
	size_t header_len = 418;
	while (header_len % 8u != 0u) {
		header_len++;
	}

	FILE *fp = fopen(path, "wb");
	if (!fp) {
		return -1;
	}

	unsigned char header[512];
	memset(header, 0, sizeof(header));
	memcpy(header, "HOLTFIDX", 8);
	header[8] = 1;
	uint16_t id_len = (uint16_t)strlen(feed_id);
	header[16] = (unsigned char)(id_len & 0xffu);
	header[17] = (unsigned char)((id_len >> 8) & 0xffu);
	memcpy(header + 18, feed_id, id_len);
	write_le64(header + 82, (uint64_t)count);
	write_le64(header + 90, 1700000000ull);
	memcpy(header + 98, "https://example.invalid/feed.txt", 30);

	if (fwrite(header, 1, header_len, fp) != header_len) {
		fclose(fp);
		return -1;
	}

	for (size_t i = 0; i < count; i++) {
		unsigned char raw[8];
		write_le64(raw, holt_feed_index_hash(hosts[i]));
		if (fwrite(raw, 1, 8, fp) != 8) {
			fclose(fp);
			return -1;
		}
	}
	fclose(fp);
	return 0;
}

/* The indexer stores the host plus every parent suffix down to two labels. */
static int write_index_with_suffixes(const char *path, const char *feed_id, const char *const *hosts,
                                     size_t count) {
	char storage[512][256];
	const char *list[512];
	size_t n = 0;

	for (size_t i = 0; i < count; i++) {
		char labels[256];
		snprintf(labels, sizeof(labels), "%s", hosts[i]);

		/* Keep every suffix that carries two labels or more, so the full host
		 * is included and a bare label never is. */
		size_t label_count = 1;
		for (char *p = labels; *p; p++) {
			if (*p == '.') {
				label_count++;
			}
		}

		for (size_t start = 0; start + 1 < label_count + 1u; start++) {
			if (label_count - start < 2u) {
				break;
			}
			char suffix[256];
			snprintf(suffix, sizeof(suffix), "%s", labels);
			char *cursor = suffix;
			for (size_t skip = 0; skip < start; skip++) {
				cursor = strchr(cursor, '.');
				if (!cursor) {
					break;
				}
				cursor++;
			}
			if (!cursor || !*cursor) {
				continue;
			}
			if (n < sizeof(list) / sizeof(list[0])) {
				snprintf(storage[n], sizeof(storage[0]), "%s", cursor);
				list[n] = storage[n];
				n++;
			}
		}
	}

	return write_index(path, feed_id, list, n);
}

static void test_hash_is_fnv1a(void) {
	/* The indexer computes this the same way, so the reader and the writer agree. */
	CHECK_EQ(holt_feed_index_hash("example.com") == holt_feed_index_hash("example.com"), 1,
	         "hash is stable");
	CHECK(holt_feed_index_hash("example.com") != holt_feed_index_hash("example.org"),
	      "different hosts hash differently");
	/* FNV-1a over an empty string is the offset basis. */
	CHECK_EQ(holt_feed_index_hash(""), 1469598103934665603ull, "empty host hashes to the offset basis");
	CHECK_EQ(holt_feed_index_hash(NULL), 0, "null host hashes to zero");
}

static void test_load_and_contains(void) {
	char dir[] = "/tmp/holt-feed-index-XXXXXX";
	if (!mkdtemp(dir)) {
		fprintf(stderr, "FAIL: cannot create temp dir\n");
		g_failures++;
		return;
	}
	char path[512];
	snprintf(path, sizeof(path), "%s/canary.idx", dir);

	const char *hosts[] = { "malware.wicar.org", "porn.com", "example.org" };
	CHECK_EQ(write_index_with_suffixes(path, "canary", hosts, 3), 0, "write index file");

	holt_feed_index set;
	CHECK_EQ(holt_feed_index_load(path, &set), 0, "load index file");
	CHECK(set.loaded == 1, "set reports loaded");
	CHECK_STR(set.feed_id, "canary", "feed id round trips");
	CHECK_EQ(set.count > 0, 1, "hash count is positive");

	/* A known member host is found. */
	CHECK_EQ(holt_feed_index_contains(&set, "malware.wicar.org"), 1, "member host is found");
	CHECK_EQ(holt_feed_index_contains(&set, "porn.com"), 1, "member host is found");

	/* A known clean host is not found. */
	CHECK_EQ(holt_feed_index_contains(&set, "example.com"), 0, "clean host is not found");
	CHECK_EQ(holt_feed_index_contains(&set, "www.google.com"), 0, "clean host is not found");
	CHECK_EQ(holt_feed_index_contains(&set, "nosuchdomain.invalid"), 0, "clean host is not found");

	/* A parent suffix entry matches a subdomain, both ways round. */
	CHECK_EQ(holt_feed_index_contains(&set, "www.porn.com"), 1, "subdomain matches parent entry");
	CHECK_EQ(holt_feed_index_contains(&set, "malware.wicar.org."), 1, "trailing dot still matches");

	holt_feed_index_free(&set);
	CHECK(set.hashes == NULL, "free releases the hash array");
	CHECK_EQ(set.count, 0, "free clears the count");

	unlink(path);
	rmdir(dir);
}

static void test_load_rejects_bad_files(void) {
	holt_feed_index set;

	CHECK_EQ(holt_feed_index_load("/tmp/holt-no-such-feed-index/missing.idx", &set), -1,
	         "missing file is rejected");
	CHECK(set.loaded == 0, "missing file leaves the set unloaded");

	char dir[] = "/tmp/holt-feed-index-bad-XXXXXX";
	if (!mkdtemp(dir)) {
		fprintf(stderr, "FAIL: cannot create temp dir\n");
		g_failures++;
		return;
	}
	char path[512];
	snprintf(path, sizeof(path), "%s/bad.idx", dir);

	FILE *fp = fopen(path, "wb");
	CHECK(fp != NULL, "create bad file");
	if (fp) {
		fwrite("NOTAFILE", 1, 8, fp);
		fwrite("\x00\x00\x00\x00\x00\x00\x00\x00", 1, 8, fp);
		fclose(fp);
	}
	CHECK_EQ(holt_feed_index_load(path, &set), -1, "wrong magic is rejected");

	fp = fopen(path, "wb");
	if (fp) {
		unsigned char header[512];
		memset(header, 0, sizeof(header));
		memcpy(header, "HOLTFIDX", 8);
		header[8] = 99; /* wrong version */
		fwrite(header, 1, sizeof(header), fp);
		fclose(fp);
	}
	CHECK_EQ(holt_feed_index_load(path, &set), -1, "wrong version is rejected");

	unlink(path);
	rmdir(dir);
}

static void test_lookup_dir(void) {
	char dir[] = "/tmp/holt-feed-index-dir-XXXXXX";
	if (!mkdtemp(dir)) {
		fprintf(stderr, "FAIL: cannot create temp dir\n");
		g_failures++;
		return;
	}

	char path[512];
	snprintf(path, sizeof(path), "%s/openphish.idx", dir);
	const char *hosts[] = { "phishy-login.example" };
	CHECK_EQ(write_index_with_suffixes(path, "openphish", hosts, 1), 0, "write openphish index");

	/* A second feed that also matches, with a lower priority. */
	snprintf(path, sizeof(path), "%s/yoyo.idx", dir);
	const char *ad_hosts[] = { "phishy-login.example" };
	CHECK_EQ(write_index_with_suffixes(path, "yoyo", ad_hosts, 1), 0, "write yoyo index");

	char feed_id[64];
	char label[64];
	feed_id[0] = '\0';
	label[0] = '\0';

	CHECK_EQ(holt_feed_index_lookup_dir(dir, "phishy-login.example", feed_id, sizeof(feed_id), label,
	                                    sizeof(label)),
	         1, "directory lookup finds the member host");
	CHECK_STR(feed_id, "openphish", "the most specific feed wins");
	CHECK_STR(label, "Phishing", "phishing feed reports the phishing label");

	feed_id[0] = '\0';
	CHECK_EQ(holt_feed_index_lookup_dir(dir, "clean.example.com", feed_id, sizeof(feed_id), label,
	                                    sizeof(label)),
	         0, "directory lookup misses a clean host");

	CHECK_EQ(holt_feed_index_lookup_dir("/tmp/holt-no-such-feed-dir", "x.example", feed_id,
	                                    sizeof(feed_id), label, sizeof(label)),
	         -1, "missing directory is an error");

	unlink(path);
	rmdir(dir);
}

/* An IPv4 address is indexed whole, so a Feodo Tracker entry is found. */
static void test_ipv4_address_lookup(void) {
	char dir[] = "/tmp/holt-feed-index-ip-XXXXXX";
	if (!mkdtemp(dir)) {
		fprintf(stderr, "FAIL: cannot create temp dir\n");
		g_failures++;
		return;
	}
	char path[512];
	snprintf(path, sizeof(path), "%s/feodo.idx", dir);

	const char *hosts[] = { "162.243.103.246" };
	CHECK_EQ(write_index(path, "feodo", hosts, 1), 0, "write feodo index");

	holt_feed_index set;
	CHECK_EQ(holt_feed_index_load(path, &set), 0, "load feodo index");
	CHECK_EQ(holt_feed_index_contains(&set, "162.243.103.246"), 1, "an IP address is found");
	CHECK_EQ(holt_feed_index_contains(&set, "162.243.103.247"), 0, "another IP address is not found");
	holt_feed_index_free(&set);

	unlink(path);
	rmdir(dir);
}

int main(void) {
	test_hash_is_fnv1a();
	test_load_and_contains();
	test_load_rejects_bad_files();
	test_lookup_dir();
	test_ipv4_address_lookup();

	if (g_failures > 0) {
		fprintf(stderr, "\n%d of %d checks failed\n", g_failures, g_checks);
		return 1;
	}
	printf("all %d checks passed\n", g_checks);
	return 0;
}
