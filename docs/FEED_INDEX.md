# The offline feed index

holt's live filter checks ask each vendor over the network, which costs a round trip per vendor
per request. Some filtering products publish the same information as a plain list instead, and
those lists can be fetched on a schedule and answered with a local lookup.

`tooling/feeds_index.py` is that offline job. It fetches the public lists over the SOCKS5 proxy,
normalizes each entry into a host, and writes one sorted hashed set per list. The C reader
(`src/c/filter_feed_index.c`) loads those files and answers "is this host in this list" with a
binary search, so the check path adds no network latency.

## Why the six public verdict endpoints are not here

Six public check endpoints were measured on 2026-12-21 and none of them carries a verdict that
discriminates between a clean host, a malware host, an adult host and a phishing host:

| Endpoint | What it actually answers |
| :--- | :--- |
| `api.quad9.net/search/<host>` | 404. The path does not exist, and `api.quad9.net` serves the Quad9 marketing site. |
| `dns.quad9.net/dns-query` | 505 "requires HTTP/2". A transport detail, not a verdict. |
| `dbl.spamhaus.org` | 127.255.255.254 for every host alike, which is the "public resolver, query refused" code. |
| `multi.uribl.com`, `black.uribl.com` | 127.0.0.1 for `example.com` and `nosuchdomain.invalid` alike. A listing is not a verdict. |
| `pulsedive.com/api/info.php` | A real risk verdict, but the free tier is capped at 10 requests a day and answers 429. |
| `otx.alienvault.com` | `pulse_info.count` does not discriminate: Wikipedia scores 50, Phishtank 2, the malware host 4. |
| `urlscan.io` | The search total does not discriminate, and `/api/v1/result/<uuid>/` plus the verdict filter both 403 without a key. |

The Pulsedive and OTX hooks are kept in the indexer behind an optional key, never in the live path.
The reason is in the code: the free tier caps and the counts do not discriminate.

## The lists that are indexed

| Feed id | Label | Source |
| :--- | :--- | :--- |
| `openphish` | Phishing | `https://openphish.com/feed.txt` |
| `certpl` | Phishing | `https://hole.cert.pl/domains/v2/domains.txt` |
| `hagezi-nsfw` | Mature | `hagezi/dns-blocklists` `wildcard/nsfw-onlydomains.txt` |
| `hagezi-gambling` | Gambling | `hagezi/dns-blocklists` `wildcard/gambling-onlydomains.txt` |
| `hagezi-multi` | Advertising | `hagezi/dns-blocklists` `wildcard/multi-onlydomains.txt` |
| `hagezi-pro` | Advertising | `hagezi/dns-blocklists` `wildcard/pro-onlydomains.txt` |
| `hagezi-pro-plus` | Advertising | `hagezi/dns-blocklists` `wildcard/pro.plus-onlydomains.txt` |
| `hagezi-ultimate` | Advertising | `hagezi/dns-blocklists` `wildcard/ultimate-onlydomains.txt` |
| `feodo` | Malware & Phishing | `https://feodotracker.abuse.ch/downloads/ipblocklist.json` |
| `stevenblack` | Advertising | `StevenBlack/hosts` |
| `adaway` | Advertising | `https://adaway.org/hosts.txt` |
| `yoyo` | Advertising | `pgl.yoyo.org` |

The HaGeZi lists come from `raw.githubusercontent.com`. The jsdelivr paths answer 403 with
"Package size exceeded".

## Running it

```sh
# Build every list into the default location.
python3 tooling/feeds_index.py --out /var/lib/holt/feeds

# Build one list, ignoring a file that is less than an hour old.
python3 tooling/feeds_index.py --out /var/lib/holt/feeds --only openphish

# Show what the indexer knows about.
python3 tooling/feeds_index.py --list
```

The system python3 has no PySocks, so every request dies with
"InvalidSchema: Missing dependencies for SOCKS support" unless the interpreter has it. Use
`tooling/scratch/.venv/bin/python`, which has requests and PySocks.

Egress goes through the proxy named by `HOLT_FEEDS_SOCKS`, default `socks5h://127.0.0.1:11080`.

A file that is less than an hour old is left alone unless `--refresh` is passed, so a refresh is
cheap and the mtime in the header says how old the data is.

## The file format

One file per feed, named `<feed id>.idx`, plus a `manifest.json` beside them.

```
offset  size  field
     0     8  magic "HOLTFIDX"
     8     1  format version
     9     7  reserved
    16     2  feed id length
    18    64  feed id, NUL padded
    82     8  hash count, little endian
    90     8  fetched at, unix seconds, little endian
    98   256  source url, NUL padded
   354    64  reserved
   418     -  hash array, count entries of 8 bytes, little endian, sorted
```

The header is padded to a whole number of 8 byte words so the hash array stays aligned.

The hash is FNV-1a over the lowercased host. The set holds the host plus every parent suffix down
to two labels, so a list entry for `example.com` also matches `www.example.com` and a bare TLD is
never indexed. An IPv4 address has no labels to walk and is indexed whole, which is how the Feodo
Tracker entries are found.

## The C reader

```c
#include "filter_feed_index.h"

holt_feed_index set;
if (holt_feed_index_load("/var/lib/holt/feeds/openphish.idx", &set) == 0) {
	int hit = holt_feed_index_contains(&set, "www.example.com");
	holt_feed_index_free(&set);
}
```

`holt_feed_index_lookup_dir()` walks every `.idx` file in a directory and returns the feed that
matched. A host can sit in several lists at once, so the most specific category wins: a phishing
or adult entry beats an advertising entry.

The directory the reader uses is `HOLT_FEED_INDEX_DIR`, default `/var/lib/holt/feeds`.

## The test

`tests/c/test_filter_feed_index.c` is a ctest (`test_filter_feed_index`). It writes its own index
files, so it needs neither the network nor a fetched feed. It checks that a known member host is
found and a known clean host is not, that a parent suffix entry matches a subdomain, that a
malformed file is rejected, that the most specific feed wins, and that an IPv4 address is found.

```sh
cd build-c && ctest -R test_filter_feed_index --output-on-failure
```
