#!/usr/bin/env python3
"""Build a compact offline host index from public filtering feeds.

Why this exists: the live per-check probes all cost a network round trip per
vendor per request, and the public feeds that do carry a verdict are either
rate limited or a plain listing. A feed index moves the listing to a periodic
offline job and leaves the check path as a local lookup.

What it produces: one sorted, hashed set file per feed under the output
directory, plus a manifest that records where each file came from and when it
was fetched. The check path never opens the network for this data.

The hash is FNV-1a over the lowercased exact listed host. The C reader
(holt_feed_index_contains in src/c/filter_feed_index.c) walks parent suffixes
of the queried host at lookup time, so listing "ads.google.com" matches
"ads.google.com" and "sub.ads.google.com" without poisoning "google.com".

Usage:
  python3 tooling/feeds_index.py --out /var/lib/holt/feeds
  python3 tooling/feeds_index.py --out tooling/scratch/feeds --only openphish,bagezi
  python3 tooling/feeds_index.py --list

Egress: every request leaves through the SOCKS5 proxy named by HOLT_FEEDS_SOCKS
(default socks5h://127.0.0.1:11080). The system python3 has no PySocks, so
every call dies with "InvalidSchema: Missing dependencies for SOCKS support"
unless the interpreter has it. Use tooling/scratch/.venv/bin/python, which
has requests and PySocks.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from urllib.parse import urlparse

# The C reader's file magic and version. src/c/filter_feed_index.h must agree.
MAGIC = b"HOLTFIDX"
FORMAT_VERSION = 1

FNV_OFFSET = 1469598103934665603
FNV_PRIME = 1099511628211
MASK64 = (1 << 64) - 1

SOCKS = os.environ.get("HOLT_FEEDS_SOCKS", "socks5h://127.0.0.1:11080")
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36"


def fnv1a(text: str) -> int:
    h = FNV_OFFSET
    for byte in text.encode("utf-8"):
        h ^= byte
        h = (h * FNV_PRIME) & MASK64
    return h


def parent_suffixes(host: str) -> list[str]:
    """The host and every parent suffix down to two labels.

    "a.b.example.com" gives a.b.example.com, b.example.com, example.com.
    Two labels is the floor so a bare "com" is never indexed. An IPv4 address
    has no labels to walk, so it is indexed whole.
    """
    if re.match(r"^[0-9.]+$", host):
        return [host]
    labels = host.split(".")
    if len(labels) < 2:
        return [host]
    return [".".join(labels[i:]) for i in range(len(labels) - 1)]


def normalize_host(raw: str) -> str | None:
    """Pull one host out of a feed line, or None when the line is not a host."""
    line = raw.strip()
    if not line or line[0] in "#![":
        return None

    if line.startswith("||"):
        # Adblock syntax: ||host^ or ||host^$options
        host = line[2:].split("^")[0].split("/")[0].split(":")[0].split("$")[0]
    elif re.match(r"^(0\.0\.0\.0|127\.0\.0\.1|::1?)\s", line):
        # Hosts file: 0.0.0.0 host
        parts = line.split()
        if len(parts) < 2:
            return None
        host = parts[1]
    elif "://" in line:
        try:
            host = urlparse(line).hostname or ""
        except ValueError:
            return None
    elif line.startswith("phish_id") or "," in line and line.split(",")[0].isdigit():
        return None
    else:
        host = line.split("/")[0].split(":")[0].split(",")[0]

    host = host.strip().lower().rstrip(".")
    if not host or " " in host or "." not in host:
        return None
    if not re.match(r"^[a-z0-9._-]+$", host):
        return None
    # A host with an empty label is malformed.
    if ".." in host or host.startswith(".") or host.endswith("."):
        return None
    return host


# Every feed the indexer knows about. "kind" selects the parser, "label" is the
# category holt reports for a hit, and "id" is the filename stem.
FEEDS: dict[str, dict] = {
    "openphish": {
        "label": "Phishing",
        "url": "https://openphish.com/feed.txt",
        "note": "OpenPhish community feed of live phishing URLs.",
    },
    "certpl": {
        "label": "Phishing",
        "url": "https://hole.cert.pl/domains/v2/domains.txt",
        "note": "CERT Polska warning list of malicious domains.",
    },
    "hagezi-multi": {
        "label": "Advertising",
        "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/multi-onlydomains.txt",
        "note": "HaGeZi multi list, ad and tracking domains.",
    },
    "hagezi-pro": {
        "label": "Advertising",
        "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt",
        "note": "HaGeZi pro list, ad and tracking domains.",
    },
    "hagezi-pro-plus": {
        "label": "Advertising",
        "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro.plus-onlydomains.txt",
        "note": "HaGeZi pro plus list, ad and tracking domains.",
    },
    "hagezi-nsfw": {
        "label": "Mature",
        "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/nsfw-onlydomains.txt",
        "note": "HaGeZi nsfw list, adult and dating domains.",
    },
    "hagezi-gambling": {
        "label": "Gambling",
        "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/gambling-onlydomains.txt",
        "note": "HaGeZi gambling list, casino and betting domains.",
    },
    "hagezi-ultimate": {
        "label": "Advertising",
        "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/ultimate-onlydomains.txt",
        "note": "HaGeZi ultimate list, every ad and tracking domain he tracks.",
    },
    "feodo": {
        "label": "Malware & Phishing",
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
        "kind": "json-feodo",
        "note": "Feodo Tracker botnet command and control servers.",
    },
    "pulsedive": {
        "label": "Malware & Phishing",
        "url": "https://pulsedive.com/api/info.php",
        "kind": "json-pulsedive",
        "needs_key": "PULSEDIVE_API_KEY",
        "note": (
            "Pulsedive risk verdicts. The free tier is capped at 10 requests a "
            "day, so this belongs in the offline indexer behind a key and not in "
            "the live check path."
        ),
    },
    "otx": {
        "label": "Malware & Phishing",
        "url": "https://otx.alienvault.com/api/v1/indicators/domain",
        "kind": "json-otx",
        "needs_key": "OTX_API_KEY",
        "note": (
            "AlienVault OTX domain pulses. The pulse counts do not discriminate "
            "between hosts, so only the domains OTX itself marks as malicious "
            "are indexed."
        ),
    },
    "stevenblack": {
        "label": "Advertising",
        "url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        "note": "StevenBlack unified hosts file, ad and tracking domains.",
    },
    "adaway": {
        "label": "Advertising",
        "url": "https://adaway.org/hosts.txt",
        "note": "AdAway default hosts file, ad and tracking domains.",
    },
    "yoyo": {
        "label": "Advertising",
        "url": "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=adblockplus&showintro=0&mimetype=plaintext",
        "note": "Yoyo adblock list.",
    },
    "oisd-big": {
        "label": "Advertising",
        "url": "https://big.oisd.nl/domainswild",
        "note": "OISD big domain blocklist (matches dnsbl-feeds prefix oisd).",
    },
    "ut1-adult": {
        "label": "Pornography",
        "url": "https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/adult/domains",
        "note": "UT1 Toulouse Capitole blacklist: adult (matches ut1-toulouse prefix ut1-).",
    },
    "ut1-gambling": {
        "label": "Gambling",
        "url": "https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/gambling/domains",
        "note": "UT1 Toulouse Capitole blacklist: gambling.",
    },
    "ut1-phishing": {
        "label": "Phishing",
        "url": "https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/phishing/domains",
        "note": "UT1 Toulouse Capitole blacklist: phishing.",
    },
    "ut1-malware": {
        "label": "Malware",
        "url": "https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/malware/domains",
        "note": "UT1 Toulouse Capitole blacklist: malware.",
    },
    "ut1-publicite": {
        "label": "Advertising",
        "url": "https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/publicite/domains",
        "note": "UT1 Toulouse Capitole blacklist: advertising.",
    },
    "ut1-games": {
        "label": "Games",
        "url": "https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/games/domains",
        "note": "UT1 Toulouse Capitole blacklist: games.",
    },
    "ut1-social_networks": {
        "label": "Social Networks",
        "url": "https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/social_networks/domains",
        "note": "UT1 Toulouse Capitole blacklist: social networks.",
    },
    "ut1-hacking": {
        "label": "Hacking",
        "url": "https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/hacking/domains",
        "note": "UT1 Toulouse Capitole blacklist: hacking.",
    },
}


def fetch(url: str, timeout: int = 90) -> str:
    """Fetch a feed over the SOCKS proxy and return its body."""
    import requests  # imported late so --list works without the dependency

    proxies = {"http": SOCKS, "https": SOCKS}
    response = requests.get(url, proxies=proxies, timeout=timeout, headers={"User-Agent": USER_AGENT})
    response.raise_for_status()
    return response.text


def parse_domain_feed(body: str) -> set[str]:
    """The hosts in a plain domain list feed."""
    hosts: set[str] = set()
    for line in body.splitlines():
        host = normalize_host(line)
        if host:
            hosts.add(host)
    return hosts


def fetch_pulsedive(host: str, api_key: str, timeout: int = 90) -> str:
    """Ask Pulsedive about one host and return its verdict body."""
    import requests

    proxies = {"http": SOCKS, "https": SOCKS}
    response = requests.get(
        "https://pulsedive.com/api/info.php",
        params={"indicator": host, "pretty": "1", "key": api_key},
        proxies=proxies,
        timeout=timeout,
        headers={"User-Agent": USER_AGENT},
    )
    response.raise_for_status()
    return response.text


def parse_feodo(body: str) -> set[str]:
    """The hosts in the Feodo Tracker JSON export.

    The export is a list of records that carry an ip_address, a port and the
    malware family, and the hostname field is usually null, so the C2 is
    indexed by IP address. An IP address carries no dot separated labels, so
    it is kept whole instead of being split into suffixes.
    """
    hosts: set[str] = set()
    try:
        records = json.loads(body)
    except json.JSONDecodeError:
        return hosts
    if not isinstance(records, list):
        return hosts
    for record in records:
        if not isinstance(record, dict):
            continue
        hostname = record.get("hostname")
        if hostname:
            host = normalize_host(str(hostname))
            if host:
                hosts.add(host)
        address = record.get("ip_address")
        if address:
            text = str(address).strip().lower()
            if re.match(r"^[0-9.]+$", text):
                hosts.add(text)
    return hosts


def write_index(path: str, feed_id: str, hashes: list[int], source_url: str, fetched_at: int) -> int:
    """Write one sorted hashed set file. Returns the number of hashes written."""
    header = bytearray()
    header += MAGIC
    header += bytes([FORMAT_VERSION])
    header += b"\x00" * 7  # reserved, keeps the hash array 8-byte aligned
    header += len(feed_id).to_bytes(2, "little")
    header += feed_id.encode("utf-8").ljust(64, b"\x00")[:64]
    header += len(hashes).to_bytes(8, "little")
    header += fetched_at.to_bytes(8, "little")
    header += source_url.encode("utf-8").ljust(256, b"\x00")[:256]
    header += b"\x00" * 64  # reserved
    # The header must be a whole number of 8-byte words.
    while len(header) % 8 != 0:
        header += b"\x00"

    with open(path, "wb") as handle:
        handle.write(bytes(header))
        for value in hashes:
            handle.write(value.to_bytes(8, "little"))
    return len(hashes)


def parse_pulsedive(body: str) -> set[str]:
    """The host in a Pulsedive verdict, when Pulsedive calls it risky.

    The verdict carries a risk level. The levels "none" and "low" are not a
    block, so only a host Pulsedive rates medium or worse is indexed.
    """
    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        return set()
    if not isinstance(payload, dict):
        return set()

    risk = str(payload.get("risk", "")).strip().lower()
    if risk in ("none", "low", ""):
        return set()

    host = normalize_host(str(payload.get("indicator", "")))
    return {host} if host else set()


def parse_otx(body: str) -> set[str]:
    """The domains OTX itself marks as malicious.

    The pulse counts do not discriminate between hosts, so only the
    reputation field carries meaning here.
    """
    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        return set()
    if not isinstance(payload, dict):
        return set()

    hosts: set[str] = set()
    reputation = payload.get("reputation")
    if isinstance(reputation, int) and reputation > 0:
        host = normalize_host(str(payload.get("indicator", "")))
        if host:
            hosts.add(host)
    for entry in payload.get("pulse_info", {}).get("pulses", []) or []:
        if not isinstance(entry, dict):
            continue
        if "malware" in str(entry.get("name", "")).lower():
            host = normalize_host(str(payload.get("indicator", "")))
            if host:
                hosts.add(host)
            break
    return hosts


def build_one(feed_id: str, spec: dict, out_dir: str, refresh: bool) -> dict:
    target = os.path.join(out_dir, f"{feed_id}.idx")
    fetched_at = int(time.time())

    if not refresh and os.path.exists(target):
        age = fetched_at - int(os.path.getmtime(target))
        if age < 3600:
            return {"feed": feed_id, "status": "cached", "hosts": 0, "hashes": 0, "path": target}

    needs_key = spec.get("needs_key")
    if needs_key:
        api_key = os.environ.get(needs_key, "").strip()
        if not api_key:
            return {
                "feed": feed_id,
                "status": "skipped",
                "error": f"{needs_key} is not set, so the feed was not fetched",
                "hosts": 0,
                "hashes": 0,
                "path": target,
            }
    else:
        api_key = ""

    try:
        if spec.get("kind") == "json-pulsedive":
            # Pulsedive answers for one host at a time, so the seed host is the
            # one the indexer is asked about.
            body = fetch_pulsedive(spec.get("seed_host", "example.com"), api_key)
        else:
            body = fetch(spec["url"])
    except Exception as exc:  # noqa: BLE001 - the reason belongs in the report
        return {
            "feed": feed_id,
            "status": "error",
            "error": f"{type(exc).__name__}: {exc}",
            "hosts": 0,
            "hashes": 0,
            "path": target,
        }

    if spec.get("kind") == "json-feodo":
        hosts = parse_feodo(body)
    elif spec.get("kind") == "json-pulsedive":
        hosts = parse_pulsedive(body)
    elif spec.get("kind") == "json-otx":
        hosts = parse_otx(body)
    else:
        hosts = parse_domain_feed(body)
    hashes: set[int] = set()
    for host in hosts:
        hashes.add(fnv1a(host))

    ordered = sorted(hashes)
    count = write_index(target, feed_id, ordered, spec["url"], fetched_at)
    return {
        "feed": feed_id,
        "status": "ok",
        "label": spec["label"],
        "hosts": len(hosts),
        "hashes": count,
        "bytes": os.path.getsize(target),
        "path": target,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Build the offline holt feed index.")
    parser.add_argument("--out", default="/var/lib/holt/feeds", help="output directory")
    parser.add_argument("--only", default="", help="comma separated feed ids to build")
    parser.add_argument("--refresh", action="store_true", help="rebuild even when the file is fresh")
    parser.add_argument("--list", action="store_true", help="list the known feeds and exit")
    args = parser.parse_args()

    if args.list:
        for feed_id in sorted(FEEDS):
            spec = FEEDS[feed_id]
            print(f"{feed_id}\t{spec['label']}\t{spec['url']}")
        return 0

    selected = sorted(FEEDS)
    if args.only:
        wanted = {name.strip() for name in args.only.split(",") if name.strip()}
        unknown = wanted - set(FEEDS)
        if unknown:
            print(f"unknown feed id: {', '.join(sorted(unknown))}", file=sys.stderr)
            return 2
        selected = sorted(wanted)

    os.makedirs(args.out, exist_ok=True)
    results = []
    for feed_id in selected:
        result = build_one(feed_id, FEEDS[feed_id], args.out, args.refresh)
        results.append(result)
        if result["status"] == "error":
            print(f"{feed_id}\terror\t{result['error']}", flush=True)
        else:
            print(
                f"{feed_id}\t{result['status']}\thosts={result['hosts']}\thashes={result['hashes']}",
                flush=True,
            )
        time.sleep(1.0)

    manifest = {
        "generated_at": int(time.time()),
        "format_version": FORMAT_VERSION,
        "feeds": results,
    }
    manifest_path = os.path.join(args.out, "manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2, sort_keys=True)
        handle.write("\n")

    failed = [r for r in results if r["status"] == "error"]
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
