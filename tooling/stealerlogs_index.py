#!/usr/bin/env python3
"""Build a filter-vendor account inventory from the StealerLogs search API.

Why this exists: an engagement needs to know which filter vendors have
breached accounts in the logs and which of those accounts reach a vendor API.
The StealerLogs search is a loose substring match, so `goguardian.com` also
returns accounts.google.com and recoveryidentifier URLs. Every hit is
re-parsed and matched on the exact host or the exact email domain before it
counts as a vendor account.

Deliberately not wired into any holt check path. It is a one-shot engagement
tool: it reads a key from the environment, prints a table and exits. It never
writes the key to disk and never prints a recovered password.

Usage:
  HOLT_STEALERLOGS_API_KEY=... python3 tooling/stealerlogs_index.py
  HOLT_STEALERLOGS_API_KEY=... python3 tooling/stealerlogs_index.py --domains goguardian.com
  HOLT_STEALERLOGS_API_KEY=... python3 tooling/stealerlogs_index.py --json inventory.json

Egress: every request leaves through a SOCKS5 proxy. The host default route is
not used. Ports come from SL_SOCKS_PORTS (comma separated) and rotate so a
single exit does not hammer a single host.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import random
import sys
import time
from typing import Any

try:
    import requests
except ImportError:
    sys.exit("requests is required: pip install requests pysocks")


API_BASE = "https://stealerlogs.com"
DEFAULT_PORTS = "127.0.0.1:11080,127.0.0.1:11081,127.0.0.1:11082,127.0.0.1:11083,127.0.0.1:11085,127.0.0.1:11086"

# Vendor domain -> candidate API or documented check hosts, best first. The
# first host that resolves and answers HTTP is used for the url type query.
VENDORS: dict[str, list[str]] = {
    "goguardian.com": ["api.goguardian.com", "goguardian.com", "www.goguardian.com"],
    "securly.com": ["api.securly.com", "online.securly.com", "securly.com"],
    "lightspeed.com": ["api.lightspeedclassroom.com", "lightspeedclassroom.com", "api.lightspeed.com"],
    "contentkeeper.com": ["ck.contentkeeper.com", "api.contentkeeper.com", "contentkeeper.com"],
    "linewize.com": ["api.linewize.com", "online.linewize.com", "linewize.com"],
    "cisco.com": ["api.meraki.io", "sbfc.umbrella.cisco.com", "api.sba.cisco.com", "sbcontinuum.cisco.com"],
    "iboss.com": ["dns.iboss.com", "api.iboss.com", "iboss.com"],
    "fortinet.com": ["fndn.fortinet.net", "urlfilter.fortinet.net", "ext.fortiguard.com", "fortiguard.com"],
    "lanschool.com": ["api.lanschool.com", "lanschool.com"],
    "paloaltonetworks.com": ["api.paloaltonetworks.com", "edr.eu.paloaltonetworks.com", "stratus.paloaltonetworks.com", "paloaltonetworks.com"],
    "blocksi.com": ["api.blocksi.com", "blocksi.com"],
    "aristotlek12.com": ["api.aristotlek12.com", "aristotlek12.com"],
    "sensocloud.com": ["api.sensocloud.com", "platform.sensocloud.com", "sensocloud.com"],
    "gaggle.net": ["api.gaggle.net", "gaggle.net"],
    "dnsfilter.io": ["api.dnsfilter.io", "dnsfilter.io"],
    "broadcom.com": ["api.symantec.com", "broadcom.com"],
    "smoothwall.com": ["smoothwall.com", "www.smoothwall.com"],
    "sophos.com": ["api.sophos.com", "central.sophos.com", "u.sophos.com", "sophos.com"],
    "deledao.com": ["deledao.com", "www.delaDao.com".lower()],
    "netsupport.com": ["dns.netsupport.com", "www.netsupport.com", "netsupport.com"],
    "drewcotech.com": ["api.drewcotech.com", "drewcotech.com"],
    "imperosolutions.com": ["api.imperosolutions.com", "imperosolutions.com"],
    "mobileguardian.com": ["api.mobileguardian.com", "mobileguardian.com"],
    "classlink.com": ["myclasslink.com", "api.classlink.com", "classlink.com"],
    "dyknow.com": ["api.dyknow.com", "dyknow.com"],
    "zyxel.com": ["cloud.zyxel.com", "api.zyxel.com", "zyxel.com"],
    "huawei.com": ["api.huawei.com", "huaweicloud.com", "huawei.com"],
    "f-secure.com": ["api.f-secure.com", "withsecure.com", "f-secure.com"],
    "webroot.com": ["apex.webroot.com", "svc.webroot.com", "webroot.com"],
    "mcafee.com": ["api.mcafee.com", "apis.mcafee.com", "manage.mcafee.com", "mcafee.com"],
    "bark.us": ["api.bark.us", "bark.us"],
    "alienvault.com": ["otx.alienvault.com", "alienvault.com"],
    "urlscan.io": ["api.urlscan.io", "urlscan.io"],
    "urlvoid.com": ["api.urlvoid.com", "urlvoid.com"],
    "scamadviser.com": ["api.scamadviser.com", "scamadviser.com"],
    "sucuri.net": ["api.sucuri.net", "sucuri.net"],
    "malwarebytes.com": ["api.malwarebytes.com", "bazaar.malwarebytes.com", "mb-api.malwarebytes.com", "malwarebytes.com"],
    "phishstats.info": ["api.phishstats.info", "phishstats.info"],
    "destroy.tools": ["destroy.tools", "api.destroy.tools"],
    "surbl.org": ["api.surbl.org", "surbl.org"],
    "tiar.app": ["api.tiar.app", "tiar.app"],
    "dnsforge.de": ["dnsforge.de", "www.dnsforge.de"],
    "openbld.net": ["api.openbld.net", "openbld.net"],
    "switch.ch": ["api.dns.switch.ch", "dns.switch.ch", "switch.ch"],
    "dnsbunker.org": ["dnsbunker.org", "api.dnsbunker.org"],
    "libredns.gr": ["libredns.gr", "www.libredns.gr"],
    "decloudus.com": ["api.decloudus.com", "decloudus.com"],
    "dns4eu.eu": ["dns4eu.eu", "api.dns4eu.eu"],
    "swisscom.ch": ["api.dns.swisscom.ch", "dns.swisscom.ch", "swisscom.ch"],
    "ultradns.com": ["api.ultradns.com", "udn.ultradns.com", "free.ultradns.com", "ultradns.com"],
    "cleanbrowsing.org": ["api.cleanbrowsing.org", "cleanbrowsing.org"],
    "cloudflare.com": ["api.cloudflare.com", "dns.cloudflare.com", "cloudflare.com"],
    "quad9.net": ["dns.quad9.net", "quad9.net"],
    "adguard.com": ["api.adguard.com", "adguard.com"],
    "yandex.com": ["api.yandex.com", "yandex.com"],
}

# Keys that carry a secret in a hit. They are dropped before anything is
# printed or written so a recovered password never lands in a file.
REDACT_KEYS = ("password", "pass", "pwd", "token", "secret", "cookie", "session")


def redact(hit: dict[str, Any]) -> dict[str, Any]:
    """Drop secret-bearing keys from a hit."""
    return {k: v for k, v in hit.items() if k.lower() not in REDACT_KEYS}


def origin_host(origin: str) -> str:
    """Host of an origin URL, lowercased, without port or path.

    The API returns origins in three shapes: a full URL, a host with a path
    and no scheme, and a host:port pair with no scheme. All three are handled.
    """
    if not origin:
        return ""
    s = origin.strip().lower()
    if "://" in s:
        s = s.split("://", 1)[1]
    s = s.split("/", 1)[0]
    s = s.split("?", 1)[0]
    s = s.split("#", 1)[0]
    if s.count(":") == 1:
        s = s.split(":", 1)[0]
    return s.strip().strip(".")


def origin_hostpath(origin: str) -> str:
    """Host plus path of an origin URL, without scheme, query or fragment."""
    if not origin:
        return ""
    s = origin.strip().lower()
    if "://" in s:
        s = s.split("://", 1)[1]
    s = s.split("?", 1)[0]
    s = s.split("#", 1)[0]
    host = s.split("/", 1)[0]
    if host.count(":") == 1:
        host = host.split(":", 1)[0]
    path = s[len(host):]
    return (host.strip().strip(".") + path).strip(".")


def email_domain(login: str) -> str:
    """Domain part of an email address, lowercased."""
    if not login or "@" not in login:
        return ""
    return login.rsplit("@", 1)[1].strip().lower().strip(".")


class StealerLogs:
    """Thin client for the StealerLogs search API over SOCKS5."""

    def __init__(self, key: str, ports: list[str], timeout: int = 30) -> None:
        self.key = key
        self.ports = ports
        self.timeout = timeout
        self.searches = 0
        self._port_i = random.randrange(len(ports)) if ports else 0

    def _proxies(self) -> dict[str, str]:
        port = self.ports[self._port_i % len(self.ports)]
        self._port_i += 1
        proxy = f"socks5h://{port}"
        return {"http": proxy, "https": proxy}

    def _get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        url = f"{API_BASE}{path}"
        last = ""
        for attempt in range(4):
            try:
                r = requests.get(
                    url,
                    params=params,
                    headers={"Authorization": f"Bearer {self.key}", "Accept": "application/json"},
                    proxies=self._proxies(),
                    timeout=self.timeout,
                )
                if r.status_code == 429:
                    time.sleep(2 + attempt * 2)
                    last = "429 rate limited"
                    continue
                if r.status_code >= 500:
                    time.sleep(1 + attempt)
                    last = f"{r.status_code}"
                    continue
                r.raise_for_status()
                return r.json()
            except Exception as exc:  # noqa: BLE001
                last = f"{type(exc).__name__}: {exc}"
                time.sleep(1 + attempt)
        raise RuntimeError(f"GET {path} failed after 4 attempts: {last}")

    def me(self) -> dict[str, Any]:
        return self._get("/api/me")

    def search(self, term: str, kind: str, size: int = 1000) -> list[dict[str, Any]]:
        """One search. Counts against the daily quota, so it is called once
        per vendor and per type."""
        data = self._get(
            "/api/search",
            {"q": term, "type": kind, "page": 1, "size": size},
        )
        self.searches += 1
        return data.get("hits") or []


def probe_api_host(candidates: list[str], ports: list[str], timeout: int = 8) -> str | None:
    """Return the first candidate host that resolves and answers HTTP."""
    for host in candidates:
        proxies = {}
        if ports:
            proxies = {"http": f"socks5h://{ports[0]}", "https": f"socks5h://{ports[0]}"}
        for scheme in ("https", "http"):
            try:
                r = requests.get(
                    f"{scheme}://{host}/",
                    proxies=proxies,
                    timeout=timeout,
                    allow_redirects=False,
                    headers={"User-Agent": "Mozilla/5.0 (engagement-check)"},
                )
                if r.status_code < 600:
                    return host
            except Exception:  # noqa: BLE001
                continue
    return None


def index_vendor(
    client: StealerLogs,
    domain: str,
    api_host: str | None,
    do_url: bool = True,
) -> dict[str, Any]:
    """Inventory one vendor domain.

    The email_domain query returns hits whose login is on the vendor domain.
    The origin hosts of those hits are collected separately because they show
    where the account signed in, which is how a vendor API host shows up in
    the logs.
    """
    hits = client.search(domain, "email_domain")
    accounts: dict[str, dict[str, Any]] = {}
    data_types: dict[str, int] = {}
    sources: dict[str, int] = {}
    origin_hosts: dict[str, int] = {}
    newest = ""
    newest_hit: dict[str, Any] | None = None

    for hit in hits:
        login = (hit.get("login") or "").strip()
        ed = email_domain(login)
        if ed != domain:
            continue
        dt = hit.get("dataType") or "?"
        src = hit.get("source") or "?"
        data_types[dt] = data_types.get(dt, 0) + 1
        sources[src] = sources.get(src, 0) + 1
        oh = origin_host(hit.get("origin") or "")
        if oh:
            origin_hosts[oh] = origin_hosts.get(oh, 0) + 1
        tp = hit.get("timePosted") or ""
        if tp > newest:
            newest = tp
            newest_hit = hit
        entry = accounts.setdefault(
            login.lower(),
            {"login": login.lower(), "origins": [], "dataTypes": set(), "sources": set(), "timePosted": ""},
        )
        entry["origins"].append(hit.get("origin") or "")
        entry["dataTypes"].add(dt)
        entry["sources"].add(src)
        if tp > entry["timePosted"]:
            entry["timePosted"] = tp
        if newest_hit is not None and hit.get("id") == newest_hit.get("id"):
            entry["newestOrigin"] = hit.get("origin") or ""

    # url query against the vendor API host shows which API endpoints appear
    # in the logs at all.
    api_endpoints: dict[str, int] = {}
    if do_url and api_host:
        for hit in client.search(api_host, "url"):
            oh = origin_host(hit.get("origin") or "")
            if oh:
                api_endpoints[oh] = api_endpoints.get(oh, 0) + 1

    # A vendor API host can also appear in the origin of an email_domain hit.
    all_hosts = sorted(origin_hosts)
    vendor_hosts_in_origins = [h for h in all_hosts if h == domain or h.endswith("." + domain)]
    api_seen = sorted(set(api_endpoints) | set(vendor_hosts_in_origins))

    return {
        "domain": domain,
        "apiHost": api_host,
        "accounts": sorted(accounts.values(), key=lambda a: a["login"]),
        "accountCount": len(accounts),
        "rawHitCount": len(hits),
        "dataTypes": data_types,
        "sources": sources,
        "originHosts": origin_hosts,
        "apiHostsSeen": api_seen,
        "apiEndpoints": api_endpoints,
        "newestTimePosted": newest,
    }


def index_vendor_url_only(client: StealerLogs, domain: str, api_host: str | None) -> dict[str, Any]:
    """One url type query for a vendor, without repeating the email_domain query.

    The url query answers which API endpoints show up in the logs at all. The
    search is still a loose substring match, so hits are grouped by host and
    by host plus path, and the vendor-owned hosts are called out separately.
    """
    term = api_host or domain
    hosts: dict[str, int] = {}
    paths: dict[str, int] = {}
    for hit in client.search(term, "url"):
        h = origin_host(hit.get("origin") or "")
        if h:
            hosts[h] = hosts.get(h, 0) + 1
        p = origin_hostpath(hit.get("origin") or "")
        if p:
            paths[p] = paths.get(p, 0) + 1
    vendor_hosts = sorted(
        h for h in hosts if h == domain or h.endswith("." + domain) or (api_host and h.endswith("." + api_host))
    )
    return {
        "domain": domain,
        "apiHost": api_host,
        "apiQueryTerm": term,
        "apiHostsSeen": vendor_hosts,
        "apiEndpoints": hosts,
        "apiPaths": paths,
    }


def print_table(results: list[dict[str, Any]]) -> None:
    hdr = f"{'VENDOR':<26} {'ACCTS':>5} {'HITS':>5} {'NEWEST POSTED':<21} {'API HOST':<28} DATATYPE/SOURCE"
    print(hdr)
    print("-" * len(hdr))
    for r in results:
        dt = ",".join(f"{k}:{v}" for k, v in sorted(r["dataTypes"].items())) or "-"
        sr = ",".join(f"{k}:{v}" for k, v in sorted(r["sources"].items())) or "-"
        apih = r["apiHost"] or "-"
        seen = r["apiHostsSeen"]
        if seen:
            apih = f"{apih} (seen:{len(seen)})"
        print(
            f"{r['domain']:<26} {r['accountCount']:>5} {r['rawHitCount']:>5} "
            f"{r['newestTimePosted'] or '-':<21} {apih:<28} {dt} / {sr}"
        )


def main() -> int:
    ap = argparse.ArgumentParser(description="Filter-vendor account index from StealerLogs")
    ap.add_argument("--domains", help="comma separated vendor domains, default all")
    ap.add_argument("--no-url", action="store_true", help="skip the url type query per vendor")
    ap.add_argument("--no-probe", action="store_true", help="skip API host probing")
    ap.add_argument("--json", help="write the inventory as JSON to this path")
    ap.add_argument("--url-only", action="store_true", help="only run the url type query per vendor")
    ap.add_argument("--merge", help="merge results into an existing inventory JSON")
    ap.add_argument("--quiet", action="store_true", help="print only the table")
    args = ap.parse_args()

    key = os.environ.get("HOLT_STEALERLOGS_API_KEY", "").strip()
    if not key:
        sys.exit("HOLT_STEALERLOGS_API_KEY is not set")

    ports_raw = os.environ.get("SL_SOCKS_PORTS", DEFAULT_PORTS)
    ports = [p.strip() for p in ports_raw.split(",") if p.strip()]

    domains = (
        [d.strip().lower() for d in args.domains.split(",") if d.strip()]
        if args.domains
        else list(VENDORS.keys())
    )

    client = StealerLogs(key, ports)
    me = client.me()
    if not args.quiet:
        limits = me.get("limits", {})
        print(
            f"plan={me.get('planName')} active={me.get('active')} expires={me.get('expiresAt')} "
            f"quota={limits.get('searchesPerDay')}/day used={limits.get('searchesUsed')} "
            f"remaining={limits.get('searchesRemaining')} resets={limits.get('resetsAt')}"
        )
        print(f"proxies={ports}")
        print()

    existing: dict[str, dict[str, Any]] = {}
    if args.merge and os.path.exists(args.merge):
        with open(args.merge, encoding="utf-8") as fh:
            existing = {r["domain"]: r for r in json.load(fh).get("results", [])}

    api_hosts: dict[str, str | None] = {d: None for d in domains}
    if not args.no_probe:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            futures = {
                pool.submit(probe_api_host, VENDORS.get(d, [d]), ports): d for d in domains
            }
            for fut in concurrent.futures.as_completed(futures):
                api_hosts[futures[fut]] = fut.result()

    results = []
    for domain in domains:
        api_host = api_hosts.get(domain)
        if args.url_only:
            res = index_vendor_url_only(client, domain, api_host)
            prev = existing.get(domain)
            if prev:
                merged = dict(prev)
                merged["apiHost"] = api_host
                merged["apiQueryTerm"] = res["apiQueryTerm"]
                merged["apiEndpoints"] = res["apiEndpoints"]
                merged["apiPaths"] = res["apiPaths"]
                merged["apiHostsSeen"] = sorted(
                    set(prev.get("apiHostsSeen", [])) | set(res["apiHostsSeen"])
                )
                res = merged
        else:
            res = index_vendor(client, domain, api_host, do_url=not args.no_url)
        results.append(res)
        if not args.quiet:
            acct = res.get("accountCount", "-")
            hits = res.get("rawHitCount", "-")
            print(
                f"[{domain}] accounts={acct} hits={hits} "
                f"apiHost={api_host} searches={client.searches}"
            )

    print()
    print_table(results)
    print()
    print(f"searches spent this run: {client.searches}")

    if args.json:
        if args.merge and existing:
            merged_all = dict(existing)
            for r in results:
                merged_all[r["domain"]] = r
            results = list(merged_all.values())
        payload = {"me": me, "searches": client.searches, "results": results}
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True, default=lambda o: sorted(o) if isinstance(o, set) else str(o))
        print(f"wrote {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
