#!/usr/bin/env python3
import socket, struct, random, time, json, sys, urllib.request

PORTS = [11080, 11081, 11082, 11083, 11085, 11086]
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}

def socks5_connect(proxy_host, proxy_port, dst_ip, dst_port, timeout=4.0):
    s = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    resp = s.recv(2)
    if resp != b"\x05\x00":
        s.close()
        raise RuntimeError(f"auth failed: {resp!r}")
    req = b"\x05\x01\x00\x01" + socket.inet_aton(dst_ip) + struct.pack("!H", dst_port)
    s.sendall(req)
    resp = s.recv(10)
    if len(resp) < 2 or resp[1] != 0x00:
        s.close()
        raise RuntimeError(f"socks5 connect failed code={resp[1] if len(resp)>=2 else 'short'}")
    return s

def build_query(domain, qtype=1):
    tid = random.randint(0, 65535)
    hdr = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    q = b""
    for label in domain.strip(".").split("."):
        q += bytes([len(label)]) + label.encode("ascii")
    q += b"\x00" + struct.pack("!HH", qtype, 1)
    return tid, hdr + q

def parse_dns_response(data):
    if len(data) < 12:
        return "SHORT", []
    tid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
    rcode = RCODES.get(flags & 0x0F, str(flags & 0x0F))
    off = 12
    def skip_name(off):
        while off < len(data):
            l = data[off]
            if l == 0:
                return off + 1
            if (l & 0xC0) == 0xC0:
                return off + 2
            off += 1 + l
        return off
    for _ in range(qd):
        off = skip_name(off) + 4
    ips = []
    for _ in range(an):
        if off >= len(data):
            break
        off = skip_name(off)
        if off + 10 > len(data):
            break
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", data[off:off+10])
        off += 10
        rdata = data[off:off+rdlen]
        off += rdlen
        if rtype == 1 and rdlen == 4:
            ips.append(socket.inet_ntoa(rdata))
        elif rtype == 5:
            ips.append("CNAME")
    return rcode, ips

def dns_tcp_query(resolver_ip, domain, proxy_port, timeout=4.0):
    s = socks5_connect("127.0.0.1", proxy_port, resolver_ip, 53, timeout=timeout)
    try:
        tid, pkt = build_query(domain, 1)
        s.sendall(struct.pack("!H", len(pkt)) + pkt)
        ln_b = s.recv(2)
        if len(ln_b) < 2:
            return "ERR", ["short-len"]
        ln = struct.unpack("!H", ln_b)[0]
        buf = b""
        while len(buf) < ln:
            chunk = s.recv(ln - len(buf))
            if not chunk:
                break
            buf += chunk
        return parse_dns_response(buf)
    finally:
        s.close()

CANDIDATES = [
    # Already in holt (skip re-adding, just reference if needed)
    # New candidates requested by task:
    ("mullvad-base", "194.242.2.3", "adblock"),
    ("mullvad-adblock", "194.242.2.4", "adblock+tracker"),
    ("mullvad-base-all", "194.242.2.5", "adblock+adult+gambling+social"),
    ("mullvad-family", "194.242.2.6", "family"),
    ("mullvad-all", "194.242.2.9", "all"),
    ("controld-malware", "76.76.2.1", "malware"),
    ("controld-ads", "76.76.2.2", "ads+malware"),
    ("controld-social", "76.76.2.3", "social+ads+malware"),
    ("controld-family", "76.76.2.4", "family"), # reference - already in holt
    ("controld-uncensored", "76.76.2.5", "uncensored"),
    ("cleanbrowsing-security", "185.228.168.9", "security"),
    ("adguard-default", "94.140.14.14", "ads+trackers+malware"),
    ("yandex-safe", "77.88.8.88", "malware/safe"),
    ("comodo-secure", "8.26.56.26", "security"),
    ("comodo-secure-2", "8.20.247.20", "security"),
    ("dnswatch-1", "84.200.69.80", "unfiltered-check"),
    ("dns0-eu", "193.110.81.0", "security"),
    ("dns0-eu-zero", "193.110.81.9", "strict-security"),
    ("dns0-eu-kids", "193.110.81.1", "kids"),
    ("quad101-twnic", "101.101.101.101", "security/malware"),
    ("libredns-noads", "116.202.176.26", "ads"),
    ("alternatedns", "76.76.19.19", "ads"),
    ("alternatedns-2", "76.223.122.150", "ads"),
    ("opennic-tier2", "192.71.245.208", "opennic"),
    ("opendns-shield-alt", "208.67.220.123", "familyshield-secondary"),
    ("opendns-standard", "208.67.222.222", "phishing/malware"),
    ("blocklist-project-dns", "185.222.222.222", "check"),
    ("dnsforfamily-sec", "94.130.180.226", "family-alt"),
    ("adblock-dns-sb", "185.222.222.222", "dns-sb"),
    ("safedns-check", "195.46.39.39", "safedns"),
    ("neustar-family", "156.154.70.4", "ultradns-family-alt"),
    ("neustar-threat", "156.154.71.2", "ultradns-threat-2"),
    ("cira-private", "149.112.121.10", "private"),
    ("cira-protected", "149.112.121.20", "protected"),
    ("dnsforge-de", "176.9.93.198", "ads+trackers+malware"),
    ("dnsforge-de-clean", "176.9.1.117", "clean"),
    ("digitalcourage-de", "5.9.164.112", "unfiltered-check"),
    ("ahadns-nl", "5.2.75.75", "ads"),
    ("ahadns-la", "45.67.219.208", "ads"),
    ("tiarap-dns", "174.138.21.128", "ads"),
    ("fdn-dns", "80.67.169.12", "unfiltered-check"),
    ("rethinkdns-sky", "104.21.83.62", "doh-ip-check"),
    ("nextdns-pub1", "45.90.28.0", "nextdns"),
    ("hagezi-ti-test", "185.228.169.168", "cleanbrowsing-fam-2"),
    ("adguard-unfiltered", "94.140.14.140", "unfiltered-check"),
    ("dns-quad9-ecs", "9.9.9.11", "quad9-ecs"),
    ("dns-quad9-unsec", "9.9.9.10", "unfiltered-check"),
    ("dns4eu-adblock", "86.54.11.13", "protective+ads"),
    ("dns4eu-child", "86.54.11.11", "protective+child"),
    ("dns4eu-child-ads", "86.54.11.12", "child+ads-ref"),
    ("puredns-family", "176.103.130.132", "legacy-adguard-fam"),
    ("puredns-default", "176.103.130.130", "legacy-adguard"),
    ("dnswarden-adblock", "152.67.97.96", "ads"),
]

# Deduplicate by ip
seen = set()
dedup = []
for item in CANDIDATES:
    if item[1] in seen:
        continue
    seen.add(item[1])
    dedup.append(item)

BAD_HOSTS = ["porn.com", "malware.wicar.org", "pagead2.googlesyndication.com"]
GOOD_HOST = "example.com"
RAND_HOST = f"nonexistent-{random.randint(100000,999999)}.example.com"

results = []
for idx, (name, ip, note) in enumerate(dedup):
    port = PORTS[idx % len(PORTS)]
    row = {"name": name, "ip": ip, "note": note, "exit_port": port, "good": None, "rand": None, "bad": {}, "error": None}
    try:
        rc, ips = dns_tcp_query(ip, GOOD_HOST, port)
        row["good"] = f"{rc}:{','.join(ips)}"
        rc, ips = dns_tcp_query(ip, RAND_HOST, port)
        row["rand"] = f"{rc}:{','.join(ips)}"
        for bh in BAD_HOSTS:
            rc, ips = dns_tcp_query(ip, bh, port)
            row["bad"][bh] = f"{rc}:{','.join(ips)}"
    except Exception as e:
        row["error"] = str(e)
    results.append(row)
    status = f"ERR({row['error']})" if row["error"] else f"good={row['good']} rand={row['rand']} porn={row['bad'].get('porn.com')} mal={row['bad'].get('malware.wicar.org')} ads={row['bad'].get('pagead2.googlesyndication.com')}"
    print(f"[{port}] {name:24s} {ip:16s} {status}", flush=True)

with open("/home/dev/src/holt/tooling/scratch/dns_candidates.json", "w") as f:
    json.dump({"rand_host": RAND_HOST, "results": results}, f, indent=2)
print("SAVED /home/dev/src/holt/tooling/scratch/dns_candidates.json")
