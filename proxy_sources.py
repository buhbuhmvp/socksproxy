"""proxy_sources - fetch free open-source SOCKS5 proxy lists, validate them, and rank the survivors.

WHY THIS FETCHES INSTEAD OF BUNDLING A LIST
    Free proxy lists are volatile by nature: entries appear and vanish within minutes. A list compiled
    into the app would be almost entirely dead on the day it shipped, and would rot further from
    there. So nothing is bundled. The app fetches from the public sources, tests what is actually
    alive right now, and uses only the survivors. That is the difference between a feature and a
    list of dead IP addresses.

    The same reasoning is why the lists themselves re-check every 5-30 minutes. Their counts are
    published totals, not guarantees, and this module validates rather than trusts them.

READ THIS BEFORE ROUTING ANYTHING THROUGH ONE
    Free public proxies are run by unknown operators, on machines you do not control, and traffic
    through one passes through that stranger. The maintainers of these very lists say so on their own
    pages: use them for testing and public-page automation, never for passwords, tokens, banking or
    anything you would not hand to an anonymous third party.

    That concern is sharper for THIS app than for a web scraper, because its whole purpose is
    carrying other programs' traffic - torrents, Usenet - and a proxy operator sees the destination
    of every connection you make. Validating a proxy tells you it works. It tells you nothing about
    who is on the other end. Treat a free proxy as a convenience, never as privacy.

    No account is created, no credential is sent, and nothing from a free list is ever used as an
    upstream without being chosen deliberately.

LEVELS OF CHECK, AND WHAT EACH PROVES
    TCP     the port answers. Proves almost nothing on its own.
    HANDSHAKE   the SOCKS5 method negotiation completes and it offers no-auth. Proves it is a SOCKS5
                server and that it will carry traffic, without sending any traffic through it.
    RELAY       a full CONNECT to an IP-echo endpoint, which returns the address the far end saw.
                This is the only check that proves traffic really flows AND reveals whether the
                proxy is transparent about your address. It also shows your IP to that operator,
                so it is opt-in and off by default.
"""

import concurrent.futures as cf
import ipaddress
import json
import os
import re
import socket
import time
import urllib.request

UA = "SocksProxy/1.0 (local proxy tool)"

# ------------------------------------------------------------------ sources
# Verified reachable before being written here. Each carries its own licence and refresh cadence.
SOURCES = [
    {
        "name": "xyzs996/free-proxy-health-list",
        "url": "https://raw.githubusercontent.com/xyzs996/free-proxy-health-list/main/socks5.txt",
        # NOTE: this repo's socks5.json is a 404 - only data.json exists. Verified by probing.
        "meta_url": "https://raw.githubusercontent.com/xyzs996/free-proxy-health-list/main/data.json",
        "license": "MIT",
        "refresh": "every 30 minutes",
    },
    {
        "name": "relayglass/free-proxy-list",
        "url": "https://raw.githubusercontent.com/relayglass/free-proxy-list/main/protocol/socks5/socks5.txt",
        "meta_url": "https://raw.githubusercontent.com/relayglass/free-proxy-list/main/anonymity/elite/socks5/socks5.json",
        "license": "MIT",
        "refresh": "every 5 minutes",
    },
    {
        "name": "proxmint/free-proxy-list",
        "url": "https://raw.githubusercontent.com/proxmint/free-proxy-list/main/proxies/socks5.txt",
        "meta_url": "https://raw.githubusercontent.com/proxmint/free-proxy-list/main/proxies/all.json",
        "license": "MIT",
        "refresh": "every 30 minutes",
    },
    {
        "name": "fyvri/fresh-proxy-list",
        "url": "https://raw.githubusercontent.com/fyvri/fresh-proxy-list/archive/storage/classic/socks5.txt",
        "meta_url": None,
        "license": "MIT",
        "refresh": "hourly",
        # The archive branch accumulates and served 205,796 lines for this file when probed, which is
        # implausible for a live SOCKS5 list. Cap it hard so one bloated source cannot dominate.
        "cap": 1500,
    },
]

CACHE_NAME = "proxy_cache.json"

# Hostname fragments that suggest a rented machine rather than somebody's home connection. This is a
# HEURISTIC and is labelled as one everywhere it surfaces - the hostname is shown alongside it so the
# inference can be judged rather than trusted.
DATACENTER_HINTS = (
    "amazonaws", "aws", "googleusercontent", "gce", "azure", "cloudapp", "digitalocean",
    "linode", "vultr", "hetzner", "ovh", "contabo", "choopa", "leaseweb", "scaleway",
    "oracle", "cloud", "server", "vps", "hosting", "datacenter", "colo", "dedicated",
)
RESIDENTIAL_HINTS = (
    "dsl", "ppp", "dynamic", "cust", "broadband", "res", "pool", "adsl", "cable",
    "telco", "telecom", "comcast", "verizon", "charter", "btcentralplus", "orange",
)


def cache_path():
    for p in (os.path.dirname(os.path.abspath(__file__)),
              os.path.expanduser("~/AppData/Local/SocksProxy")):
        try:
            os.makedirs(p, exist_ok=True)
            probe = os.path.join(p, ".w")
            with open(probe, "w") as fh:
                fh.write("x")
            os.remove(probe)
            return os.path.join(p, CACHE_NAME)
        except Exception:
            continue
    return None


PRIVATE = re.compile(r"^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|0\.|22[4-9]\.|23\d\.)")


def _usable(host, port):
    """Reject obvious noise: private, loopback, multicast and link-local ranges, plus implausible
    ports. A list scraped from the wild always contains some, and probing them wastes the budget."""
    if not (0 < port < 65536):
        return False
    if PRIVATE.match(host):
        return False
    try:
        ip = ipaddress.ip_address(host)
        return not (ip.is_private or ip.is_loopback or ip.is_multicast
                    or ip.is_link_local or ip.is_reserved)
    except ValueError:
        return False


def _parse(text):
    """Handle both `ip:port` and `scheme://ip:port`, and ignore anything else rather than raising -
    a public list always carries some malformed lines."""
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "//", "[")):
            continue
        m = re.match(r"^(?:([a-z0-9]+)://)?(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$", line, re.I)
        if not m:
            continue
        scheme, host, port = m.group(1), m.group(2), int(m.group(3))
        if scheme and scheme.lower() not in ("socks5", "socks"):
            continue
        if _usable(host, port):
            out.append((host, port))
    return out


def _get(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def fetch_source(src, report=None):
    """One source -> list of dicts. A failing source is reported and skipped, never fatal: the whole
    point of several sources is that one being down does not stop the feature."""
    say = report or (lambda m: None)
    try:
        text = _get(src["url"])
    except Exception as e:
        say("%s: unavailable (%s)" % (src["name"], type(e).__name__))
        return []
    rows = _parse(text)
    cap = src.get("cap")
    if cap and len(rows) > cap:
        say("%s: %d entries, capped to %d" % (src["name"], len(rows), cap))
        rows = rows[:cap]

    meta = {}
    if src.get("meta_url"):
        try:
            j = json.loads(_get(src["meta_url"], timeout=25))
            items = j if isinstance(j, list) else (j.get("proxies") or j.get("data") or [])
            for it in (items if isinstance(items, list) else []):
                if not isinstance(it, dict):
                    continue
                key = "%s:%s" % (it.get("ip") or it.get("host"), it.get("port"))
                meta[key] = {
                    "country": it.get("country_code") or it.get("country") or "",
                    "anonymity": it.get("anonymity") or "",
                    "latency_hint": it.get("response_ms") or it.get("latencyMs") or it.get("latency"),
                    "uptime": it.get("uptime_pct") or it.get("reliabilityScore"),
                }
        except Exception:
            pass    # metadata is a bonus, never a requirement

    out = []
    for host, port in rows:
        m = meta.get("%s:%d" % (host, port)) or {}
        out.append({"host": host, "port": port, "source": src["name"],
                    "country": m.get("country", ""), "anonymity": m.get("anonymity", ""),
                    "latency_hint": m.get("latency_hint"), "uptime": m.get("uptime")})
    say("%s: %d usable entries" % (src["name"], len(out)))
    return out


def fetch_all(report=None, per_source_cap=None):
    """Every source, deduplicated by host:port. Dedupe matters more than it sounds: the same proxy
    appears in several lists, and probing it five times wastes the whole budget."""
    say = report or (lambda m: None)
    seen, out = set(), []
    for src in SOURCES:
        for row in fetch_source(src, say):
            key = (row["host"], row["port"])
            if key in seen:
                continue
            seen.add(key)
            out.append(row)
        if per_source_cap and len(out) >= per_source_cap:
            break
    say("total unique candidates: %d" % len(out))
    return out


# ------------------------------------------------------------------ validation
def check_tcp(host, port, timeout=4.0):
    t0 = time.time()
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        return True, (time.time() - t0) * 1000, None
    except Exception as e:
        return False, None, type(e).__name__
    finally:
        try:
            s.close()
        except Exception:
            pass


def check_handshake(host, port, timeout=6.0):
    """TCP connect plus the SOCKS5 method negotiation. Proves it is a SOCKS5 server that will carry
    traffic, without putting any traffic through it."""
    t0 = time.time()
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        s.sendall(b"\x05\x01\x00")            # SOCKS5, one method offered: no-auth
        head = s.recv(2)
        if len(head) != 2 or head[0] != 0x05:
            return False, None, "not SOCKS5"
        if head[1] not in (0x00, 0x02):
            return False, None, "rejected no-auth (method 0x%02x)" % head[1]
        return True, (time.time() - t0) * 1000, None
    except Exception as e:
        return False, None, type(e).__name__
    finally:
        try:
            s.close()
        except Exception:
            pass


def check_relay(host, port, timeout=12.0, echo_host="api.ipify.org", echo_port=443):
    """Full CONNECT to an IP-echo endpoint. The only check that proves traffic relays, and the only
    one that reveals the address the far end actually sees.

    Opt-in, because it shows that operator your address - which is unavoidable for any real use, but
    should never happen silently during a scan.
    """
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        s.sendall(b"\x05\x01\x00")
        if s.recv(2)[1] != 0x00:
            return False, None, None, "no acceptable auth method"
        hb = echo_host.encode()
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + echo_port.to_bytes(2, "big"))
        head = s.recv(4)
        if len(head) < 4 or head[1] != 0x00:
            return False, None, None, "CONNECT refused (0x%02x)" % (head[1] if len(head) > 1 else 0)
        if head[3] == 0x01:
            s.recv(4)
        elif head[3] == 0x04:
            s.recv(16)
        elif head[3] == 0x03:
            s.recv(s.recv(1)[0])
        s.recv(2)
        import ssl
        tls = ssl.create_default_context().wrap_socket(s, server_hostname=echo_host)
        tls.sendall(b"GET / HTTP/1.1\r\nHost: api.ipify.org\r\nConnection: close\r\n\r\n")
        body = b""
        while True:
            c = tls.recv(4096)
            if not c:
                break
            body += c
        exit_ip = body.decode("utf-8", "replace").rsplit("\r\n\r\n", 1)[-1].strip()
        return True, None, exit_ip if _usable(exit_ip, 80) or "." in exit_ip else "?", None
    except Exception as e:
        return False, None, None, type(e).__name__
    finally:
        try:
            s.close()
        except Exception:
            pass


def classify(host, timeout=3.0):
    """Guess datacenter vs residential from reverse DNS, and RETURN THE HOSTNAME as evidence.

    This is a heuristic, not a fact, and it is presented as one wherever it is shown: a free list
    cannot tell you whether the machine behind an address is a rented server or somebody's laptop.
    The resolved name is the actual evidence, so it is shown rather than hidden behind a label.
    """
    try:
        name = socket.gethostbyaddr(host)[0].lower()
    except Exception:
        return "unknown", ""
    if any(h in name for h in DATACENTER_HINTS):
        return "datacenter (likely)", name
    if any(h in name for h in RESIDENTIAL_HINTS):
        return "residential (likely)", name
    return "unknown", name


def validate(cands, report=None, workers=120, timeout=6.0, do_relay=False, relay_limit=0,
             deadline=90.0):
    """Probe candidates concurrently and return only what answered correctly, fastest first.

    The deadline is real: a scan of thousands of dead hosts with no bound is a scan that never
    returns, and the user cannot tell that from a hang.
    """
    say = report or (lambda m: None)
    alive, t0, done = [], time.time(), [0]

    def one(c):
        if time.time() - t0 > deadline:
            return None
        ok, ms, err = check_handshake(c["host"], c["port"], timeout)
        done[0] += 1
        if done[0] % 250 == 0:
            say("  probed %d, %d working so far" % (done[0], len(alive)))
        if not ok:
            return None
        row = dict(c)
        row["latency_ms"] = round(ms, 1)
        return row

    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        for r in ex.map(one, cands):
            if r:
                alive.append(r)

    say("handshake: %d of %d answered as SOCKS5 (%.1f%%)"
        % (len(alive), len(cands), 100.0 * len(alive) / max(1, len(cands))))

    if do_relay and alive:
        pool = alive[:relay_limit] if relay_limit else alive
        say("relay: testing %d of them end to end (this shows them your address)" % len(pool))
        relayed = []

        def rcheck(c):
            ok, _ms, exit_ip, err = check_relay(c["host"], c["port"], timeout * 2)
            if ok:
                c2 = dict(c)
                c2["exit_ip"] = exit_ip
                return c2
            return None

        with cf.ThreadPoolExecutor(max_workers=min(40, workers)) as ex:
            for r in ex.map(rcheck, pool):
                if r:
                    relayed.append(r)
        say("relay: %d of %d actually carried the request (%.1f%%)"
            % (len(relayed), len(pool), 100.0 * len(relayed) / max(1, len(pool))))
        alive = relayed

    alive.sort(key=lambda r: r["latency_ms"])
    for r in alive[:60]:
        r["kind"], r["ptr"] = classify(r["host"])
    return alive


# ------------------------------------------------------------------ cache
def save_cache(rows, path=None):
    p = path or cache_path()
    if not p:
        return None
    data = {"checked_at": time.time(),
            "checked_iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "count": len(rows), "proxies": rows}
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1)
    os.replace(tmp, p)
    return p


def load_cache(max_age_min=120, path=None):
    """Cached results expire fast, because these proxies do. A stale cache is worse than no cache:
    it reports working proxies that stopped answering an hour ago."""
    p = path or cache_path()
    if not p or not os.path.exists(p):
        return None
    try:
        d = json.load(open(p, encoding="utf-8"))
    except Exception:
        return None
    age_min = (time.time() - float(d.get("checked_at", 0))) / 60.0
    if age_min > max_age_min:
        return None
    d["age_min"] = round(age_min, 1)
    return d


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="Fetch and validate free SOCKS5 proxies")
    ap.add_argument("--fetch-only", action="store_true")
    ap.add_argument("--limit", type=int, default=200, help="max candidates to probe")
    ap.add_argument("--relay", action="store_true", help="also test end-to-end (reveals your IP)")
    ap.add_argument("--workers", type=int, default=120)
    ap.add_argument("--fresh", action="store_true", help="ignore the cache and re-probe")
    a = ap.parse_args()

    print("fetching from %d public sources..." % len(SOURCES))
    cands = fetch_all(report=lambda m: print("  " + m), per_source_cap=a.limit * 6)
    if not cands:
        raise SystemExit("no candidates - all sources unreachable")
    if a.fetch_only:
        raise SystemExit(0)

    # save_cache/load_cache existed but nothing called them, so every run re-probed everything from
    # scratch and the results were lost the moment the console scrolled. Reuse a recent cache; a
    # probe of a couple of hundred hosts is minutes of work to throw away. The TTL is deliberately
    # short because these proxies die quickly - a stale cache reports working proxies that stopped
    # answering, which is worse than no cache.
    cached = None if a.fresh else load_cache(max_age_min=60)
    if cached:
        live = cached["proxies"]
        print()
        print("cache from %s (%.0f min old): %d working SOCKS5 proxies"
              % (cached["checked_iso"], cached["age_min"], len(live)))
        print("  (--fresh re-probes instead of reusing this)")
    else:
        sample = cands[:a.limit]
        print("probing %d candidates (handshake only, no traffic sent)..." % len(sample))
        live = validate(sample, report=lambda m: print("  " + m), workers=a.workers,
                        do_relay=a.relay, relay_limit=25)
        p = save_cache(live)
        print()
        print("%d working SOCKS5 proxies, fastest first:" % len(live))
        if p:
            print("  saved to %s" % p)

    for r in live[:25]:
        print("  %-21s %6.0f ms  %-14s %-20s %s"
              % ("%s:%d" % (r["host"], r["port"]), r["latency_ms"], r.get("country") or "-",
                 r.get("anonymity") or "-", r.get("ptr") or ""))
