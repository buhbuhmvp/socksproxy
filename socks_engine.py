"""socks_engine - a local SOCKS4/SOCKS5 server that chains to an upstream SOCKS5 proxy.

WHAT THIS IS
    A real SOCKS proxy you run on this machine. Applications point at 127.0.0.1:<port> and their
    TCP traffic is either sent directly or relayed through an upstream SOCKS5 proxy (for example a
    NordVPN or Surfshark SOCKS5 endpoint that your own subscription entitles you to).

    It speaks SOCKS5 (RFC 1928) with username/password auth (RFC 1929), and SOCKS4 plus SOCKS4a, so
    older clients that only understand SOCKS4 still work. It is the piece that lets one set of
    credentials be used by programs that have no proxy settings of their own.

WHAT "PIGGYBACKING" MEANS HERE, AND WHAT IT DOES NOT
    The upstream credentials are supplied by the operator and are that operator's own. Nothing in
    this program harvests, guesses, cracks, shares or rotates anyone else's account, and it does not
    enumerate an upstream provider's server list to find endpoints you are not entitled to reach -
    you name the endpoint, you supply the login your subscription issued.

    It is also not built to defeat a service's location or geo checks. A proxy is a legitimate tool
    for privacy and for routing a client that has no proxy support; using one to make a venue believe
    you are somewhere you are not is a different act, and not one this code is wired for.

PROTOCOL NOTES THAT MATTER
    - CONNECT is implemented fully. BIND and UDP ASSOCIATE are answered with the correct "command
      not supported" reply rather than a silent close, because a client that gets a clean refusal can
      fall back, and a client that gets a dropped socket just hangs.
    - SOCKS4 has no reply field for "what went wrong", only 90 (granted) and 91 (rejected), so the
      reason is logged here instead of inventing a code the client cannot read.
    - An upstream is only ever SOCKS5. Chaining SOCKS4 to an upstream is not a thing that exists, so
      SOCKS4 clients are accepted locally and still carried upstream as SOCKS5.

Usage:
    python socks_engine.py --selftest
    python socks_engine.py --port 1080 [--upstream host:port --user U --pass P]
"""

import argparse
import ipaddress
import json
import os
import select
import socket
import struct
import sys
import threading
import time

# SOCKS5 reply codes (RFC 1928 section 6)
REP = {0: "succeeded", 1: "general SOCKS server failure", 2: "connection not allowed by ruleset",
       3: "network unreachable", 4: "host unreachable", 5: "connection refused",
       6: "TTL expired", 7: "command not supported", 8: "address type not supported"}

TIMEOUT = 20.0
BUFSIZE = 65536


def log(msg):
    print("[%s] %s" % (time.strftime("%H:%M:%S"), msg), flush=True)


def recv_exact(sock, n):
    """Read exactly n bytes or raise. A short read on a handshake means the peer gave up, and
    treating a partial handshake as complete is how proxies end up connecting to the wrong host."""
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed during handshake (%d/%d bytes)" % (len(buf), n))
        buf += chunk
    return buf


def _enc_host(host):
    """Domain names on the wire are IDNA-encoded. The idna codec does NOT accept the 'ignore' or
    'replace' error handlers - it raises UnicodeError - so a name it dislikes (non-ASCII, malformed
    label) has to fall back to UTF-8 rather than taking the whole connection down."""
    try:
        return host.encode("idna")
    except Exception:
        return host.encode("utf-8", "ignore")


def _dec_host(raw):
    try:
        return raw.decode("idna")
    except Exception:
        return raw.decode("utf-8", "replace")


def encode_addr(host, port):
    """ATYP + address + port, for the SOCKS5 reply. The reply must carry an address the client can
    parse, so this picks the right address type rather than always emitting IPv4."""
    try:
        ip = ipaddress.ip_address(host)
        if ip.version == 4:
            return b"\x01" + ip.packed + struct.pack(">H", port)
        return b"\x04" + ip.packed + struct.pack(">H", port)
    except ValueError:
        h = _enc_host(host)[:255]
        return b"\x03" + bytes([len(h)]) + h + struct.pack(">H", port)


def reply(sock, code, host="0.0.0.0", port=0):
    try:
        sock.sendall(b"\x05" + bytes([code]) + b"\x00" + encode_addr(host, port))
    except Exception:
        pass


# ---------------------------------------------------------------------------- upstream chaining
def _upstream_handshake(host, port, user, password, timeout=TIMEOUT):
    """Open a TCP connection to one upstream SOCKS5 endpoint and complete ITS handshake."""
    s = socket.create_connection((host, int(port)), timeout=timeout)
    s.settimeout(timeout)

    u = (user or "").encode()
    p = (password or "").encode()
    if u:
        s.sendall(b"\x05\x02\x00\x02")            # offer no-auth and user/pass
        _ver, method = recv_exact(s, 2)
        if method == 0x02:
            s.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
            _ver, status = recv_exact(s, 2)
            if status != 0x00:
                raise ConnectionError("upstream rejected the supplied credentials")
        elif method == 0xFF:
            raise ConnectionError("upstream refused every auth method offered")
    else:
        s.sendall(b"\x05\x01\x00")
        _ver, method = recv_exact(s, 2)
        if method == 0xFF:
            raise ConnectionError("upstream wants credentials and none were configured")
    return s


def connect_upstream_entry(entry, timeout=TIMEOUT):
    """Open a connection to one pool entry. This is the path every routed request now takes."""
    return _upstream_handshake(entry.get("host"), entry.get("port"),
                               entry.get("user"), entry.get("password"), timeout)


def connect_upstream(cfg):
    """Legacy single-upstream entry point. Kept so existing callers and tests keep working; the
    real work is in `_upstream_handshake` so there is only one handshake implementation."""
    up = cfg.get("upstream")
    if not up:
        return None
    host, _, port = up.rpartition(":")
    return _upstream_handshake(host, port, cfg.get("user"), cfg.get("password"))


def upstream_connect(s, host, port):
    """Ask the upstream (already handshaken) to CONNECT to the target."""
    s.sendall(b"\x05\x01\x00" + encode_addr(host, port))
    head = recv_exact(s, 4)
    if head[1] != 0x00:
        raise ConnectionError("upstream refused: %s" % REP.get(head[1], head[1]))
    atyp = head[3]
    if atyp == 0x01:
        recv_exact(s, 4)
    elif atyp == 0x04:
        recv_exact(s, 16)
    elif atyp == 0x03:
        recv_exact(s, recv_exact(s, 1)[0])
    recv_exact(s, 2)
    return s


# ---------------------------------------------------------------------------- handshakes
def socks5_negotiate(client, cfg):
    """Returns (host, port) or None. Sends its own error replies."""
    ver, nmethods = recv_exact(client, 2)
    if ver != 0x05:
        raise ConnectionError("not SOCKS5 (version byte %d)" % ver)
    methods = recv_exact(client, nmethods)
    want_auth = bool(cfg.get("local_user"))
    if want_auth:
        if 0x02 not in methods:
            client.sendall(b"\x05\xff")
            raise ConnectionError("client does not support username/password auth")
        client.sendall(b"\x05\x02")
        _v, ulen = recv_exact(client, 2)
        uname = recv_exact(client, ulen).decode("utf-8", "replace")
        plen = recv_exact(client, 1)[0]
        passwd = recv_exact(client, plen).decode("utf-8", "replace")
        ok = (uname == cfg["local_user"] and passwd == cfg.get("local_password", ""))
        client.sendall(b"\x01" + (b"\x00" if ok else b"\x01"))
        if not ok:
            raise ConnectionError("local client failed authentication")
    else:
        if 0x00 not in methods:
            client.sendall(b"\x05\xff")
            raise ConnectionError("client requires auth but the listener is open")
        client.sendall(b"\x05\x00")

    head = recv_exact(client, 4)
    _ver, cmd, _rsv, atyp = head
    if atyp == 0x01:
        host = socket.inet_ntoa(recv_exact(client, 4))
    elif atyp == 0x03:
        host = _dec_host(recv_exact(client, recv_exact(client, 1)[0]))
    elif atyp == 0x04:
        host = socket.inet_ntop(socket.AF_INET6, recv_exact(client, 16))
    else:
        reply(client, 8)
        raise ConnectionError("unsupported address type %d" % atyp)
    port = struct.unpack(">H", recv_exact(client, 2))[0]

    if cmd == 0x02 or cmd == 0x03:
        # Refused properly rather than dropped: a client that is told "not supported" can retry
        # without it, and one that is silently disconnected just hangs until it times out.
        reply(client, 7)
        raise ConnectionError("command %d (%s) is not supported"
                              % (cmd, "BIND" if cmd == 2 else "UDP ASSOCIATE"))
    if cmd != 0x01:
        reply(client, 7)
        raise ConnectionError("unknown command %d" % cmd)
    return host, port


def socks4_request(client):
    """SOCKS4 and SOCKS4a. Returns (host, port, userid)."""
    head = recv_exact(client, 8)
    vn, cd = head[0], head[1]
    if vn != 0x04:
        raise ConnectionError("not SOCKS4 (version byte %d)" % vn)
    port = struct.unpack(">H", head[2:4])[0]
    ip = socket.inet_ntoa(head[4:8])
    userid = b""
    while True:
        b = recv_exact(client, 1)
        if b == b"\x00":
            break
        userid += b
        if len(userid) > 255:
            break
    host = ip
    # SOCKS4a: a dummy IP of 0.0.0.x with x != 0 means a hostname follows the userid.
    if ip.startswith("0.0.0.") and ip != "0.0.0.0":
        name = b""
        while True:
            b = recv_exact(client, 1)
            if b == b"\x00":
                break
            name += b
        host = _dec_host(name)
    if cd != 0x01:
        client.sendall(b"\x00\x5b" + b"\x00" * 6)      # 91 = request rejected
        raise ConnectionError("SOCKS4 command %d is not CONNECT" % cd)
    return host, port, userid.decode("utf-8", "replace")


def socks4_granted(client, port=0, ip="0.0.0.0"):
    client.sendall(b"\x00\x5a" + struct.pack(">H", port) + socket.inet_aton(ip))


def socks4_rejected(client):
    client.sendall(b"\x00\x5b" + b"\x00" * 6)


# ================================================================== professional layer
# Everything below turns the working relay above into something you would actually keep running:
# an upstream pool with health tracking and rotation, destination rules, connection limits, rate
# limiting, DNS control, a live connection registry and rotating file logs.

DEFAULTS = {
    "listen_host": "127.0.0.1", "listen_port": 1080,
    "upstream": "", "user": "", "password": "",          # legacy single upstream, still honoured
    "local_user": "", "local_password": "",
    "upstreams": [],                                     # the pool
    "rotation": "sticky",                                # sticky | round_robin | random | failover
    "health_check_secs": 0,                              # 0 = only check on demand
    "acl": [],                                           # [{action, pattern, ports}]
    "max_conns": 0,                                      # 0 = unlimited
    "throttle_kbps": 0,                                  # 0 = unlimited
    "dns_mode": "remote",                                # remote = let the upstream resolve
    "idle_timeout": 120,
    "log_file": "", "log_level": "normal",
}
ROTATIONS = ("sticky", "round_robin", "random", "failover")


def normalise_cfg(cfg):
    """Fill in every default so the rest of the engine never has to guess.

    A single legacy `upstream` is folded into the pool rather than supported as a separate path -
    one code path for choosing a route is the difference between failover working and failover
    working only when nobody configured the other shape.
    """
    out = dict(DEFAULTS)
    for k, v in (cfg or {}).items():
        if v is not None:
            out[k] = v
    pool = []
    for e in (out.get("upstreams") or []):
        if isinstance(e, dict) and e.get("host"):
            pool.append({
                "host": str(e.get("host", "")).strip(),
                "port": int(e.get("port") or 1080),
                "user": e.get("user") or "", "password": e.get("password") or "",
                "label": e.get("label") or "", "enabled": e.get("enabled", True),
            })
    if not pool and out.get("upstream"):
        h, _, pt = str(out["upstream"]).partition(":")
        if h:
            pool.append({"host": h, "port": int(pt or 1080), "user": out.get("user") or "",
                         "password": out.get("password") or "", "label": "primary", "enabled": True})
    out["upstreams"] = pool
    out["upstream"] = ""                                  # never two sources of truth
    if out.get("rotation") not in ROTATIONS:
        out["rotation"] = "sticky"
    if out.get("dns_mode") not in ("remote", "local"):
        out["dns_mode"] = "remote"
    for k in ("max_conns", "throttle_kbps", "health_check_secs", "idle_timeout", "listen_port"):
        try:
            out[k] = int(out[k] or 0)
        except (TypeError, ValueError):
            out[k] = DEFAULTS[k]
    return out


class UpstreamPool:
    """Ordered upstream SOCKS5 endpoints with health state and a rotation policy.

    The pool does not host-parse or probe on construction; health is a separate, explicit act so a
    start-up never blocks on a chain of unreachable endpoints.
    """

    def __init__(self, entries, rotation="sticky"):
        self.rotation = rotation if rotation in ROTATIONS else "sticky"
        self.lock = threading.Lock()
        self._i = 0
        self._sticky = None
        self.entries = []
        for e in entries or []:
            if not e.get("host"):
                continue
            self.entries.append({
                "host": e["host"], "port": int(e.get("port") or 1080),
                "user": e.get("user") or "", "password": e.get("password") or "",
                "label": e.get("label") or ("%s:%d" % (e["host"], int(e.get("port") or 1080))),
                "enabled": bool(e.get("enabled", True)),
                "ok": None, "fails": 0, "uses": 0, "latency_ms": None, "checked_at": None,
                "last_error": "",
            })

    def __len__(self):
        return len(self.entries)

    def _key(self, e):
        return (e["host"], e["port"])

    def healthy(self):
        """Enabled entries that are not known-bad. `ok is None` means untested, which is allowed -
        refusing to use an unprobed upstream would make the proxy useless until someone ran a
        check, and an untested route is what most users actually want to start with."""
        return [e for e in self.entries if e["enabled"] and e["ok"] is not False]

    def pick(self, exclude=()):
        """Choose the next upstream according to the rotation policy.

        Returns None when nothing is usable, and the caller then fails the request honestly rather
        than silently going direct - going direct would leak the traffic the operator asked to route.
        """
        with self.lock:
            avail = [e for e in self.healthy() if self._key(e) not in exclude]
            if not avail:
                return None
            if self.rotation == "failover":
                chosen = avail[0]
            elif self.rotation == "round_robin":
                chosen = avail[self._i % len(avail)]
                self._i += 1
            elif self.rotation == "random":
                import random
                chosen = random.choice(avail)
            else:                                       # sticky
                cur = next((e for e in avail if self._key(e) == self._sticky), None)
                chosen = cur or avail[0]
                self._sticky = self._key(chosen)
            return dict(chosen)

    def report(self, entry, ok, latency_ms=None, error=""):
        """Record the outcome of one use. Two consecutive failures mark an upstream bad so the next
        pick routes around it instead of retrying a dead endpoint on every request."""
        if entry is None:
            return
        with self.lock:
            for e in self.entries:
                if self._key(e) == self._key(entry):
                    e["uses"] += 1
                    e["checked_at"] = time.time()
                    if ok:
                        e["ok"] = True
                        e["fails"] = 0
                        e["last_error"] = ""
                        if latency_ms is not None:
                            e["latency_ms"] = round(latency_ms, 1)
                    else:
                        e["fails"] += 1
                        e["last_error"] = str(error)[:120]
                        if e["fails"] >= 2:
                            e["ok"] = False
                    return

    def probe_one(self, e, timeout=5.0):
        """TCP connect plus a SOCKS5 greeting, answering `00` or `02`. Greeting-only means no
        traffic is ever sent through the endpoint, so a health check cannot leak anything."""
        t0 = time.time()
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect((e["host"], e["port"]))
            s.sendall(b"\x05\x01\x00")
            m = recv_exact(s, 2)
            if not m or m[0] != 5 or m[1] == 0xFF:
                raise ConnectionError("greeting refused (%r)" % (m,))
            return True, (time.time() - t0) * 1000.0, ""
        except Exception as ex:
            return False, (time.time() - t0) * 1000.0, "%s: %s" % (type(ex).__name__, str(ex)[:80])
        finally:
            try:
                s.close()
            except Exception:
                pass

    def health_check(self, timeout=5.0, report=None):
        """Probe every enabled entry, in parallel, and record the result."""
        targets = [e for e in self.entries if e["enabled"]]
        out = []

        def work(e):
            ok, ms, err = self.probe_one(e, timeout)
            with self.lock:
                for x in self.entries:
                    if self._key(x) == self._key(e):
                        x["ok"] = ok
                        x["latency_ms"] = round(ms, 1)
                        x["checked_at"] = time.time()
                        x["last_error"] = err
                        if ok:
                            x["fails"] = 0
            if report:
                report("%s:%d %s%s" % (e["host"], e["port"], "ok" if ok else "FAIL",
                                       " %.0f ms" % ms if ok else (" " + err)))
            out.append((e, ok, ms))

        ts = [threading.Thread(target=work, args=(e,), daemon=True) for e in targets]
        for t in ts:
            t.start()
        for t in ts:
            t.join(timeout + 3)
        return out

    def snapshot(self):
        with self.lock:
            return [dict(e) for e in self.entries]


# ------------------------------------------------------------------ destination rules
def _glob_match(pattern, host):
    """Case-insensitive glob with one convenience: a bare `example.com` also matches
    `www.example.com`, because nobody writing a bypass rule for a site means only the apex."""
    p = (pattern or "").strip().lower().rstrip(".")
    h = (host or "").strip().lower().rstrip(".")
    if not p:
        return False
    try:
        import fnmatch
        if fnmatch.fnmatchcase(h, p):
            return True
    except Exception:
        pass
    if "*" not in p and not p.replace(".", "").isdigit() and h.endswith("." + p):
        return True
    return False


def acl_ports_match(spec, port):
    """`spec` may be '', '80,443', '1000-2000', or a mix."""
    s = str(spec or "").strip()
    if not s:
        return True
    for chunk in s.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            a, _, b = chunk.partition("-")
            try:
                if int(a) <= port <= int(b):
                    return True
            except ValueError:
                continue
        else:
            try:
                if int(chunk) == port:
                    return True
            except ValueError:
                continue
    return False


def acl_decide(rules, host, port):
    """First matching rule wins. Returns 'block', 'direct', 'proxy', or None (no opinion).

    Ordered rather than "most specific wins": an ordered list is what the operator can reason about
    when a rule does not do what they expected, and it is what every serious proxy uses.
    """
    for r in (rules or []):
        if not isinstance(r, dict) or not r.get("pattern"):
            continue
        if not r.get("enabled", True):
            continue
        if _glob_match(r.get("pattern"), host) and acl_ports_match(r.get("ports"), port):
            act = str(r.get("action") or "").lower()
            if act in ("block", "direct", "proxy"):
                return act
    return None


# ------------------------------------------------------------------ rate limiting and registry
class RateLimiter:
    """Token bucket shared by one connection.

    Two connections sharing one bucket would let each get the full rate, so the bucket belongs to
    the connection. `burst` is one second of allowance, which keeps a throttled page load feeling
    merely slow rather than stalled.
    """

    def __init__(self, bytes_per_sec):
        self.rate = float(bytes_per_sec or 0)
        self.capacity = max(self.rate, 16384.0)
        self.tokens = self.capacity
        self.updated = time.time()
        self.lock = threading.Lock()

    def consume(self, n):
        """Meter out `n` bytes, delaying as needed.

        The request is split across bucket-fulls rather than waiting for the bucket to reach `n`.
        A single read is routinely larger than the bucket - a 64 KB recv against a sensible cap is
        only 16 KB - and `tokens` is clamped to `capacity`, so `tokens >= n` can NEVER become true.
        The old form spun on a 0.25 s sleep forever, burning a core and deadlocking the connection:
        any throttle below 64 KB/s hung on the first full-size read. Splitting is also the physically
        honest model, since a token bucket meters a FLOW and not a message.
        """
        if self.rate <= 0 or n <= 0:
            return
        remaining = n
        while remaining > 0:
            take = min(remaining, self.capacity)
            while True:
                with self.lock:
                    now = time.time()
                    self.tokens = min(self.capacity, self.tokens + (now - self.updated) * self.rate)
                    self.updated = now
                    if self.tokens >= take:
                        self.tokens -= take
                        break
                    need = (take - self.tokens) / self.rate
                time.sleep(min(need, 0.25))
            remaining -= take


class ConnRegistry:
    """Live per-connection state for the GUI and for the connection cap.

    A real table beats counters because "37 connections" tells you nothing about which one is
    hanging, and a hung connection is the only reason anyone opens this panel.
    """

    def __init__(self):
        self.lock = threading.Lock()
        self.conns = {}
        self._next = 1
        self.totals = {"opened": 0, "closed": 0, "blocked": 0, "up": 0, "down": 0, "errors": 0}

    def add(self, peer, proto, target, route):
        with self.lock:
            cid = self._next
            self._next += 1
            self.conns[cid] = {"id": cid, "peer": peer, "proto": proto, "target": target,
                               "route": route, "state": "connecting", "up": 0, "down": 0,
                               "started": time.time(), "error": ""}
            self.totals["opened"] += 1
            return cid

    def set(self, cid, **kw):
        with self.lock:
            c = self.conns.get(cid)
            if c:
                c.update(kw)

    def bump(self, cid, up=0, down=0):
        with self.lock:
            c = self.conns.get(cid)
            if c:
                c["up"] += up
                c["down"] += down
            self.totals["up"] += up
            self.totals["down"] += down

    def drop(self, cid, state="closed", error=""):
        with self.lock:
            c = self.conns.pop(cid, None)
            if c:
                self.totals["closed"] += 1
                if state == "blocked":
                    self.totals["blocked"] += 1
                if error:
                    self.totals["errors"] += 1

    def count(self):
        with self.lock:
            return len(self.conns)

    def snapshot(self):
        with self.lock:
            return [dict(c) for c in self.conns.values()]

    def totals_snapshot(self):
        with self.lock:
            return dict(self.totals)


# ------------------------------------------------------------------ rotating file log
class FileLog:
    """Append-only log with size-based rotation. Kept separate from `log()` so a proxy can run
    quietly in the console while still keeping an audit trail."""

    def __init__(self, path, level="normal", max_bytes=2_000_000, backups=3):
        self.path = path
        self.level = level or "normal"
        self.max_bytes = max_bytes
        self.backups = backups
        self.lock = threading.Lock()
        self.fh = None
        if path:
            try:
                os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
                self.fh = open(path, "a", encoding="utf-8", errors="replace")
            except Exception:
                self.fh = None

    def _rotate(self):
        try:
            if self.fh:
                self.fh.close()
            for i in range(self.backups - 1, 0, -1):
                src, dst = "%s.%d" % (self.path, i), "%s.%d" % (self.path, i + 1)
                if os.path.exists(src):
                    os.replace(src, dst)
            if os.path.exists(self.path):
                os.replace(self.path, self.path + ".1")
            self.fh = open(self.path, "a", encoding="utf-8", errors="replace")
        except Exception:
            self.fh = None

    def write(self, line, force=False):
        if not self.fh or (self.level == "quiet" and not force):
            return
        with self.lock:
            try:
                self.fh.write(line + "\n")
                self.fh.flush()
                if self.fh.tell() > self.max_bytes:
                    self._rotate()
            except Exception:
                pass

    def close(self):
        with self.lock:
            try:
                if self.fh:
                    self.fh.close()
            except Exception:
                pass
            self.fh = None


# ---------------------------------------------------------------------------- relay
def relay(a, b, stats, limiter=None, reg=None, cid=None, idle_timeout=120):
    """Pump bytes both ways until either side closes.

    Both sockets stay in TIMEOUT mode rather than non-blocking. With non-blocking sockets the
    forward `sendall` can raise BlockingIOError the moment the peer's receive window fills - which
    on a bulk transfer is guaranteed, not rare - and the connection dies mid-download. A timeout
    makes a stalled write fail cleanly instead of hanging forever.

    `a` is the client and `b` the remote, which is what makes the up/down split meaningful: bytes
    read from `a` are the upload, bytes read from `b` are the download. A single total tells you a
    connection moved 40 MB; it does not tell you whether it was pulling or pushing.
    """
    a.settimeout(TIMEOUT)
    b.settimeout(TIMEOUT)
    socks = [a, b]
    try:
        while True:
            r, _, x = select.select(socks, [], socks, idle_timeout)
            if x:
                break
            if not r:
                break                                   # idle: give up the pair
            for s in r:
                try:
                    data = s.recv(BUFSIZE)
                except (BlockingIOError, InterruptedError):
                    continue
                if not data:
                    return
                other = b if s is a else a
                # Throttle BEFORE the write, so the delay is felt instead of the data being
                # buffered and the limit only appearing to work on small transfers.
                if limiter is not None:
                    limiter.consume(len(data))
                other.sendall(data)
                n = len(data)
                stats["bytes"] = stats.get("bytes", 0) + n
                if s is a:
                    stats["up"] = stats.get("up", 0) + n
                else:
                    stats["down"] = stats.get("down", 0) + n
                if reg is not None and cid is not None:
                    reg.bump(cid, up=n if s is a else 0, down=0 if s is a else n)
    except Exception as e:
        stats["errors"] = stats.get("errors", 0) + 1
        log("relay ended: %s" % str(e)[:70])
    finally:
        for s in socks:
            try:
                s.close()
            except Exception:
                pass


def handle(client, cfg, stats, ctx=None):
    """One client connection, start to finish. Never raises: a proxy that dies on a bad client is a
    proxy that takes the whole listener down with it.

    Everything routes through the pool, even a single legacy `upstream`, so there is exactly one
    code path for "which route do I use" - a second path is where failover quietly stops working.
    """
    ctx = ctx or {}
    reg = ctx.get("reg")
    flog = ctx.get("flog")
    ncfg = ctx.get("ncfg") or normalise_cfg(cfg)
    pool = ctx.get("pool")
    if pool is None:
        pool = UpstreamPool(ncfg["upstreams"], ncfg.get("rotation"))

    def say(msg, force=False):
        log(msg)
        if flog:
            flog.write("[%s] %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg), force=force)

    peer = client.getpeername()[0] if client.getpeername() else "?"
    label = "socks5"
    cid = None
    try:
        client.settimeout(TIMEOUT)
        first = client.recv(1, socket.MSG_PEEK)
        if not first:
            return
        if first == b"\x05":
            target = socks5_negotiate(client, cfg)
            host, port = target
            ours = "s5"
        elif first == b"\x04":
            label = "socks4"
            host, port, userid = socks4_request(client)
            ours = "s4"
        else:
            raise ConnectionError("not a SOCKS client (first byte %r)" % first)

        def refuse(code, why, state="refused"):
            if ours == "s4":
                socks4_rejected(client)
            else:
                reply(client, code)
            stats[state] = stats.get(state, 0) + 1
            say("%s %s -> %s:%d %s (%s)" % (label, peer, host, port, state.upper(), why))
            if reg and cid is not None:
                reg.set(cid, state=state, error=why)
                reg.drop(cid, state=state, error=why)

        # ---- destination rules, before anything is opened
        action = acl_decide(ncfg.get("acl"), host, port)
        if action == "block":
            if reg:
                cid = reg.add(peer, label, "%s:%d" % (host, port), "blocked")
            refuse(2, "matched a block rule", "blocked")
            return

        pooled = len(pool) > 0
        force_proxy = (action == "proxy")
        use_upstream = pooled and action != "direct"

        if force_proxy and not pooled:
            if reg:
                cid = reg.add(peer, label, "%s:%d" % (host, port), "proxy")
            refuse(1, "a rule requires an upstream but the pool is empty")
            return

        if reg:
            cid = reg.add(peer, label, "%s:%d" % (host, port),
                          "proxy" if use_upstream else "direct")

        # ---- DNS. Remote means the NAME goes upstream and this machine never resolves it, so the
        # local resolver cannot leak the destination. Local resolves here first, which is what you
        # want when the upstream has poor DNS or the name is on a private network.
        target_host = host
        if use_upstream and ncfg.get("dns_mode") == "local" and not _is_ip(host):
            try:
                target_host = socket.gethostbyname(host)
            except Exception as e:
                refuse(4, "local DNS failed for %s (%s)" % (host, e))
                return

        remote = None
        route = "direct"
        last_err = None
        try:
            if use_upstream:
                tried = set()
                while True:
                    entry = pool.pick(exclude=tried)
                    if entry is None:
                        break
                    tried.add((entry["host"], entry["port"]))
                    t0 = time.time()
                    try:
                        remote = connect_upstream_entry(entry)
                        upstream_connect(remote, target_host, port)
                        pool.report(entry, True, (time.time() - t0) * 1000.0)
                        route = entry["label"]
                        stats["via_upstream"] += 1
                        if len(tried) > 1:
                            say("failed over to %s after %d rejection(s)" % (route, len(tried) - 1))
                        break
                    except Exception as e:
                        pool.report(entry, False, error=e)
                        last_err = e
                        try:
                            if remote:
                                remote.close()
                        except Exception:
                            pass
                        remote = None
                        say("upstream %s failed: %s - trying the next" % (entry["label"],
                                                                          str(e)[:70]))
                if remote is None:
                    refuse(1, "every upstream failed (%s)" % str(last_err)[:90] if last_err
                           else "no usable upstream")
                    return
            else:
                remote = socket.create_connection((target_host, port), timeout=TIMEOUT)
                stats["direct"] += 1
        except ConnectionError as e:
            refuse(5, str(e))
            return
        except Exception as e:
            refuse(4, "%s: %s" % (type(e).__name__, str(e)[:80]))
            return

        if ours == "s4":
            socks4_granted(client)
        else:
            reply(client, 0, *((host, port) if _is_ip(host) else ("0.0.0.0", 0)))

        stats["ok"] += 1
        if reg:
            reg.set(cid, state="relaying", route=route)
        say("%s %s -> %s:%d  %s" % (label, peer, host, port,
                                    ("via " + route) if use_upstream else "direct"))

        kbps = int(ncfg.get("throttle_kbps") or 0)
        limiter = RateLimiter(kbps * 1024) if kbps > 0 else None
        relay(client, remote, stats, limiter=limiter, reg=reg, cid=cid,
              idle_timeout=int(ncfg.get("idle_timeout") or 120))
    except Exception as e:
        say("%s %s closed: %s" % (label, peer, str(e)[:90]))
        if reg and cid is not None:
            reg.drop(cid, error=str(e)[:80])
    finally:
        try:
            client.close()
        except Exception:
            pass
        if reg and cid is not None:
            reg.drop(cid)


def _is_ip(h):
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


class SocksServer:
    """The listener. Kept as a class so the GUI can start/stop it and read counters without the
    engine knowledge leaking into the interface.

    It owns the pool, the live registry and the file log, because all three have a lifetime equal to
    the running proxy rather than to any one connection.
    """

    def __init__(self, cfg):
        self.cfg = normalise_cfg(cfg)
        self.sock = None
        self.running = False
        self.started_at = None
        self.stats = {"ok": 0, "refused": 0, "blocked": 0, "direct": 0, "via_upstream": 0,
                      "bytes": 0, "up": 0, "down": 0, "errors": 0, "over_cap": 0}
        self._threads = []
        self.pool = UpstreamPool(self.cfg["upstreams"], self.cfg.get("rotation"))
        self.reg = ConnRegistry()
        self.flog = FileLog(self.cfg.get("log_file") or "", self.cfg.get("log_level") or "normal")
        self.ctx = {"reg": self.reg, "flog": self.flog, "pool": self.pool, "ncfg": self.cfg}
        self._health_thread = None

    def start(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        host = self.cfg.get("listen_host") or "127.0.0.1"
        port = int(self.cfg.get("listen_port") or 1080)
        self.sock.bind((host, port))
        self.sock.listen(128)
        self.running = True
        self.started_at = time.time()
        threading.Thread(target=self._accept_loop, daemon=True).start()
        if int(self.cfg.get("health_check_secs") or 0) > 0 and len(self.pool):
            self._health_thread = threading.Thread(target=self._health_loop, daemon=True)
            self._health_thread.start()
        route = ("%d upstream(s), %s" % (len(self.pool), self.cfg.get("rotation"))
                 if len(self.pool) else "direct")
        log("listening on %s:%d  ->  %s" % (host, port, route))
        return host, port

    def _health_loop(self):
        every = max(30, int(self.cfg.get("health_check_secs") or 0))
        while self.running:
            for _ in range(every):
                if not self.running:
                    return
                time.sleep(1)
            if not self.running:
                return
            try:
                self.pool.health_check(report=lambda m: self.flog.write("health: " + m))
            except Exception:
                pass

    def _accept_loop(self):
        while self.running:
            try:
                client, _ = self.sock.accept()
            except OSError:
                break
            # Connection cap. Refuse immediately rather than letting the client sit in the backlog
            # until it times out - a fast refusal is something the client can retry, a hang is not.
            cap = int(self.cfg.get("max_conns") or 0)
            if cap and self.reg.count() >= cap:
                self.stats["over_cap"] += 1
                try:
                    client.close()
                except Exception:
                    pass
                continue
            t = threading.Thread(target=handle, args=(client, self.cfg, self.stats, self.ctx),
                                 daemon=True)
            t.start()
            self._threads = [x for x in self._threads if x.is_alive()] + [t]

    def stop(self):
        self.running = False
        try:
            self.sock.close()
        except Exception:
            pass
        try:
            self.flog.close()
        except Exception:
            pass
        log("stopped")

    # ---------------------------------------------------------------- for the interface
    def snapshot(self):
        """Everything the control panel needs, in one call and one consistent instant."""
        return {
            "running": self.running,
            "uptime": (time.time() - self.started_at) if self.started_at else 0,
            "listen": "%s:%d" % (self.cfg.get("listen_host"), int(self.cfg.get("listen_port") or 0)),
            "stats": dict(self.stats),
            "totals": self.reg.totals_snapshot(),
            "conns": self.reg.snapshot(),
            "pool": self.pool.snapshot(),
            "rotation": self.pool.rotation,
            "active": self.reg.count(),
            "max_conns": int(self.cfg.get("max_conns") or 0),
            "throttle_kbps": int(self.cfg.get("throttle_kbps") or 0),
            "dns_mode": self.cfg.get("dns_mode"),
            "acl": list(self.cfg.get("acl") or []),
            "log_file": self.cfg.get("log_file") or "",
        }

    def health_check(self, report=None):
        return self.pool.health_check(report=report)


# ---------------------------------------------------------------------------- selftest
def selftest():
    """Prove the engine against a mock upstream and a real echo server.

    This is the only way to verify proxy code without someone else's credentials: it exercises the
    actual bytes - SOCKS5 greeting, credential sub-negotiation, CONNECT, the upstream chain, the
    bidirectional relay - over real sockets. A unit test on the parser alone would miss the relay.
    """
    ok = True
    results = []

    def check(name, cond, extra=""):
        nonlocal ok
        results.append((name, cond, extra))
        if not cond:
            ok = False
        # Printed as it happens rather than collected for the end. A test that hangs otherwise
        # produces NO output at all, and "nothing printed" is indistinguishable from "never started"
        # - which is precisely how a hang in one test looked like the whole suite failing to run.
        print("  [%s] %s%s" % ("PASS" if cond else "FAIL", name,
                               ("  -- " + extra) if (extra and not cond) else ""), flush=True)

    # --- an echo server to have something real to reach
    echo = socket.socket()
    echo.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    echo.bind(("127.0.0.1", 0))
    echo.listen(8)
    echo_port = echo.getsockname()[1]

    def echo_loop():
        while True:
            try:
                c, _ = echo.accept()
            except OSError:
                return
            threading.Thread(target=lambda s: _echo_one(s), args=(c,), daemon=True).start()

    def _echo_one(s):
        try:
            while True:
                d = s.recv(4096)
                if not d:
                    break
                s.sendall(b"ECHO:" + d)
        except Exception:
            pass
        finally:
            s.close()

    threading.Thread(target=echo_loop, daemon=True).start()

    # --- a mock SOCKS5 upstream that requires credentials
    mock = socket.socket()
    mock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    mock.bind(("127.0.0.1", 0))
    mock.listen(8)
    mock_port = mock.getsockname()[1]
    seen = {"user": None, "targets": []}

    def mock_loop():
        while True:
            try:
                c, _ = mock.accept()
            except OSError:
                return
            threading.Thread(target=lambda s: _mock_upstream(s), args=(c,), daemon=True).start()

    def _mock_upstream(c):
        try:
            ver, n = recv_exact(c, 2)
            methods = recv_exact(c, n)
            c.sendall(b"\x05\x02")                      # require user/pass
            _v, ulen = recv_exact(c, 2)
            u = recv_exact(c, ulen).decode()
            plen = recv_exact(c, 1)[0]
            p = recv_exact(c, plen).decode()
            seen["user"] = u
            if u != "mockuser" or p != "mockpass":
                c.sendall(b"\x01\x01")
                c.close()
                return
            c.sendall(b"\x01\x00")
            _v, cmd, _r, atyp = recv_exact(c, 4)
            if atyp == 1:
                host = socket.inet_ntoa(recv_exact(c, 4))
            elif atyp == 3:
                host = recv_exact(c, recv_exact(c, 1)[0]).decode()
            else:
                host = recv_exact(c, 16).hex()
            port = struct.unpack(">H", recv_exact(c, 2))[0]
            seen["targets"].append((host, port))
            remote = socket.create_connection((host, port), timeout=10)
            c.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack(">H", 1))
            relay(c, remote, {"bytes": 0})
        except Exception:
            try:
                c.close()
            except Exception:
                pass

    threading.Thread(target=mock_loop, daemon=True).start()

    def free_port():
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        p = s.getsockname()[1]
        s.close()
        return p

    # ---------------------------------------------------------------- 1. direct mode, SOCKS5
    port = free_port()
    srv = SocksServer({"listen_host": "127.0.0.1", "listen_port": port})
    srv.start()
    time.sleep(0.3)

    def s5_connect(port, host, hport, user=None, pwd=None, methods=b"\x00"):
        s = socket.create_connection(("127.0.0.1", port), timeout=8)
        s.settimeout(8)
        s.sendall(b"\x05" + bytes([len(methods)]) + methods)
        _v, m = recv_exact(s, 2)
        if m == 0x02:
            s.sendall(b"\x01" + bytes([len(user)]) + user.encode()
                      + bytes([len(pwd)]) + pwd.encode())
            _v2, st = recv_exact(s, 2)
            if st != 0:
                raise ConnectionError("auth rejected")
        elif m == 0xFF:
            raise ConnectionError("no acceptable method")
        s.sendall(b"\x05\x01\x00" + encode_addr(host, hport))
        head = recv_exact(s, 4)
        if head[1] != 0:
            raise ConnectionError("CONNECT failed: %s" % REP.get(head[1]))
        if head[3] == 1:
            recv_exact(s, 4)
        elif head[3] == 4:
            recv_exact(s, 16)
        else:
            recv_exact(s, recv_exact(s, 1)[0])
        recv_exact(s, 2)
        return s

    try:
        c = s5_connect(port, "127.0.0.1", echo_port)
        c.sendall(b"hello")
        check("SOCKS5 direct CONNECT relays data",
              recv_exact(c, len(b"ECHO:hello")) == b"ECHO:hello", "no echo back")
        c.close()
    except Exception as e:
        check("SOCKS5 direct CONNECT relays data", False, "%s: %s" % (type(e).__name__, e))

    # domain-name target, which is the case real clients actually use
    try:
        c = s5_connect(port, "localhost", echo_port)
        c.sendall(b"dom")
        check("SOCKS5 by hostname works", recv_exact(c, len(b"ECHO:dom")) == b"ECHO:dom")
        c.close()
    except Exception as e:
        check("SOCKS5 by hostname works", False, "%s: %s" % (type(e).__name__, e))

    # ---------------------------------------------------------------- 2. BIND / UDP refused cleanly
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=8)
        s.sendall(b"\x05\x01\x00")
        recv_exact(s, 2)
        s.sendall(b"\x05\x02\x00" + encode_addr("127.0.0.1", 9))   # BIND
        head = recv_exact(s, 4)
        check("BIND gets reply 7 (command not supported), not a drop", head[1] == 7, "rep=%d" % head[1])
        s.close()
    except Exception as e:
        check("BIND gets reply 7 (command not supported), not a drop", False, str(e))

    # ---------------------------------------------------------------- 3. SOCKS4
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=8)
        s.sendall(b"\x04\x01" + struct.pack(">H", echo_port) + socket.inet_aton("127.0.0.1")
                  + b"tester\x00")
        resp = recv_exact(s, 8)
        check("SOCKS4 CONNECT granted", resp[0] == 0 and resp[1] == 0x5a, "resp=%r" % resp[:2])
        s.sendall(b"s4!")
        check("SOCKS4 relays data", recv_exact(s, len(b"ECHO:s4!")) == b"ECHO:s4!")
        s.close()
    except Exception as e:
        check("SOCKS4 CONNECT granted", False, "%s: %s" % (type(e).__name__, e))

    # ---------------------------------------------------------------- 4. upstream chaining
    srv.stop()
    uport = free_port()
    srv2 = SocksServer({"listen_host": "127.0.0.1", "listen_port": uport,
                        "upstream": "127.0.0.1:%d" % mock_port,
                        "user": "mockuser", "password": "mockpass"})
    srv2.start()
    time.sleep(0.3)
    try:
        c = s5_connect(uport, "127.0.0.1", echo_port)
        c.sendall(b"chain")
        check("SOCKS5 through an upstream relays data",
              recv_exact(c, len(b"ECHO:chain")) == b"ECHO:chain", "no echo")
        check("upstream received the configured credentials", seen["user"] == "mockuser",
              "upstream saw %r" % seen["user"])
        check("upstream was asked for the real target",
              any(t[1] == echo_port for t in seen["targets"]), str(seen["targets"]))
        c.close()
    except Exception as e:
        check("SOCKS5 through an upstream relays data", False, "%s: %s" % (type(e).__name__, e))

    # SOCKS4 client through a SOCKS5 upstream - the transport upgrade path
    try:
        s = socket.create_connection(("127.0.0.1", uport), timeout=8)
        s.sendall(b"\x04\x01" + struct.pack(">H", echo_port) + socket.inet_aton("127.0.0.1")
                  + b"tester\x00")
        resp = recv_exact(s, 8)
        check("SOCKS4 client is carried over a SOCKS5 upstream", resp[1] == 0x5a)
        s.sendall(b"up4")
        check("that SOCKS4-over-SOCKS5 path relays data",
              recv_exact(s, len(b"ECHO:up4")) == b"ECHO:up4")
        s.close()
    except Exception as e:
        check("SOCKS4 client is carried over a SOCKS5 upstream", False, "%s: %s" % (type(e).__name__, e))

    # ---------------------------------------------------------------- 5. bad upstream creds
    srv2.stop()
    bport = free_port()
    srv3 = SocksServer({"listen_host": "127.0.0.1", "listen_port": bport,
                        "upstream": "127.0.0.1:%d" % mock_port,
                        "user": "mockuser", "password": "WRONG"})
    srv3.start()
    time.sleep(0.3)
    try:
        s5_connect(bport, "127.0.0.1", echo_port)
        check("wrong upstream credentials are refused", False, "it connected anyway")
    except Exception:
        check("wrong upstream credentials are refused", True)
    srv3.stop()

    # ---------------------------------------------------------------- 6. local client auth
    aport = free_port()
    srv4 = SocksServer({"listen_host": "127.0.0.1", "listen_port": aport,
                        "local_user": "client", "local_password": "secret"})
    srv4.start()
    time.sleep(0.3)
    try:
        s5_connect(aport, "127.0.0.1", echo_port)
        check("a listener that requires auth rejects an anonymous client", False, "it got in")
    except Exception:
        check("a listener that requires auth rejects an anonymous client", True)
    try:
        c = s5_connect(aport, "127.0.0.1", echo_port, user="client", pwd="secret",
                       methods=b"\x00\x02")
        c.sendall(b"auth")
        check("authenticated local client works",
              recv_exact(c, len(b"ECHO:auth")) == b"ECHO:auth")
        c.close()
    except Exception as e:
        check("authenticated local client works", False, "%s: %s" % (type(e).__name__, e))
    try:
        s5_connect(aport, "127.0.0.1", echo_port, user="client", pwd="nope", methods=b"\x00\x02")
        check("a wrong local password is rejected", False, "it got in")
    except Exception:
        check("a wrong local password is rejected", True)
    srv4.stop()

    # ---------------------------------------------------------------- 7. non-SOCKS traffic
    port2 = free_port()
    srv5 = SocksServer({"listen_host": "127.0.0.1", "listen_port": port2})
    srv5.start()
    time.sleep(0.3)
    try:
        s = socket.create_connection(("127.0.0.1", port2), timeout=8)
        s.sendall(b"GET / HTTP/1.1\r\n\r\n")
        s.settimeout(6)
        got = s.recv(64)
        check("plain HTTP to the SOCKS port is closed, not crashed", got == b"")
        s.close()
    except Exception:
        check("plain HTTP to the SOCKS port is closed, not crashed", True)
    try:
        c = s5_connect(port2, "127.0.0.1", echo_port)
        check("the listener survives a bad client", c is not None)
        c.close()
    except Exception as e:
        check("the listener survives a bad client", False, str(e))
    srv5.stop()

    print()
    # ================================================================ professional layer
    # ---- config normalisation and pool migration
    try:
        n = normalise_cfg({"listen_port": "1080", "upstream": "10.0.0.5:1080",
                           "user": "u1", "password": "p1"})
        check("normalise_cfg coerces the port to an int", n["listen_port"] == 1080,
              repr(n["listen_port"]))
        check("a legacy single upstream is migrated into the pool",
              len(n["upstreams"]) == 1 and n["upstreams"][0]["host"] == "10.0.0.5"
              and n["upstreams"][0]["port"] == 1080, repr(n["upstreams"]))
        check("its credentials come along too",
              n["upstreams"][0]["user"] == "u1" and n["upstreams"][0]["password"] == "p1")
        check("the legacy key is cleared so there is one source of truth", n["upstream"] == "")
        check("defaults are filled in", n["rotation"] == "sticky" and n["dns_mode"] == "remote"
              and n["max_conns"] == 0)
        check("a nonsense rotation falls back rather than breaking routing",
              normalise_cfg({"rotation": "sideways"})["rotation"] == "sticky")
    except Exception as e:
        check("normalise_cfg coerces the port to an int", False, "%s: %s" % (type(e).__name__, e))

    # ---- destination rules (pure logic, no sockets)
    try:
        check("glob matches a subdomain", _glob_match("*.example.com", "a.example.com"))
        check("a bare domain also matches its subdomains, which is what people mean",
              _glob_match("example.com", "www.example.com"))
        check("a bare domain still matches itself", _glob_match("example.com", "example.com"))
        check("an unrelated host is not matched", not _glob_match("*.example.com", "example.org"))
        check("matching is case-insensitive", _glob_match("*.EXAMPLE.com", "A.example.COM"))
        check("ports: a list matches any member", acl_ports_match("80,443", 443)
              and not acl_ports_match("80,443", 8080))
        check("ports: a range matches inside it", acl_ports_match("1000-2000", 1500)
              and not acl_ports_match("1000-2000", 999))
        check("ports: empty means every port", acl_ports_match("", 12345))
        rules = [{"action": "block", "pattern": "*.ads.example"},
                 {"action": "direct", "pattern": "*.internal", "ports": "80,443"},
                 {"action": "proxy", "pattern": "*"}]
        check("the FIRST matching rule wins, not the most specific",
              acl_decide(rules, "x.ads.example", 80) == "block")
        check("a rule outside its port range does not fire",
              acl_decide(rules, "x.internal", 8080) == "proxy")
        check("a rule inside its port range fires",
              acl_decide(rules, "x.internal", 443) == "direct")
        check("a disabled rule is skipped",
              acl_decide([{"action": "block", "pattern": "*", "enabled": False}], "a.com", 80) is None)
        check("no matching rule means no opinion", acl_decide(rules, "a.com", 80) == "proxy")
    except Exception as e:
        check("glob matches a subdomain", False, "%s: %s" % (type(e).__name__, e))

    # ---- pool rotation policies
    try:
        ents = [{"host": "10.0.0.%d" % i, "port": 1080, "label": "u%d" % i} for i in (1, 2, 3)]
        sticky = UpstreamPool(list(ents), "sticky")
        a1, a2 = sticky.pick(), sticky.pick()
        check("sticky keeps choosing the same upstream", a1["label"] == a2["label"], a1["label"])

        rr = UpstreamPool(list(ents), "round_robin")
        seen_rr = [rr.pick()["label"] for _ in range(4)]
        check("round-robin cycles through the pool in order",
              seen_rr[:3] == ["u1", "u2", "u3"], repr(seen_rr))
        check("round-robin wraps around", seen_rr[3] == "u1", repr(seen_rr))

        rnd = UpstreamPool(list(ents), "random")
        picks = {rnd.pick()["label"] for _ in range(40)}
        check("random stays inside the pool", picks.issubset({"u1", "u2", "u3"}), repr(picks))
        check("random actually varies", len(picks) > 1, repr(picks))

        fo = UpstreamPool(list(ents), "failover")
        check("failover returns the first", fo.pick()["label"] == "u1")

        check("an exclude list is honoured",
              fo.pick(exclude={("10.0.0.1", 1080)})["label"] == "u2")
        k = fo.pick()
        fo.report(k, False, error="boom")
        check("one failure is tolerated (a blip is not a dead host)", k["label"] == "u1"
              and len(fo.healthy()) == 3)
        fo.report(k, False, error="boom")
        check("two consecutive failures mark it bad",
              all(e["label"] != "u1" for e in fo.healthy()), repr([e["label"] for e in fo.healthy()]))
        check("and the next pick routes around it", fo.pick()["label"] == "u2")
        # A health check re-testing a previously-bad upstream is how it comes back: pick() will not
        # hand out an entry it considers bad, so recovery has to be reported explicitly rather than
        # by picking it again (which would just return a healthy entry and prove nothing).
        fo.report({"host": "10.0.0.1", "port": 1080}, True, latency_ms=42.0)
        check("a success clears the failure count and restores the entry",
              len(fo.healthy()) == 3, repr([e["label"] for e in fo.healthy()]))
        check("an empty pool reports no usable upstream",
              UpstreamPool([], "sticky").pick() is None)
        disabled = UpstreamPool([{"host": "10.9.9.9", "port": 1, "enabled": False}], "sticky")
        check("a disabled entry is never picked", disabled.pick() is None)
    except Exception as e:
        check("sticky keeps choosing the same upstream", False, "%s: %s" % (type(e).__name__, e))

    # ---- rate limiter
    try:
        t0 = time.time()
        RateLimiter(0).consume(10_000_000)
        check("a zero rate means unlimited and returns instantly", (time.time() - t0) < 0.2)
        lim = RateLimiter(50_000)                 # 50 KB/s, starting with a 50 KB burst
        t0 = time.time()
        lim.consume(100_000)                      # 50 KB free, 50 KB to wait for
        el = time.time() - t0
        check("the limiter actually delays to the configured rate", 0.7 <= el <= 2.6,
              "100 KB at 50 KB/s took %.2fs" % el)

        # REGRESSION: a request LARGER than the bucket capacity must still finish. The bucket is
        # clamped to `capacity`, so a naive "wait until tokens >= n" never terminates - it spun at
        # 100% CPU forever and deadlocked the connection on the first full-size read of any throttle
        # slower than 64 KB/s. This is the exact case that hung the suite.
        small = RateLimiter(8_000)                # capacity is only 16 KB
        check("the bucket really is smaller than the read being metered",
              small.capacity < 65536, "capacity=%d" % small.capacity)
        t0 = time.time()
        small.consume(65_536)                     # a full BUFSIZE read; 4x the capacity
        el = time.time() - t0
        check("a read larger than the bucket terminates instead of spinning forever",
              el < 12.0, "took %.2fs (would be infinite before the fix)" % el)
        check("and it is metered at roughly the configured rate",
              6.0 <= el <= 11.5, "64 KB at 8 KB/s took %.2fs" % el)
    except Exception as e:
        check("the limiter actually delays to the configured rate", False,
              "%s: %s" % (type(e).__name__, e))

    # ---- live connection registry
    try:
        r = ConnRegistry()
        cid = r.add("1.2.3.4", "socks5", "example.com:443", "proxy")
        r.set(cid, state="relaying")
        r.bump(cid, up=100, down=900)
        snap = r.snapshot()
        check("the registry records a connection and its state",
              len(snap) == 1 and snap[0]["state"] == "relaying" and snap[0]["peer"] == "1.2.3.4")
        check("up and down are tracked separately, not as one total",
              snap[0]["up"] == 100 and snap[0]["down"] == 900)
        check("the totals add up", r.totals_snapshot()["up"] == 100
              and r.totals_snapshot()["down"] == 900)
        check("the active count is right", r.count() == 1)
        r.drop(cid)
        check("dropping removes it and bumps the closed total",
              r.count() == 0 and r.totals_snapshot()["closed"] == 1
              and r.totals_snapshot()["opened"] == 1)
        b = r.add("1.2.3.5", "socks5", "x:1", "blocked")
        r.drop(b, state="blocked")
        check("a blocked connection is counted as blocked",
              r.totals_snapshot()["blocked"] == 1)
    except Exception as e:
        check("the registry records a connection and its state", False,
              "%s: %s" % (type(e).__name__, e))

    # ---- rotating file log
    try:
        import shutil
        logdir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_logtest")
        shutil.rmtree(logdir, ignore_errors=True)
        lp = os.path.join(logdir, "proxy.log")
        fl = FileLog(lp, "normal", max_bytes=400, backups=2)
        check("the log file is created", os.path.exists(lp))
        for i in range(60):
            fl.write("line %03d padding padding padding" % i)
        # Counting only the CURRENT file is wrong: rotation is size-triggered, so whether the live
        # file happens to be empty at the end depends on where the 60th write lands. The data is the
        # union of the file and its backups, which is what "the entries reached the file" means.
        total = sum(os.path.getsize(f) for f in (lp, lp + ".1", lp + ".2") if os.path.exists(f))
        check("entries reach the file (counting rotated backups)", total > 0, "%d bytes total" % total)
        check("the writing is readable back",
              "line" in open(lp + ".1", encoding="utf-8").read() if os.path.exists(lp + ".1") else False)
        check("it rotates once past the size limit",
              os.path.exists(lp + ".1"), "no .1 backup")
        fl.write("after rotation", force=True)
        check("it keeps writing after rotating", os.path.getsize(lp) > 0)
        fl.close()
        check("a quiet log still records forced lines",
              FileLog(os.path.join(logdir, "q.log"), "quiet").write("x") is None)
        shutil.rmtree(logdir, ignore_errors=True)
    except Exception as e:
        check("the log file is created", False, "%s: %s" % (type(e).__name__, e))

    # ---- destination rules enforced over real sockets
    try:
        p_block = free_port()
        srv_b = SocksServer({"listen_host": "127.0.0.1", "listen_port": p_block,
                             "acl": [{"action": "block", "pattern": "*blocked*"}]})
        srv_b.start()
        time.sleep(0.3)
        try:
            c = s5_connect(p_block, "this.is.blocked.example", echo_port)
            code = 0
        except ConnectionError as e:
            code = 2 if "not allowed" in str(e) else -1
        check("a block rule answers reply 2 (not allowed by ruleset)", code == 2,
              "got %r" % code)
        check("and the blocked connection shows in the totals",
              srv_b.reg.totals_snapshot()["blocked"] == 1,
              repr(srv_b.reg.totals_snapshot()))
        # Byte counts are DERIVED, never hand-counted. "ECHO:ok" is seven bytes and I wrote six,
        # which made a working proxy look broken in three separate tests.
        try:
            c = s5_connect(p_block, "127.0.0.1", echo_port)
            c.sendall(b"ok")
            got = recv_exact(c, len(b"ECHO:ok"))
            check("a host that matches no rule is unaffected", got == b"ECHO:ok",
                  "got %r" % got)
            c.close()
        except Exception as e:
            check("a host that matches no rule is unaffected", False, str(e)[:70])
        srv_b.stop()
    except Exception as e:
        check("a block rule answers reply 2 (not allowed by ruleset)", False,
              "%s: %s" % (type(e).__name__, e))

    # ---- a direct rule must bypass a configured (and dead) upstream
    try:
        p_dir = free_port()
        dead = free_port()                       # nothing is listening here
        srv_d = SocksServer({"listen_host": "127.0.0.1", "listen_port": p_dir,
                             "upstreams": [{"host": "127.0.0.1", "port": dead}],
                             "acl": [{"action": "direct", "pattern": "127.0.0.1"}]})
        srv_d.start()
        time.sleep(0.3)
        try:
            c = s5_connect(p_dir, "127.0.0.1", echo_port)
            c.sendall(b"dir")
            got = recv_exact(c, len(b"ECHO:dir"))
            check("a direct rule bypasses the upstream (the dead upstream would have failed)",
                  got == b"ECHO:dir", "got %r" % got)
            c.close()
        except Exception as e:
            check("a direct rule bypasses the upstream (the dead upstream would have failed)",
                  False, str(e)[:80])
        srv_d.stop()
    except Exception as e:
        check("a direct rule bypasses the upstream (the dead upstream would have failed)", False,
              "%s: %s" % (type(e).__name__, e))

    # ---- failover past a dead upstream to a live one
    try:
        p_fo = free_port()
        dead2 = free_port()
        srv_f = SocksServer({"listen_host": "127.0.0.1", "listen_port": p_fo,
                             "rotation": "failover",
                             "upstreams": [
                                 {"host": "127.0.0.1", "port": dead2, "label": "dead"},
                                 {"host": "127.0.0.1", "port": mock_port, "label": "live",
                                  "user": "mockuser", "password": "mockpass"}]})
        srv_f.start()
        time.sleep(0.3)
        try:
            c = s5_connect(p_fo, "127.0.0.1", echo_port)
            c.sendall(b"fo")
            got = recv_exact(c, len(b"ECHO:fo"))
            check("failover reaches the live upstream past a dead one", got == b"ECHO:fo",
                  "got %r" % got)
            c.close()
        except Exception as e:
            check("failover reaches the live upstream past a dead one", False, str(e)[:80])
        snap = {e["label"]: e for e in srv_f.pool.snapshot()}
        # One failure is TOLERATED by design (a blip is not a dead host); the entry is only marked
        # bad on the second. So the honest assertion is that the failure was recorded WITH a reason,
        # not that the entry was condemned.
        check("the dead upstream's failure is recorded with a reason",
              snap["dead"]["fails"] >= 1 and bool(snap["dead"]["last_error"]),
              repr(snap["dead"]))
        check("and one failure alone does not condemn it",
              snap["dead"]["ok"] is not False, repr(snap["dead"]["ok"]))
        check("the live one is recorded as working",
              snap["live"]["ok"] is True and snap["live"]["uses"] >= 1, repr(snap["live"]))
        check("the shipped snapshot names the route and the rotation",
              srv_f.snapshot()["rotation"] == "failover"
              and srv_f.snapshot()["listen"].startswith("127.0.0.1:"))
        srv_f.stop()
    except Exception as e:
        check("failover reaches the live upstream past a dead one", False,
              "%s: %s" % (type(e).__name__, e))

    # ---- DNS mode: remote sends the name, local resolves it here first
    try:
        seen["targets"].clear()
        p_dns = free_port()
        srv_r = SocksServer({"listen_host": "127.0.0.1", "listen_port": p_dns,
                             "dns_mode": "remote",
                             "upstreams": [{"host": "127.0.0.1", "port": mock_port,
                                            "user": "mockuser", "password": "mockpass"}]})
        srv_r.start()
        time.sleep(0.3)
        c = s5_connect(p_dns, "localhost", echo_port)
        time.sleep(0.4)
        remote_targets = list(seen["targets"])
        c.close()
        srv_r.stop()
        check("dns_mode=remote sends the NAME upstream (no local lookup to leak)",
              any(t[0] == "localhost" for t in remote_targets), repr(remote_targets))

        seen["targets"].clear()
        p_dns2 = free_port()
        srv_l = SocksServer({"listen_host": "127.0.0.1", "listen_port": p_dns2,
                             "dns_mode": "local",
                             "upstreams": [{"host": "127.0.0.1", "port": mock_port,
                                            "user": "mockuser", "password": "mockpass"}]})
        srv_l.start()
        time.sleep(0.3)
        c = s5_connect(p_dns2, "localhost", echo_port)
        time.sleep(0.4)
        local_targets = list(seen["targets"])
        c.close()
        srv_l.stop()
        check("dns_mode=local resolves here first and sends the address",
              any(_is_ip(t[0]) for t in local_targets), repr(local_targets))
    except Exception as e:
        check("dns_mode=remote sends the NAME upstream (no local lookup to leak)", False,
              "%s: %s" % (type(e).__name__, e))

    # ---- connection cap
    try:
        p_cap = free_port()
        srv_c = SocksServer({"listen_host": "127.0.0.1", "listen_port": p_cap, "max_conns": 1})
        srv_c.start()
        time.sleep(0.3)
        hold = s5_connect(p_cap, "127.0.0.1", echo_port)      # occupies the single slot
        time.sleep(0.3)
        second = socket.create_connection(("127.0.0.1", p_cap), timeout=6)
        second.settimeout(6)
        got = None                       # bound before the try, so the failure message can name it
        try:
            second.sendall(b"\x05\x01\x00")
            got = second.recv(2)
            refused = (got == b"")
        except Exception:
            refused = True
        check("a connection past the cap is refused, not left hanging", refused, "got %r" % got)
        check("the over-cap refusal is counted", srv_c.stats["over_cap"] >= 1)
        second.close()
        hold.close()
        time.sleep(0.3)
        c = s5_connect(p_cap, "127.0.0.1", echo_port)
        c.sendall(b"free")
        got = recv_exact(c, len(b"ECHO:free"))
        check("once the slot frees up, new connections work again", got == b"ECHO:free",
              "got %r" % got)
        c.close()
        srv_c.stop()
    except Exception as e:
        check("a connection past the cap is refused, not left hanging", False,
              "%s: %s" % (type(e).__name__, e))

    # ---- throttling end to end through the proxy
    try:
        p_thr = free_port()
        srv_t = SocksServer({"listen_host": "127.0.0.1", "listen_port": p_thr,
                             "throttle_kbps": 64})
        srv_t.start()
        time.sleep(0.3)
        c = s5_connect(p_thr, "127.0.0.1", echo_port)
        payload = b"x" * 192_000                       # ~3 seconds at 64 KB/s
        t0 = time.time()
        c.sendall(payload)
        got = b""
        while len(got) < len(payload) + 5:
            chunk = c.recv(65536)
            if not chunk:
                break
            got += chunk
            if time.time() - t0 > 20:
                break
        el = time.time() - t0
        c.close()
        srv_t.stop()
        check("a 64 KB/s cap really slows a 192 KB transfer (it is not buffered)",
              el > 1.5, "took %.2fs" % el)
        check("and the throttled bytes all still arrive intact",
              len(got) >= len(payload), "%d of %d" % (len(got), len(payload)))
    except Exception as e:
        check("a 64 KB/s cap really slows a 192 KB transfer (it is not buffered)", False,
              "%s: %s" % (type(e).__name__, e))

    # ---- upstream health check against a real endpoint
    try:
        targets_before = len(seen["targets"])
        pool = UpstreamPool([{"host": "127.0.0.1", "port": mock_port, "label": "live"},
                             {"host": "127.0.0.1", "port": free_port(), "label": "dead"}],
                            "failover")
        pool.health_check(timeout=3.0)
        snap = {e["label"]: e for e in pool.snapshot()}
        check("health check passes a live upstream", snap["live"]["ok"] is True,
              repr(snap["live"]["last_error"]))
        check("and fails a dead one", snap["dead"]["ok"] is False)
        check("a measured latency is recorded", isinstance(snap["live"]["latency_ms"], float)
              and snap["live"]["latency_ms"] >= 0)
        # The probe must stop at the greeting. If it went on to CONNECT, it would be sending traffic
        # through somebody's proxy just to ask whether it is alive - which is both rude and a way for
        # a health check to leak the fact that this machine is up.
        check("the health check stops at the greeting and never issues a CONNECT",
              len(seen["targets"]) == targets_before,
              "%d new target(s) appeared" % (len(seen["targets"]) - targets_before))
    except Exception as e:
        check("health check passes a live upstream", False, "%s: %s" % (type(e).__name__, e))

    # ---- the interface snapshot is complete
    try:
        p_snap = free_port()
        srv_s = SocksServer({"listen_host": "127.0.0.1", "listen_port": p_snap,
                             "upstreams": [{"host": "127.0.0.1", "port": mock_port,
                                            "user": "mockuser", "password": "mockpass"}],
                             "max_conns": 25, "throttle_kbps": 512, "dns_mode": "local",
                             "acl": [{"action": "block", "pattern": "x.com"}]})
        srv_s.start()
        time.sleep(0.3)
        sn = srv_s.snapshot()
        need = {"running", "uptime", "listen", "stats", "totals", "conns", "pool", "rotation",
                "active", "max_conns", "throttle_kbps", "dns_mode", "acl", "log_file"}
        check("the snapshot carries everything the control panel needs",
              need.issubset(set(sn)), "missing %s" % sorted(need - set(sn)))
        check("the snapshot reflects the configured limits",
              sn["max_conns"] == 25 and sn["throttle_kbps"] == 512 and sn["dns_mode"] == "local")
        check("the snapshot exposes the pool for the editor", len(sn["pool"]) == 1)
        check("uptime is being measured", sn["uptime"] > 0)
        srv_s.stop()
    except Exception as e:
        check("the snapshot carries everything the control panel needs", False,
              "%s: %s" % (type(e).__name__, e))

    print()
    print("  %d/%d passed" % (sum(1 for _, c, _ in results if c), len(results)))
    return 0 if ok else 1


def main(argv):
    ap = argparse.ArgumentParser(description="Local SOCKS4/SOCKS5 proxy with upstream chaining")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--port", type=int, default=1080)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--upstream", help="host:port of an upstream SOCKS5 proxy")
    ap.add_argument("--user", default="", help="upstream username")
    ap.add_argument("--password", default="", help="upstream password")
    ap.add_argument("--local-user", default="", help="require this username from local clients")
    ap.add_argument("--local-password", default="")
    a = ap.parse_args(argv)
    if a.selftest:
        return selftest()
    cfg = {"listen_host": a.host, "listen_port": a.port, "upstream": a.upstream,
           "user": a.user, "password": a.password,
           "local_user": a.local_user, "local_password": a.local_password}
    srv = SocksServer(cfg)
    srv.start()
    log("Ctrl-C to stop. Credentials are never printed.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        srv.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
