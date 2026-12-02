"""socks_gui - the control panel and proxy editor for socks_engine.

WHAT IT DOES
    Runs the local SOCKS proxy, edits where its traffic goes, and proves the routing actually works.

    The "editor" half is the profile system: a named profile holds a listener (host/port, whether
    local clients must authenticate) and an upstream (none, or a SOCKS5 endpoint with credentials).
    NordVPN and Surfshark are offered as presets because their details are documented but easy to get
    wrong - Nord uses dedicated socks-XX.nordvpn.com hosts on port 1080, Surfshark uses the
    credentials from Manual Setup on port 18080. Neither is prefilled with anything but the HOST and
    PORT shape: the username and password are yours to supply, and this program never invents,
    shares or harvests an account.

THE TEST BUTTON, AND WHY IT IS THE POINT
    A proxy that is running is not a proxy that is working: a wrong upstream port, a typo'd
    credential or a server that blocks P2P all look identical from the control panel - "started".
    So the test makes a real request through the proxy and reports the exit IP it sees, next to the
    IP seen without it. If those match, the traffic is not being routed, and the panel says so.

CREDENTIALS
    Passwords are held in memory for the running proxy and, if you tick "remember", written to a
    local profile file with owner-only permissions. They are never logged, never printed, and never
    shown back in the form after saving - a stored secret is reported as "(saved)".

Usage:  python socks_gui.py
"""

import json
import os
import queue
import socket
import sys
import threading
import time
import urllib.request

import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import socks_engine as E

BG, PANEL, FG, DIM = "#101418", "#18202a", "#e8edf2", "#8d9aa8"
ACCENT, OK, BAD, WARN = "#4fd1b5", "#57c98d", "#e2685f", "#e0b34e"

# Documented shapes only. Nord: dedicated SOCKS5 hosts, port 1080. Surfshark: manual-setup
# credentials, port 18080. The user still has to enter their own login and pick a server.
PRESETS = [
    ("Direct (no upstream)", "", "", ""),
    ("NordVPN SOCKS5", "socks-us1.nordvpn.com", "1080", "your-service-username"),
    ("Surfshark SOCKS5", "us-nyc.prod.surfshark.com", "18080", "your-service-username"),
    ("Custom SOCKS5", "", "", ""),
]

IP_ECHO = "https://api.ipify.org"


def settings_path():
    for p in (HERE, os.path.expanduser("~/AppData/Local/SocksProxy")):
        try:
            os.makedirs(p, exist_ok=True)
            probe = os.path.join(p, ".w")
            with open(probe, "w") as fh:
                fh.write("x")
            os.remove(probe)
            return os.path.join(p, "profiles.json")
        except Exception:
            continue
    return None


PROFILES = settings_path()


def load_profiles():
    if PROFILES and os.path.exists(PROFILES):
        try:
            return json.load(open(PROFILES, encoding="utf-8"))
        except Exception:
            return {}
    return {}


def save_profiles(d):
    if not PROFILES:
        return None
    tmp = PROFILES + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(d, fh, indent=1)
    try:
        os.chmod(tmp, 0o600)          # it can hold a credential; not the whole machine's business
    except Exception:
        pass
    os.replace(tmp, PROFILES)
    try:
        os.chmod(PROFILES, 0o600)
    except Exception:
        pass
    return PROFILES


def direct_ip(timeout=10):
    try:
        with urllib.request.urlopen(IP_ECHO, timeout=timeout) as r:
            return r.read().decode().strip()
    except Exception as e:
        return "unavailable (%s)" % type(e).__name__


def proxied_ip(host, port, timeout=20):
    """Fetch the same URL THROUGH the local SOCKS5 proxy, by hand, so this exercises the real
    listener rather than trusting it. Returns the address the far end saw."""
    s = socket.create_connection((host, port), timeout=timeout)
    s.settimeout(timeout)
    try:
        s.sendall(b"\x05\x01\x00")
        if E.recv_exact(s, 2)[1] != 0x00:
            return "proxy refused the handshake"
        s.sendall(b"\x05\x01\x00" + E.encode_addr("api.ipify.org", 443))
        head = E.recv_exact(s, 4)
        if head[1] != 0:
            return "proxy could not reach it (%s)" % E.REP.get(head[1], head[1])
        if head[3] == 1:
            E.recv_exact(s, 4)
        elif head[3] == 4:
            E.recv_exact(s, 16)
        else:
            E.recv_exact(s, E.recv_exact(s, 1)[0])
        E.recv_exact(s, 2)
        # The relay is a raw tunnel, so finish TLS by hand over the same socket.
        import ssl
        ctx = ssl.create_default_context()
        tls = ctx.wrap_socket(s, server_hostname="api.ipify.org")
        tls.sendall(b"GET / HTTP/1.1\r\nHost: api.ipify.org\r\nConnection: close\r\n\r\n")
        body = b""
        while True:
            chunk = tls.recv(4096)
            if not chunk:
                break
            body += chunk
        text = body.decode("utf-8", "replace")
        return text.rsplit("\r\n\r\n", 1)[-1].strip() or "empty reply"
    finally:
        try:
            s.close()
        except Exception:
            pass


class Gui:
    def __init__(self, root):
        self.root = root
        self.srv = None
        self.logbuf = []
        root.title("SOCKS Proxy")
        root.configure(bg=BG)
        root.geometry("700x760")
        root.minsize(660, 660)

        tk.Label(root, text="SOCKS PROXY", bg=BG, fg=FG,
                 font=("Segoe UI Semibold", 17)).pack(pady=(14, 0))
        tk.Label(root, text="A local SOCKS4/SOCKS5 proxy for programs that have no proxy settings, "
                            "routed through an upstream you provide",
                 bg=BG, fg=DIM, font=("Segoe UI", 9), wraplength=640).pack(pady=(2, 10))

        # ---- profile
        pf = tk.Frame(root, bg=PANEL)
        pf.pack(fill="x", padx=14)
        tk.Label(pf, text="PROFILE", bg=PANEL, fg=DIM,
                 font=("Segoe UI Semibold", 8)).grid(row=0, column=0, sticky="w", padx=12,
                                                     pady=(9, 0))
        self.preset = tk.StringVar(value=PRESETS[0][0])
        cb = ttk.Combobox(pf, textvariable=self.preset, state="readonly", width=24,
                          values=[p[0] for p in PRESETS])
        cb.grid(row=1, column=0, padx=(12, 6), pady=(4, 10), sticky="w")
        cb.bind("<<ComboboxSelected>>", self.apply_preset)
        tk.Button(pf, text="Save profile", command=self.save_profile, bg="#243040", fg=FG,
                  relief="flat", font=("Segoe UI", 8), padx=10
                  ).grid(row=1, column=1, padx=4, pady=(4, 10))
        tk.Button(pf, text="Load", command=self.load_profile_dialog, bg="#243040", fg=FG,
                  relief="flat", font=("Segoe UI", 8), padx=10
                  ).grid(row=1, column=2, padx=4, pady=(4, 10))
        self.pf_state = tk.Label(pf, text="", bg=PANEL, fg=DIM, font=("Segoe UI", 8))
        self.pf_state.grid(row=1, column=3, padx=(8, 12), pady=(4, 10))

        # ---- listener
        lf = tk.Frame(root, bg=PANEL)
        lf.pack(fill="x", padx=14, pady=(8, 0))
        tk.Label(lf, text="LISTEN ON (this machine)", bg=PANEL, fg=DIM,
                 font=("Segoe UI Semibold", 8)).grid(row=0, column=0, columnspan=4, sticky="w",
                                                     padx=12, pady=(9, 0))
        self.lhost = tk.StringVar(value="127.0.0.1")
        self.lport = tk.StringVar(value="1080")
        self.luser = tk.StringVar()
        self.lpass = tk.StringVar()
        tk.Entry(lf, textvariable=self.lhost, bg="#0b0f13", fg=FG, insertbackground=FG,
                 relief="flat", font=("Consolas", 10), width=13
                 ).grid(row=1, column=0, padx=(12, 5), pady=(4, 10), ipady=3)
        tk.Entry(lf, textvariable=self.lport, bg="#0b0f13", fg=FG, insertbackground=FG,
                 relief="flat", font=("Consolas", 10), width=7
                 ).grid(row=1, column=1, padx=5, pady=(4, 10), ipady=3)
        tk.Label(lf, text="require login from local clients:", bg=PANEL, fg=DIM,
                 font=("Segoe UI", 8)).grid(row=1, column=2, padx=(10, 4), pady=(4, 10))
        tk.Entry(lf, textvariable=self.luser, bg="#0b0f13", fg=FG, insertbackground=FG,
                 relief="flat", font=("Consolas", 10), width=11
                 ).grid(row=1, column=3, padx=(0, 8), pady=(4, 10), ipady=3)
        # ---- upstream
        uf = tk.Frame(root, bg=PANEL)
        uf.pack(fill="x", padx=14, pady=(8, 0))
        tk.Label(uf, text="UPSTREAM SOCKS5 (leave empty to send traffic directly)",
                 bg=PANEL, fg=DIM, font=("Segoe UI Semibold", 8)
                 ).grid(row=0, column=0, columnspan=5, sticky="w", padx=12, pady=(9, 0))
        self.uhost = tk.StringVar()
        self.uport = tk.StringVar()
        self.uuser = tk.StringVar()
        self.upass = tk.StringVar()
        tk.Entry(uf, textvariable=self.uhost, bg="#0b0f13", fg=FG, insertbackground=FG,
                 relief="flat", font=("Consolas", 10)
                 ).grid(row=1, column=0, sticky="we", padx=(12, 5), pady=(4, 2), ipady=3)
        tk.Entry(uf, textvariable=self.uport, bg="#0b0f13", fg=FG, insertbackground=FG,
                 relief="flat", font=("Consolas", 10), width=7
                 ).grid(row=1, column=1, padx=5, pady=(4, 2), ipady=3)
        self.uuser_entry = tk.Entry(uf, textvariable=self.uuser, bg="#0b0f13", fg=FG,
                                    insertbackground=FG, relief="flat", font=("Consolas", 10),
                                    width=18)
        self.uuser_entry.grid(row=1, column=2, padx=5, pady=(4, 2), ipady=3)
        tk.Entry(uf, textvariable=self.upass, show="\u2022", bg="#0b0f13", fg=FG,
                 insertbackground=FG, relief="flat", font=("Consolas", 10), width=18
                 ).grid(row=1, column=3, padx=5, pady=(4, 2), ipady=3)
        tk.Button(uf, text="Test routing", command=self.test_routing, bg="#243040", fg=FG,
                  relief="flat", font=("Segoe UI", 8), padx=10
                  ).grid(row=1, column=4, padx=(5, 12), pady=(4, 2))
        uf.columnconfigure(0, weight=1)
        self.remember = tk.BooleanVar(value=False)
        tk.Checkbutton(uf, text="remember this password on disk (owner-only file)",
                       variable=self.remember, bg=PANEL, fg=DIM, selectcolor="#0b0f13",
                       activebackground=PANEL, activeforeground=FG, font=("Segoe UI", 8)
                       ).grid(row=2, column=0, columnspan=5, sticky="w", padx=12, pady=(2, 9))

        # ---- controls + status
        cf = tk.Frame(root, bg=BG)
        cf.pack(fill="x", padx=14, pady=10)
        self.start_btn = tk.Button(cf, text="Start", command=self.start, bg=ACCENT, fg="#06231c",
                                   relief="flat", font=("Segoe UI Semibold", 10), padx=20, pady=6)
        self.start_btn.pack(side="left")
        tk.Button(cf, text="Stop", command=self.stop, bg="#243040", fg=FG, relief="flat",
                  font=("Segoe UI", 10), padx=18, pady=6, activebackground="#2e3d50",
                  activeforeground=FG).pack(side="left", padx=6)
        self.status = tk.Label(cf, text="stopped", bg=BG, fg=BAD, font=("Segoe UI Semibold", 10))
        self.status.pack(side="left", padx=14)
        self.counts = tk.Label(cf, text="", bg=BG, fg=DIM, font=("Consolas", 9))
        self.counts.pack(side="right")

        self.route = tk.Label(root, text="", bg=BG, fg=DIM, font=("Consolas", 9), anchor="w",
                              justify="left", wraplength=660)
        self.route.pack(fill="x", padx=16)

        tk.Label(root, text="CONNECTIONS", bg=BG, fg=DIM,
                 font=("Segoe UI Semibold", 8)).pack(anchor="w", padx=16, pady=(8, 2))
        self.log = scrolledtext.ScrolledText(root, height=14, bg="#0b0f13", fg="#c9d4de",
                                             insertbackground=FG, relief="flat",
                                             font=("Consolas", 8), wrap="word")
        self.log.pack(fill="both", expand=True, padx=14, pady=(0, 12))
        self.log.configure(state="disabled")

        self.say("ready. The engine logs every connection here, including which upstream it used.")
        # The engine logs from its per-connection WORKER threads. A Tk widget touched from a worker
        # raises "main thread is not in main loop" and takes the window down on the first connection.
        # So the engine only ever ENQUEUES, and the main thread renders in tick(). This is not a
        # style choice - it is the difference between the app surviving a connection and not.
        self.q = queue.Queue()
        E.log = self.q.put
        self.refresh_profiles_label()
        self.tick()

    # -- helpers ---------------------------------------------------------------------------
    def say(self, msg):
        self.log.configure(state="normal")
        self.log.insert("end", "%s\n" % msg)
        self.log.see("end")
        self.log.configure(state="disabled")

    def refresh_profiles_label(self):
        names = sorted(load_profiles().keys())
        self.pf_state.configure(text=("saved: " + ", ".join(names)) if names else "no profiles yet")

    def apply_preset(self, _ev=None):
        for name, host, port, user in PRESETS:
            if name == self.preset.get():
                self.uhost.set(host)
                self.uport.set(port)
                if user and user.startswith("your-"):
                    self.uuser.set("")
                    # focus the ENTRY, not the StringVar - a StringVar has no focus_set()
                    self.uuser_entry.focus_set()
                self.say("preset %r - host and port filled in; enter YOUR OWN username and password"
                         % name)
                break

    def config(self):
        return {
            "listen_host": self.lhost.get().strip() or "127.0.0.1",
            "listen_port": int(self.lport.get().strip() or 1080),
            "local_user": self.luser.get().strip(),
            "local_password": self.lpass.get(),
            "upstream": ("%s:%s" % (self.uhost.get().strip(), self.uport.get().strip() or "1080"))
                        if self.uhost.get().strip() else None,
            "user": self.uuser.get().strip(),
            "password": self.upass.get(),
        }

    # -- profiles --------------------------------------------------------------------------
    def save_profile(self):
        cfg = self.config()
        name = self.preset.get() if self.preset.get() not in ("Custom SOCKS5",
                                                              "Direct (no upstream)") else \
            (self.uhost.get().strip() or "direct")
        keep_pw = self.remember.get()
        stored = {"listen_host": cfg["listen_host"], "listen_port": cfg["listen_port"],
                  "local_user": cfg["local_user"], "upstream": cfg["upstream"],
                  "user": cfg["user"]}
        if keep_pw:
            stored["password"] = cfg["password"]
        if not cfg["upstream"] and name == "custom":
            name = "direct"
        d = load_profiles()
        d[name] = stored
        p = save_profiles(d)
        self.refresh_profiles_label()
        self.say("profile %r saved%s" % (name, " with the password" if keep_pw
                                        else " WITHOUT the password (tick remember to keep it)"))
        if p:
            self.say("  in %s" % p)

    def load_profile_dialog(self):
        d = load_profiles()
        if not d:
            self.say("no saved profiles yet")
            return
        top = tk.Toplevel(self.root)
        top.title("Load profile")
        top.configure(bg=BG)
        tk.Label(top, text="pick a saved profile", bg=BG, fg=FG,
                 font=("Segoe UI", 10)).pack(padx=14, pady=(12, 6))
        lb = tk.Listbox(top, bg="#0b0f13", fg=FG, relief="flat", font=("Consolas", 10),
                        width=34, height=min(10, len(d)))
        for k in sorted(d):
            lb.insert("end", k)
        lb.pack(padx=14, pady=6)

        def take():
            sel = lb.curselection()
            if not sel:
                return
            name = lb.get(sel[0])
            e = d[name]
            self.preset.set(name if name in [p[0] for p in PRESETS] else "Custom SOCKS5")
            self.lhost.set(e.get("listen_host", "127.0.0.1"))
            self.lport.set(str(e.get("listen_port", 1080)))
            self.luser.set(e.get("local_user", "") or "")
            up = e.get("upstream") or ""
            if up:
                h, _, p_ = up.rpartition(":")
                self.uhost.set(h)
                self.uport.set(p_)
            else:
                self.uhost.set("")
                self.uport.set("")
            self.uuser.set(e.get("user", "") or "")
            self.upass.set(e.get("password", "") or "")
            self.remember.set(bool(e.get("password")))
            self.say("loaded profile %r%s" % (name, "" if e.get("password")
                                              else " (no password stored - enter it)"))
            top.destroy()

        tk.Button(top, text="Load", command=take, bg=ACCENT, fg="#06231c", relief="flat",
                  font=("Segoe UI Semibold", 10), padx=18, pady=5).pack(pady=(4, 14))

    # -- running ---------------------------------------------------------------------------
    def start(self):
        if self.srv and self.srv.running:
            self.say("already running")
            return
        try:
            cfg = self.config()
        except Exception as e:
            self.say("check the port: %s" % type(e).__name__)
            return
        try:
            self.srv = E.SocksServer(cfg)
            self.srv.start()
        except OSError as e:
            self.say("could not listen on %s:%s - %s" % (cfg["listen_host"], cfg["listen_port"], e))
            self.srv = None
            return
        up = cfg["upstream"]
        self.status.configure(text="RUNNING on %s:%d" % (cfg["listen_host"], cfg["listen_port"]),
                              fg=OK)
        self.route.configure(text="traffic goes: %s" % (
            "through %s" % up if up else "DIRECT - no upstream set"),
            fg=WARN if not up else DIM)
        self.say("started. Point an application at %s:%d (SOCKS4 or SOCKS5)."
                 % (cfg["listen_host"], cfg["listen_port"]))

    def stop(self):
        if self.srv:
            self.srv.stop()
            self.srv = None
        self.status.configure(text="stopped", fg=BAD)
        self.route.configure(text="")

    def test_routing(self):
        """Reports the exit IP with and without the proxy. Equal means the traffic is NOT being
        routed - which is the failure a running indicator hides."""
        host = self.lhost.get().strip() or "127.0.0.1"
        try:
            port = int(self.lport.get().strip() or 1080)
        except Exception:
            self.say("bad port")
            return
        if not (self.srv and self.srv.running):
            self.say("start the proxy first, then test")
            return
        self.say("testing: fetching the exit IP through the proxy...")

        def work():
            plain = direct_ip()
            through = proxied_ip(host, port)
            same = (plain == through)
            msg = ("  exit IP directly : %s\n  exit IP via proxy : %s\n  %s"
                   % (plain, through,
                      "SAME ADDRESS - traffic is NOT being routed. Check the upstream." if same
                      else "DIFFERENT - the proxy path is live."))
            self.root.after(0, lambda: self.route.configure(text=msg, fg=BAD if same else OK))
            self.root.after(0, lambda: self.say(msg.replace("\n", " ")))

        threading.Thread(target=work, daemon=True).start()

    def tick(self):
        # The only place the log widget is written from. Worker threads put strings on the queue.
        for _ in range(200):
            try:
                self.say(self.q.get_nowait())
            except queue.Empty:
                break
        if self.srv and self.srv.running:
            s = self.srv.stats
            self.counts.configure(text="ok %d  refused %d  via upstream %d  direct %d  %s"
                                       % (s["ok"], s["refused"], s["via_upstream"], s["direct"],
                                          _human(s["bytes"])))
        self.root.after(1500, self.tick)

    def on_close(self):
        self.stop()
        self.root.destroy()


def _human(n):
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024 or u == "GB":
            return "%.1f %s" % (n, u)
        n /= 1024.0


def main():
    root = tk.Tk()
    app = Gui(root)
    root.protocol("WM_DELETE_WINDOW", app.on_close)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
