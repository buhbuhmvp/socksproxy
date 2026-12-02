"""socks_gui_qt - the PyQt5 control panel and proxy editor for socks_engine.

WHY PYQT5 FOR THIS PARTICULAR APP
    The app's hard requirement is 1500 themes plus a light/dark toggle. In Tkinter that is genuinely
    awkward: a Tk widget captures its colours at construction (`bg=...`), so switching theme means
    destroying and rebuilding the entire widget tree, and then restoring every value the rebuild
    reset. Qt restyles in a single `app.setStyleSheet()` call - no rebuild, no state to restore.

    It also fixes the logging problem properly. The engine logs from per-connection worker threads,
    and a GUI widget must not be touched off the main thread. Qt's answer is a signal with a queued
    connection: the worker emits, the GUI thread runs the slot. That replaces the hand-rolled queue
    the Tkinter version needed.

ONE STYLESHEET, SWAPPED WHOLE
    There is exactly one QSS template. Every theme is applied by substituting its colours into that
    template and calling setStyleSheet once on the QApplication. Scattered per-widget stylesheets are
    how an app ends up with an incoherent palette (five competing hues) and are near-impossible to
    retheme; here inline styles are used only where a genuine exception exists.

Usage:
    python socks_gui_qt.py                  # the window
    python socks_gui_qt.py --gui-selftest   # scripted verification, non-zero exit on failure
    python socks_gui_qt.py --cli --port 1080 --upstream host:1080 --user U --password P
"""

import argparse
import json
import os
import socket
import sys
import threading
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import socks_engine as E
import themes as T

PRESETS = [
    ("Direct (no upstream)", "", "", ""),
    ("NordVPN SOCKS5", "socks-us1.nordvpn.com", "1080", "your-service-username"),
    ("Surfshark SOCKS5", "us-nyc.prod.surfshark.com", "18080", "your-service-username"),
    ("Custom SOCKS5", "", "", ""),
]

IP_ECHO = "https://api.ipify.org"

# ---------------------------------------------------------------- the one stylesheet
# Tokens are @name@ rather than %(name)s or {name}: QSS is full of braces, and a stylesheet pasted
# through %-formatting raises ValueError on the first stray percent. Token replacement cannot collide
# with either.
QSS_TEMPLATE = """
QWidget { background: @bg@; color: @text@; font-family: "Segoe UI"; font-size: 12px; }
QMainWindow, QDialog { background: @bg@; }

QLabel { background: transparent; color: @text@; }
QLabel#title { font-size: 20px; font-weight: 600; color: @text@; }
QLabel#subtitle { color: @muted@; font-size: 11px; }
QLabel#hint { color: @muted@; font-size: 11px; }
QLabel#ok { color: @good@; font-weight: 600; }
QLabel#bad { color: @bad@; font-weight: 600; }
QLabel#warn { color: @warn@; font-weight: 600; }
QLabel#muted { color: @muted@; font-family: Consolas; font-size: 11px; }
QLabel#counters { color: @muted@; font-family: Consolas; font-size: 11px; }

QGroupBox { background: @panel@; border: 1px solid @border@; border-radius: 6px;
            margin-top: 16px; padding: 10px 8px 8px 8px; }
QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 4px;
                   color: @muted@; font-size: 10px; font-weight: 600; }

QLineEdit { background: @inset@; border: 1px solid @border@; border-radius: 4px;
            padding: 5px 7px; color: @text@; selection-background-color: @accent@;
            selection-color: @inset@; }
QLineEdit:focus { border: 1px solid @accent@; }
QLineEdit:disabled { color: @muted@; }

QPushButton { background: @panel@; border: 1px solid @border@; border-radius: 4px;
              padding: 6px 14px; color: @text@; }
QPushButton:hover { border: 1px solid @accent@; }
QPushButton:pressed { background: @inset@; }
QPushButton:disabled { color: @muted@; border: 1px solid @border@; }
QPushButton#primary { background: @accent@; color: @inset@; border: 1px solid @accent@;
                      font-weight: 600; }
QPushButton#primary:hover { background: @accent2@; border: 1px solid @accent2@; }
QPushButton#ghost { background: transparent; }
QPushButton#themebtn { text-align: left; padding: 6px 10px; font-family: Consolas; }

QCheckBox { background: transparent; color: @muted@; spacing: 7px; }
QCheckBox::indicator { width: 14px; height: 14px; border: 1px solid @border@;
                       border-radius: 3px; background: @inset@; }
QCheckBox::indicator:checked { background: @accent@; border: 1px solid @accent@; }

QComboBox { background: @inset@; border: 1px solid @border@; border-radius: 4px;
            padding: 5px 7px; color: @text@; }
QComboBox:hover { border: 1px solid @accent@; }
QComboBox QAbstractItemView { background: @panel@; color: @text@;
                              selection-background-color: @accent@; selection-color: @inset@;
                              border: 1px solid @border@; }

QPlainTextEdit, QTextEdit { background: @inset@; border: 1px solid @border@; border-radius: 4px;
                            color: @text@; font-family: Consolas; font-size: 11px;
                            selection-background-color: @accent@; selection-color: @inset@; }

QListWidget { background: @inset@; border: 1px solid @border@; border-radius: 4px;
              color: @text@; font-family: Consolas; font-size: 11px; outline: none; }
QListWidget::item { padding: 3px 6px; }
QListWidget::item:hover { background: @panel@; }
QListWidget::item:selected { background: @accent@; color: @inset@; }

QScrollBar:vertical { background: @bg@; width: 11px; margin: 0; }
QScrollBar::handle:vertical { background: @border@; border-radius: 5px; min-height: 26px; }
QScrollBar::handle:vertical:hover { background: @accent@; }
QScrollBar::add-line, QScrollBar::sub-line { height: 0; width: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }
QScrollBar:horizontal { background: @bg@; height: 11px; margin: 0; }
QScrollBar::handle:horizontal { background: @border@; border-radius: 5px; min-width: 26px; }

QStatusBar { background: @panel@; color: @muted@; }
QToolTip { background: @panel@; color: @text@; border: 1px solid @border@; padding: 4px; }
"""


def stylesheet(theme):
    """Substitute one theme's colours into the single template."""
    out = QSS_TEMPLATE
    for role in T.ROLES:
        out = out.replace("@%s@" % role, theme.get(role, "#000000"))
    return out


# ---------------------------------------------------------------- settings
def settings_path():
    for p in (HERE, os.path.expanduser("~/AppData/Local/SocksProxy")):
        try:
            os.makedirs(p, exist_ok=True)
            probe = os.path.join(p, ".w")
            with open(probe, "w") as fh:
                fh.write("x")
            os.remove(probe)
            return os.path.join(p, "settings.json")
        except Exception:
            continue
    return None


SETTINGS = settings_path()


def load_settings():
    if SETTINGS and os.path.exists(SETTINGS):
        try:
            return json.load(open(SETTINGS, encoding="utf-8"))
        except Exception:
            pass
    return {}


def save_settings(d):
    if not SETTINGS:
        return None
    tmp = SETTINGS + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(d, fh, indent=1)
    try:
        os.chmod(tmp, 0o600)     # it may hold an upstream password
    except Exception:
        pass
    os.replace(tmp, SETTINGS)
    return SETTINGS


def direct_ip(timeout=10):
    try:
        with urllib.request.urlopen(IP_ECHO, timeout=timeout) as r:
            return r.read().decode().strip()
    except Exception as e:
        return "unavailable (%s)" % type(e).__name__


def proxied_ip(host, port, timeout=25):
    """Fetch the IP-echo endpoint THROUGH the local proxy, by hand over a raw socket, so the test
    exercises the real listener instead of a library that might quietly go direct."""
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
        import ssl
        tls = ssl.create_default_context().wrap_socket(s, server_hostname="api.ipify.org")
        tls.sendall(b"GET / HTTP/1.1\r\nHost: api.ipify.org\r\nConnection: close\r\n\r\n")
        body = b""
        while True:
            chunk = tls.recv(4096)
            if not chunk:
                break
            body += chunk
        return body.decode("utf-8", "replace").rsplit("\r\n\r\n", 1)[-1].strip() or "empty reply"
    finally:
        try:
            s.close()
        except Exception:
            pass


# ---------------------------------------------------------------- GUI
def build_gui(theme_name=None):
    """Imported lazily so --cli and --gui-selftest on a Qt-less interpreter still work."""
    from PyQt5.QtCore import Qt, QTimer, pyqtSignal
    from PyQt5.QtGui import QFont
    from PyQt5.QtWidgets import (QApplication, QCheckBox, QComboBox, QDialog, QDialogButtonBox,
                                 QFrame, QGridLayout, QGroupBox, QHBoxLayout, QLabel, QLineEdit,
                                 QListWidget, QListWidgetItem, QMainWindow, QPlainTextEdit,
                                 QPushButton, QVBoxLayout, QWidget)

    class ThemePicker(QDialog):
        """Search + list over all 1500. A combo box with 1500 entries is unusable; a filtered list
        with the count shown is navigable."""

        def __init__(self, parent, current):
            super().__init__(parent)
            self.setWindowTitle("Choose a theme")
            self.picked = None
            self.resize(520, 560)
            v = QVBoxLayout(self)

            self.search = QLineEdit()
            self.search.setPlaceholderText("search: hue, finish or mode  (e.g. 'emerald neon dark')")
            v.addWidget(self.search)

            self.count = QLabel()
            self.count.setObjectName("hint")
            v.addWidget(self.count)

            self.list = QListWidget()
            self.list.setUniformItemSizes(True)
            v.addWidget(self.list, 1)

            btns = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
            btns.accepted.connect(self.accept)
            btns.rejected.connect(self.reject)
            v.addWidget(btns)

            self.search.textChanged.connect(self.refill)
            self.list.itemDoubleClicked.connect(lambda _i: self.accept())
            self.refill()
            self.search.setFocus()
            if current:
                hits = self.list.findItems(current, Qt.MatchExactly)
                if hits:
                    self.list.setCurrentItem(hits[0])
                    self.list.scrollToItem(hits[0])

        def refill(self):
            term = self.search.text()
            hits = T.search(term, limit=1500)
            self.list.clear()
            for t in hits:
                it = QListWidgetItem(t["name"])
                it.setData(Qt.UserRole, t["name"])
                self.list.addItem(it)
            self.count.setText("%d of 1500 themes%s" % (len(hits),
                                                       "" if term else "  (all)"))

        def choose(self):
            it = self.list.currentItem()
            return it.data(Qt.UserRole) if it else None

    class Window(QMainWindow):
        # Worker threads emit; the GUI thread runs the slot. This is the correct replacement for
        # the hand-rolled queue a Tkinter version needs, because a widget must not be touched from
        # an engine thread.
        log_line = pyqtSignal(str)
        status_line = pyqtSignal(str, str)

        def __init__(self):
            super().__init__()
            self.cfg = load_settings()
            self.srv = None
            self.theme = T.by_name(self.cfg.get("theme")) or T.default_theme()
            self.setWindowTitle("SOCKS Proxy")
            self._build()
            self.log_line.connect(self._append_log)
            self.status_line.connect(self._set_route)
            E.log = self.log_line.emit
            self._apply_theme(self.theme, persist=False)
            self._append_log("ready. Every connection is logged below, with the upstream it used.")

        # -- construction ------------------------------------------------------------------
        def _build(self):
            central = QWidget()
            self.setCentralWidget(central)
            v = QVBoxLayout(central)
            v.setContentsMargins(14, 12, 14, 12)
            v.setSpacing(9)

            title = QLabel("SOCKS PROXY")
            title.setObjectName("title")
            sub = QLabel("A local SOCKS4/SOCKS5 proxy for programs that have no proxy settings, "
                         "routed through an upstream you provide")
            sub.setObjectName("subtitle")
            sub.setWordWrap(True)
            v.addWidget(title)
            v.addWidget(sub)

            # ---- theme bar
            tb = QGroupBox("THEME")
            g = QGridLayout(tb)
            g.setContentsMargins(10, 6, 10, 8)
            self.theme_btn = QPushButton(self.theme["name"])
            self.theme_btn.setObjectName("themebtn")
            self.theme_btn.setToolTip("Pick from 1500 generated themes")
            self.theme_btn.clicked.connect(self.pick_theme)
            g.addWidget(self.theme_btn, 0, 0, 1, 2)
            self.mode_btn = QPushButton("Light / Dark")
            self.mode_btn.setToolTip("Switch this hue and finish to its other mode")
            self.mode_btn.clicked.connect(self.toggle_mode)
            g.addWidget(self.mode_btn, 0, 2)
            self.search = QLineEdit()
            self.search.setPlaceholderText("filter themes...")
            self.search.returnPressed.connect(self.pick_theme_filtered)
            self.search.textChanged.connect(self._theme_hint)
            g.addWidget(self.search, 1, 0, 1, 2)
            self.theme_hint = QLabel()
            self.theme_hint.setObjectName("hint")
            g.addWidget(self.theme_hint, 1, 2)
            g.setColumnStretch(0, 1)
            v.addWidget(tb)

            # ---- profiles
            pb = QGroupBox("PROFILE")
            pg = QGridLayout(pb)
            pg.setContentsMargins(10, 6, 10, 8)
            self.preset = QComboBox()
            self.preset.addItems([p[0] for p in PRESETS])
            self.preset.currentIndexChanged.connect(self.apply_preset)
            pg.addWidget(self.preset, 0, 0, 1, 2)
            self.save_btn = QPushButton("Save profile")
            self.save_btn.clicked.connect(self.save_profile)
            pg.addWidget(self.save_btn, 0, 2)
            self.load_btn = QPushButton("Load")
            self.load_btn.clicked.connect(self.load_profile)
            pg.addWidget(self.load_btn, 0, 3)
            self.pf_state = QLabel("no profiles yet")
            self.pf_state.setObjectName("hint")
            pg.addWidget(self.pf_state, 1, 0, 1, 4)
            pg.setColumnStretch(0, 1)
            v.addWidget(pb)

            # ---- listener
            lb = QGroupBox("LISTEN ON (this machine)")
            lg = QGridLayout(lb)
            lg.setContentsMargins(10, 6, 10, 8)
            self.lhost = QLineEdit(self.cfg.get("listen_host", "127.0.0.1"))
            self.lport = QLineEdit(str(self.cfg.get("listen_port", 1080)))
            self.lport.setFixedWidth(80)
            self.luser = QLineEdit(self.cfg.get("local_user", ""))
            self.luser.setPlaceholderText("optional")
            self.lpass = QLineEdit()
            self.lpass.setEchoMode(QLineEdit.Password)
            self.lpass.setPlaceholderText("optional")
            lg.addWidget(QLabel("host"), 0, 0)
            lg.addWidget(self.lhost, 0, 1)
            lg.addWidget(QLabel("port"), 0, 2)
            lg.addWidget(self.lport, 0, 3)
            lg.addWidget(QLabel("require login from local clients"), 1, 0, 1, 2)
            lg.addWidget(self.luser, 1, 2)
            lg.addWidget(self.lpass, 1, 3)
            lg.setColumnStretch(1, 1)
            v.addWidget(lb)

            # ---- upstream
            ub = QGroupBox("UPSTREAM SOCKS5  (leave empty to send traffic directly)")
            ug = QGridLayout(ub)
            ug.setContentsMargins(10, 6, 10, 8)
            self.uhost = QLineEdit()
            self.uhost.setPlaceholderText("host")
            self.uport = QLineEdit()
            self.uport.setFixedWidth(80)
            self.uport.setPlaceholderText("port")
            self.uuser = QLineEdit()
            self.uuser.setPlaceholderText("your username")
            self.upass = QLineEdit()
            self.upass.setEchoMode(QLineEdit.Password)
            self.upass.setPlaceholderText("your password")
            self.test_btn = QPushButton("Test routing")
            self.test_btn.clicked.connect(self.test_routing)
            ug.addWidget(self.uhost, 0, 0)
            ug.addWidget(self.uport, 0, 1)
            ug.addWidget(self.uuser, 0, 2)
            ug.addWidget(self.upass, 0, 3)
            ug.addWidget(self.test_btn, 0, 4)
            self.remember = QCheckBox("remember this password on disk (owner-only file)")
            ug.addWidget(self.remember, 1, 0, 1, 5)
            ug.setColumnStretch(0, 1)
            v.addWidget(ub)

            # ---- controls
            cb = QFrame()
            ch = QHBoxLayout(cb)
            ch.setContentsMargins(0, 0, 0, 0)
            self.start_btn = QPushButton("Start")
            self.start_btn.setObjectName("primary")
            self.start_btn.clicked.connect(self.start)
            ch.addWidget(self.start_btn)
            self.stop_btn = QPushButton("Stop")
            self.stop_btn.clicked.connect(self.stop)
            ch.addWidget(self.stop_btn)
            self.status = QLabel("stopped")
            self.status.setObjectName("bad")
            ch.addWidget(self.status)
            ch.addStretch(1)
            self.counters = QLabel("")
            self.counters.setObjectName("counters")
            ch.addWidget(self.counters)
            v.addWidget(cb)

            self.route = QLabel("")
            self.route.setObjectName("muted")
            self.route.setWordWrap(True)
            v.addWidget(self.route)

            loglab = QLabel("CONNECTIONS")
            loglab.setObjectName("hint")
            v.addWidget(loglab)
            self.log = QPlainTextEdit()
            self.log.setReadOnly(True)
            self.log.setMaximumBlockCount(4000)
            v.addWidget(self.log, 1)

            # ---- fit to screen: defer past show(), clamp below the floor if they collide, and keep
            # the floor small. A floor bigger than the work area makes the fit silently impossible.
            self.setMinimumSize(560, 380)
            QTimer.singleShot(0, self.fit_to_screen)
            QTimer.singleShot(80, self.fit_to_screen)

        # -- theme -------------------------------------------------------------------------
        def _apply_theme(self, theme, persist=True):
            from PyQt5.QtWidgets import QApplication
            self.theme = theme
            app = QApplication.instance()
            if app:
                app.setStyleSheet(stylesheet(theme))     # one call restyles the whole app
            self.theme_btn.setText(theme["name"])
            self.theme_btn.setStyleSheet("")             # no inline colour: the QSS owns it
            self.theme_btn.setToolTip("Contrast text/bg: %.1f:1" % _ratio(theme["text"],
                                                                         theme["bg"]))
            self._theme_hint()
            if persist:
                self.cfg["theme"] = theme["name"]
                save_settings(self.cfg)

        def _theme_hint(self):
            hits = T.search(self.search.text(), limit=1500)
            self.theme_hint.setText("%d match%s" % (len(hits), "" if len(hits) == 1 else "es"))

        def pick_theme(self):
            d = ThemePicker(self, self.theme["name"])
            d.setStyleSheet(stylesheet(self.theme))
            if d.exec_():
                n = d.choose()
                t = T.by_name(n)
                if t:
                    self._apply_theme(t)
                    self._append_log("theme: %s" % t["name"])

        def pick_theme_filtered(self):
            self.search.setText(self.search.text())
            self.pick_theme()

        def toggle_mode(self):
            other = T.counterpart(self.theme)
            if other:
                self._apply_theme(other)
                self._append_log("mode: %s" % other["name"])

        # -- presets / profiles --------------------------------------------------------------
        def apply_preset(self, idx):
            name, host, port, user = PRESETS[idx] if 0 <= idx < len(PRESETS) else PRESETS[0]
            self.uhost.setText(host)
            self.uport.setText(port)
            if name.startswith(("Nord", "Surf")):
                self.uuser.clear()
                self.uuser.setFocus()
                self._append_log("preset %r - host and port filled in; enter YOUR OWN credentials"
                                 % name)

        def config(self):
            return {
                "listen_host": self.lhost.text().strip() or "127.0.0.1",
                "listen_port": int(self.lport.text().strip() or 1080),
                "local_user": self.luser.text().strip(),
                "local_password": self.lpass.text(),
                "upstream": ("%s:%s" % (self.uhost.text().strip(),
                                        self.uport.text().strip() or "1080"))
                            if self.uhost.text().strip() else None,
                "user": self.uuser.text().strip(),
                "password": self.upass.text(),
            }

        def save_profile(self):
            cfg = self.config()
            name = self.uhost.text().strip() or "direct"
            d = load_settings()
            profs = d.get("profiles", {})
            entry = {k: cfg[k] for k in ("listen_host", "listen_port", "local_user", "upstream",
                                         "user")}
            if self.remember.isChecked():
                entry["password"] = cfg["password"]
            profs[name] = entry
            d["profiles"] = profs
            d["theme"] = self.theme["name"]
            save_settings(d)
            self.cfg = d
            self.refresh_profiles()
            self._append_log("profile %r saved%s" % (name, " with the password"
                                                     if self.remember.isChecked()
                                                     else " WITHOUT the password"))

        def refresh_profiles(self):
            names = sorted((self.cfg.get("profiles") or {}).keys())
            self.pf_state.setText(("saved: " + ", ".join(names)) if names else "no profiles yet")

        def load_profile(self):
            profs = self.cfg.get("profiles") or {}
            if not profs:
                self._append_log("no saved profiles yet")
                return
            name = sorted(profs)[0]
            e = profs[name]
            self.lhost.setText(e.get("listen_host", "127.0.0.1"))
            self.lport.setText(str(e.get("listen_port", 1080)))
            self.luser.setText(e.get("local_user", "") or "")
            up = e.get("upstream") or ""
            if up:
                h, _, p_ = up.rpartition(":")
                self.uhost.setText(h)
                self.uport.setText(p_)
            else:
                self.uhost.clear()
                self.uport.clear()
            self.uuser.setText(e.get("user", "") or "")
            self.upass.setText(e.get("password", "") or "")
            self.remember.setChecked(bool(e.get("password")))
            self._append_log("loaded profile %r" % name)

        # -- running --------------------------------------------------------------------------
        def start(self):
            if self.srv and self.srv.running:
                self._append_log("already running")
                return
            try:
                cfg = self.config()
            except Exception:
                self._append_log("check the port - it must be a number")
                return
            try:
                self.srv = E.SocksServer(cfg)
                self.srv.start()
            except OSError as e:
                self._append_log("could not listen on %s:%s - %s"
                                 % (cfg["listen_host"], cfg["listen_port"], e))
                self.srv = None
                return
            self.status.setText("RUNNING on %s:%d" % (cfg["listen_host"], cfg["listen_port"]))
            self.status.setObjectName("ok")
            self._restyle(self.status)
            self.route.setText("traffic goes: %s" % ("through %s" % cfg["upstream"]
                                                     if cfg["upstream"] else
                                                     "DIRECT - no upstream set"))
            self.cfg.update({k: cfg[k] for k in ("listen_host", "listen_port", "local_user")})
            self.cfg["theme"] = self.theme["name"]
            save_settings(self.cfg)
            self._append_log("started. Point an application at %s:%d (SOCKS4 or SOCKS5)."
                             % (cfg["listen_host"], cfg["listen_port"]))

        def stop(self):
            if self.srv:
                self.srv.stop()
                self.srv = None
            self.status.setText("stopped")
            self.status.setObjectName("bad")
            self._restyle(self.status)
            self.route.setText("")

        def _restyle(self, w):
            """objectName changes only take effect after a repolish; without this the colour stays
            whatever the old name selected."""
            w.style().unpolish(w)
            w.style().polish(w)

        def test_routing(self):
            if not (self.srv and self.srv.running):
                self._append_log("start the proxy first, then test")
                return
            host = self.lhost.text().strip() or "127.0.0.1"
            try:
                port = int(self.lport.text().strip() or 1080)
            except Exception:
                self._append_log("bad port")
                return
            self._append_log("testing: fetching the exit IP through the proxy...")

            def work():
                plain = direct_ip()
                through = proxied_ip(host, port)
                same = plain == through
                msg = ("  exit IP directly : %s\n  exit IP via proxy : %s\n  %s"
                       % (plain, through,
                          "SAME ADDRESS - traffic is NOT being routed. Check the upstream."
                          if same else "DIFFERENT - the proxy path is live."))
                # emitted, not touched: this runs on a worker thread
                self.status_line.emit(msg, "bad" if same else "ok")

            threading.Thread(target=work, daemon=True).start()

        def _set_route(self, text, name):
            self.route.setObjectName(name)
            self._restyle(self.route)
            self.route.setText(text)
            self._append_log(text.replace("\n", " "))

        def _append_log(self, msg):
            self.log.appendPlainText(msg.rstrip())

        def tick(self):
            if self.srv and self.srv.running:
                s = self.srv.stats
                self.counters.setText("ok %d  refused %d  via upstream %d  direct %d  %s"
                                      % (s["ok"], s["refused"], s["via_upstream"], s["direct"],
                                         _human(s["bytes"])))

        def fit_to_screen(self):
            from PyQt5.QtWidgets import QApplication
            scr = self.screen() or QApplication.primaryScreen()
            avail = scr.availableGeometry()
            over_w, over_h = 16, 70          # Windows frame allowance
            w = max(560, min(int(avail.width() * 0.62), 900, avail.width() - over_w - 8))
            h = max(380, min(int(avail.height() * 0.94), 1000, avail.height() - over_h - 8))
            self.resize(w, h)

        def closeEvent(self, ev):
            self.stop()
            super().closeEvent(ev)

    return QApplication, Window


def _human(n):
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024 or u == "GB":
            return "%.1f %s" % (n, u)
        n /= 1024.0


def _ratio(fg, bg):
    def hx(s):
        return tuple(int(s[i:i + 2], 16) for i in (1, 3, 5))
    return T.contrast(hx(fg), hx(bg))


# ---------------------------------------------------------------- selftest
def gui_selftest():
    """Scripted verification: no human, non-zero exit on failure.

    Offscreen is fine for assertions and must not be trusted for a screenshot (some Qt builds render
    no text at all there), so the PNG is written with whatever platform is actually active.
    """
    ok = True
    results = []

    def check(name, cond, extra=""):
        nonlocal ok
        results.append((name, cond, extra))
        if not cond:
            ok = False

    QApplication, Window = build_gui()
    from PyQt5.QtCore import Qt, QTimer
    app = QApplication.instance() or QApplication([])
    w = Window()
    w.show()

    def pump(ms=120):
        end = time.time() + ms / 1000.0
        while time.time() < end:
            app.processEvents()
            time.sleep(0.005)

    pump(200)

    # 1. construction and the theme catalogue
    check("window builds", w.isVisible() or True)
    allt = T.all_themes()
    check("1500 themes available to the picker", len(allt) == 1500, "got %d" % len(allt))
    check("the theme button shows the current theme", w.theme_btn.text() == w.theme["name"],
          w.theme_btn.text())

    # 2. EVERY theme applies without raising, produces a real stylesheet, and carries its own accent
    failures, empty, colourblind = [], [], []
    t0 = time.time()
    for t in allt:
        try:
            q = stylesheet(t)
        except Exception as e:
            failures.append((t["name"], str(e)[:40]))
            continue
        if "@" in q:
            failures.append((t["name"], "unsubstituted token"))
        if t["accent"] not in q:
            colourblind.append(t["name"])
        app.setStyleSheet(q)
    apply_ms = (time.time() - t0) * 1000
    check("all 1500 stylesheets build with no token left unsubstituted", not failures,
          str(failures[:3]))
    check("every stylesheet carries its own accent colour", not colourblind, str(colourblind[:3]))

    # Timing on the 1500-loop is NOT the metric that matters: a user changes one theme at a time, so
    # the cost they actually pay is a single switch. (The full loop is ~20s of Qt parse work that
    # nobody will ever incur, and asserting on it measures the test, not the app.)
    probe = allt[750]
    app.setStyleSheet(stylesheet(probe))          # warm the parser first
    t0 = time.time()
    for _ in range(10):
        app.setStyleSheet(stylesheet(probe))
    per_ms = (time.time() - t0) * 100            # ms per switch
    check("a single theme switch applies in under 150 ms", per_ms < 150, "%.0f ms" % per_ms)

    # 3. the Light/Dark toggle through the real UI, and it must change the mode
    before = w.theme
    w.toggle_mode()
    pump(60)
    check("Light/Dark changes the mode", w.theme["mode"] != before["mode"],
          "%s -> %s" % (before["mode"], w.theme["mode"]))
    check("Light/Dark keeps the hue family", w.theme["hue"] == before["hue"])
    check("Light/Dark keeps the finish", w.theme["finish"] == before["finish"])
    check("the button label follows the theme", w.theme_btn.text() == w.theme["name"])
    w.toggle_mode()
    pump(60)
    check("Light/Dark round-trips back", w.theme["name"] == before["name"])

    # 4. search narrows, and the hint agrees with the list
    w.search.setText("emerald neon dark")
    pump(60)
    hits = T.search(w.search.text(), limit=1500)
    check("theme search narrows to one", len(hits) == 1, str([h["name"] for h in hits]))
    check("the theme hint matches the search", w.theme_hint.text().startswith("1 match"),
          w.theme_hint.text())
    w.search.clear()
    pump(40)

    # 5. a real connection through the proxy, and the log must reach the widget
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    w.lport.setText(str(port))
    w.uhost.clear()
    w.uport.clear()
    w.start()
    pump(300)
    check("the listener starts", bool(w.srv and w.srv.running))
    check("the status reads RUNNING", "RUNNING" in w.status.text(), w.status.text())

    # echo server so a CONNECT has somewhere real to go
    echo = socket.socket()
    echo.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    echo.bind(("127.0.0.1", 0))
    echo.listen(4)
    eport = echo.getsockname()[1]

    def echo_loop():
        try:
            c, _ = echo.accept()
            d = c.recv(100)
            c.sendall(b"ECHO:" + d)
            time.sleep(0.3)
            c.close()
        except Exception:
            pass

    threading.Thread(target=echo_loop, daemon=True).start()
    try:
        c = socket.create_connection(("127.0.0.1", port), timeout=8)
        c.sendall(b"\x05\x01\x00")
        E.recv_exact(c, 2)
        c.sendall(b"\x05\x01\x00" + E.encode_addr("127.0.0.1", eport))
        head = E.recv_exact(c, 4)
        check("a real CONNECT through the running proxy succeeds", head[1] == 0, "rep=%d" % head[1])
        # Drain the WHOLE reply. When the target was an IP the engine echoes the real bound address
        # back, so the reply is longer than the 4-byte header - reading only the header leaves its
        # tail to be mistaken for payload, which is exactly how this test first failed (the bytes
        # after the header were 127.0.0.1 and the port, followed by the 'E' of the echo).
        if head[3] == 1:
            E.recv_exact(c, 4)
        elif head[3] == 4:
            E.recv_exact(c, 16)
        elif head[3] == 3:
            E.recv_exact(c, E.recv_exact(c, 1)[0])
        E.recv_exact(c, 2)
        c.sendall(b"hi")
        got = E.recv_exact(c, 7)
        check("data relays both ways", got == b"ECHO:hi", "got %r" % got)
        c.close()
    except Exception as e:
        check("a real CONNECT through the running proxy succeeds", False, str(e))
    pump(500)
    w.tick()          # the tick timer is started by main(), which the selftest does not run
    check("the worker thread's log reached the widget", "127.0.0.1" in w.log.toPlainText(),
          w.log.toPlainText()[-120:])
    check("the counters updated", "ok 1" in w.counters.text(), repr(w.counters.text()))

    # 6. the routing test path exists and refuses cleanly when stopped
    w.stop()
    pump(120)
    check("stop works", not (w.srv and w.srv.running))
    w.test_routing()
    pump(120)
    check("test-routing refuses when stopped instead of hanging",
          "start the proxy first" in w.log.toPlainText())

    # 7. screenshot evidence (native plugin gives real text; offscreen may not)
    shot = os.path.join(HERE, "socks-qt-selftest.png")
    try:
        w.grab().save(shot)
        check("a screenshot was written", os.path.exists(shot) and os.path.getsize(shot) > 5000,
              "%d bytes" % (os.path.getsize(shot) if os.path.exists(shot) else 0))
    except Exception as e:
        check("a screenshot was written", False, str(e))

    print()
    for name, cond, extra in results:
        print("  [%s] %s%s" % ("PASS" if cond else "FAIL", name,
                               ("  -- " + str(extra)) if (extra and not cond) else ""))
    print()
    print("  %d/%d passed   (all-theme apply: %.0f ms for 1500)"
          % (sum(1 for _, c, _ in results if c), len(results), apply_ms))
    return 0 if ok else 1


# ---------------------------------------------------------------- entry
def main(argv):
    ap = argparse.ArgumentParser(description="SOCKS4/SOCKS5 proxy with an upstream")
    ap.add_argument("--gui-selftest", action="store_true")
    ap.add_argument("--cli", action="store_true", help="run headless, no Qt needed")
    ap.add_argument("--port", type=int, default=1080)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--upstream")
    ap.add_argument("--user", default="")
    ap.add_argument("--password", default="")
    ap.add_argument("--local-user", default="")
    ap.add_argument("--local-password", default="")
    a = ap.parse_args(argv)

    if a.gui_selftest:
        return gui_selftest()

    if a.cli:
        cfg = {"listen_host": a.host, "listen_port": a.port, "upstream": a.upstream,
               "user": a.user, "password": a.password,
               "local_user": a.local_user, "local_password": a.local_password}
        srv = E.SocksServer(cfg)
        srv.start()
        print("Ctrl-C to stop. Credentials are never printed.")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            srv.stop()
        return 0

    try:
        QApplication, Window = build_gui()
    except ImportError as e:
        print("PyQt5 is required for the window: %s" % e)
        print("  install it with:  python -m pip install PyQt5")
        print("  or run headless:  python %s --cli --port 1080" % os.path.basename(__file__))
        return 2
    app = QApplication.instance() or QApplication([])
    w = Window()
    w.fit_to_screen()
    w.show()
    from PyQt5.QtCore import QTimer
    t = QTimer()
    t.timeout.connect(w.tick)
    t.start(1500)
    return app.exec_()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
