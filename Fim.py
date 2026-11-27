#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
FIM - File Integrity Monitoring tren Windows.

Cac module:
  1. Baseline      : quet, SHA-256, owner/ACL, luu baseline.json + HMAC
  2. Real-time     : watchdog + debounce + queue + quet du phong
  3. So sanh       : ADDED / MODIFIED / PERM_CHANGED / DELETED
  4. Canh bao      : JSON Lines (RotatingFileHandler) + Telegram (rate limit, retry)
  5. Bao cao       : report_YYYYMMDD_HHMM.html tu template Jinja2

Lenh:
  python fim.py init  [--force]   tao baseline
  python fim.py verify            chi kiem tra HMAC cua baseline
  python fim.py check             quet mot lan, so sanh, sinh bao cao
  python fim.py watch             giam sat thoi gian thuc
"""
from __future__ import annotations

import argparse
import ctypes
import fnmatch
import hashlib
import hmac
import json
import logging
import os
import queue
import socket
import sys
import threading
import time
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from datetime import datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path

try:
    import win32security as ws  # pywin32
except ImportError:  # cho phep chay thu tren he dieu hanh khac (khong co owner/ACL)
    ws = None

BASE_DIR = Path(__file__).resolve().parent

DEFAULT_CONFIG = {
    "watch_paths": [r"C:\inetpub\wwwroot", r"C:\Windows\System32\drivers\etc"],
    "exclude": ["*.log", "*.tmp", "Thumbs.db"],
    "baseline_dir": "data",
    "report_dir": "reports",
    "log_file": "fim.log",
    "scan_mode": "strict",          # "strict": luon tinh lai hash | "fast": bo qua neu size+mtime khong doi
    "scan_interval_sec": 3600,      # quet du phong dinh ky
    "debounce_sec": 0.8,            # gop su kien cua cung mot tep
    "alert_min_interval_sec": 10,   # toi da 1 tin Telegram / 10 giay
    "high_patterns": [r"*\windows\system32\*", r"*\drivers\etc\hosts"],
    "low_patterns": [r"*\temp\*"],
}

BASE_SEVERITY = {"MODIFIED": "HIGH", "DELETED": "HIGH",
                 "PERM_CHANGED": "HIGH", "ADDED": "MEDIUM"}
PERM_FIELDS = ("owner", "acl", "attrs")
HOST = socket.gethostname()


# --------------------------------------------------------------------------
# Tien ich: cau hinh, bien moi truong, khoa HMAC
# --------------------------------------------------------------------------
def load_env_file(path: Path) -> None:
    """Doc .env don gian (KEY=VALUE); khong ghi de bien moi truong da co."""
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def load_config(path: str) -> dict:
    cfg = dict(DEFAULT_CONFIG)
    p = Path(path)
    if p.is_file():
        cfg.update(json.loads(p.read_text(encoding="utf-8")))
    for k in ("baseline_dir", "report_dir", "log_file"):
        if not os.path.isabs(cfg[k]):
            cfg[k] = str(BASE_DIR / cfg[k])
    return cfg


def get_hmac_key() -> bytes:
    """Khoa lay tu bien moi truong FIM_HMAC_KEY hoac tep FIM_HMAC_KEY_FILE."""
    key = os.environ.get("FIM_HMAC_KEY")
    if key:
        return key.encode("utf-8")
    key_file = os.environ.get("FIM_HMAC_KEY_FILE")
    if key_file and os.path.isfile(key_file):
        return Path(key_file).read_bytes().strip()
    sys.exit("Loi: chua dat FIM_HMAC_KEY hoac FIM_HMAC_KEY_FILE (xem README).")


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def norm(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))


# --------------------------------------------------------------------------
# Module 1: Baseline
# --------------------------------------------------------------------------
def get_owner_acl(path: str) -> tuple[str, str]:
    if ws is None:
        return "", ""
    info = ws.OWNER_SECURITY_INFORMATION | ws.DACL_SECURITY_INFORMATION
    sd = ws.GetFileSecurity(path, info)
    owner = ws.ConvertSidToStringSid(sd.GetSecurityDescriptorOwner())
    sddl = ws.ConvertSecurityDescriptorToStringSecurityDescriptor(
        sd, ws.SDDL_REVISION_1, info)
    return owner, sddl


def sha256_file(path: str, retries: int = 3, delay: float = 0.3) -> str:
    for i in range(retries):
        try:
            h = hashlib.sha256()
            with open(path, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
            return h.hexdigest()
        except PermissionError:  # tep dang bi khoa -> thu lai
            if i == retries - 1:
                raise
            time.sleep(delay)
    raise RuntimeError("unreachable")


def is_excluded(path: str, patterns: list[str]) -> bool:
    name = os.path.basename(path).lower()
    full = os.path.normcase(path)
    return any(fnmatch.fnmatch(name, p.lower()) or
               fnmatch.fnmatch(full, os.path.normcase(p)) for p in patterns)


def in_scope(path: str, roots: list[str]) -> bool:
    p = norm(path)
    for r in roots:
        r = norm(r)
        if p == r or p.startswith(r.rstrip("\\/") + os.sep):
            return True
    return False


def walk(paths: list[str], exclude: list[str]):
    for root in paths:
        if os.path.isfile(root):
            if not is_excluded(root, exclude):
                yield root
            continue
        for d, _dirs, files in os.walk(root):
            for n in files:
                f = os.path.join(d, n)
                if not is_excluded(f, exclude) and not os.path.islink(f):
                    yield f


def build_record(path: str, ref: dict | None = None, strict: bool = True) -> dict:
    st = os.stat(path)
    owner, sddl = get_owner_acl(path)
    if (not strict and ref and ref.get("size") == st.st_size
            and ref.get("mtime") == st.st_mtime):
        digest = ref["sha256"]            # che do nhanh
    else:
        digest = sha256_file(path)
    return {"sha256": digest, "size": st.st_size, "owner": owner, "acl": sddl,
            "attrs": getattr(st, "st_file_attributes", 0), "mtime": st.st_mtime}


def scan(cfg: dict, ref: dict | None = None) -> dict:
    strict = cfg["scan_mode"] == "strict"
    ref = ref or {}
    current = {}
    for f in walk(cfg["watch_paths"], cfg["exclude"]):
        key = norm(f)
        try:
            current[key] = build_record(f, ref.get(key), strict)
        except OSError as e:
            print(f"[WARN] Khong doc duoc {f}: {type(e).__name__}", file=sys.stderr)
            if key in ref:               # coi nhu khong doi, tranh bao DELETED sai
                current[key] = ref[key]
    return current


def _paths(cfg: dict) -> tuple[Path, Path]:
    base = Path(cfg["baseline_dir"])
    return base / "baseline.json", base / "baseline.json.hmac"


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def build_baseline(cfg: dict, key: bytes) -> int:
    data = scan(cfg | {"scan_mode": "strict"})
    blob = json.dumps(data, sort_keys=True).encode("utf-8")
    sig = hmac.new(key, blob, hashlib.sha256).hexdigest()
    jp, hp = _paths(cfg)
    _atomic_write(jp, blob)
    _atomic_write(hp, sig.encode("ascii"))
    return len(data)


class BaselineError(Exception):
    """Baseline thieu hoac khong toan ven."""


def load_baseline(cfg: dict, key: bytes) -> dict:
    jp, hp = _paths(cfg)
    if not jp.is_file() or not hp.is_file():
        raise BaselineError("missing")
    blob = jp.read_bytes()
    expected = hmac.new(key, blob, hashlib.sha256).hexdigest()
    stored = hp.read_text(encoding="ascii").strip()
    if not hmac.compare_digest(expected, stored):   # chong tan cong do thoi gian
        raise BaselineError("tampered")
    return json.loads(blob)


# --------------------------------------------------------------------------
# Module 3: So sanh va phat hien
# --------------------------------------------------------------------------
@dataclass
class Alert:
    type: str
    path: str
    old: dict | None
    new: dict | None
    severity: str
    timestamp: str
    host: str = HOST


def classify(old: dict | None, new: dict | None) -> str | None:
    if old is None and new is None:
        return None
    if old is None:
        return "ADDED"
    if new is None:
        return "DELETED"
    if old["sha256"] != new["sha256"]:
        return "MODIFIED"
    if any(old.get(k) != new.get(k) for k in PERM_FIELDS):
        return "PERM_CHANGED"
    return None


def severity_of(change: str, path: str, cfg: dict) -> str:
    p = os.path.normcase(path)
    sev = BASE_SEVERITY.get(change, "MEDIUM")
    if change == "ADDED" and any(fnmatch.fnmatch(p, os.path.normcase(x))
                                 for x in cfg["low_patterns"]):
        sev = "LOW"
    if any(fnmatch.fnmatch(p, os.path.normcase(x)) for x in cfg["high_patterns"]):
        sev = "HIGH"
    return sev


def make_alert(change: str, path: str, old, new, cfg: dict) -> Alert:
    return Alert(change, path, old, new, severity_of(change, path, cfg),
                 datetime.now().strftime("%Y-%m-%d %H:%M:%S"))


def compare(old_state: dict, current: dict, cfg: dict) -> list[Alert]:
    alerts = []
    for f in sorted(set(old_state) | set(current)):
        change = classify(old_state.get(f), current.get(f))
        if change:
            alerts.append(make_alert(change, f, old_state.get(f), current.get(f), cfg))
    return alerts


# --------------------------------------------------------------------------
# Module 4: Canh bao
# --------------------------------------------------------------------------
def get_alert_logger(cfg: dict) -> logging.Logger:
    lg = logging.getLogger("fim.alerts")
    if not lg.handlers:
        lg.setLevel(logging.INFO)
        lg.propagate = False
        Path(cfg["log_file"]).parent.mkdir(parents=True, exist_ok=True)
        h = RotatingFileHandler(cfg["log_file"], maxBytes=5 * 1024 * 1024,
                                backupCount=5, encoding="utf-8")
        h.setFormatter(logging.Formatter("%(message)s"))
        lg.addHandler(h)
    return lg


def log_alert(cfg: dict, alert: Alert) -> None:
    get_alert_logger(cfg).info(json.dumps(asdict(alert), ensure_ascii=False))


def _short(rec: dict | None) -> str:
    return rec["sha256"][:8] + "..." if rec else "-"


def format_single(a: Alert) -> str:
    return (f"[{a.severity}] {a.type}\n"
            f"File : {a.path}\n"
            f"Old  : {_short(a.old)}\n"
            f"New  : {_short(a.new)}\n"
            f"Host : {a.host}\n"
            f"Time : {a.timestamp}")


def format_summary(batch: list[Alert], limit: int = 25) -> str:
    lines = [f"FIM: {len(batch)} thay doi tren {HOST}"]
    for a in batch[:limit]:
        lines.append(f"[{a.severity}] {a.type} {a.path}")
    if len(batch) > limit:
        lines.append(f"... va {len(batch) - limit} thay doi khac")
    return "\n".join(lines)


class Notifier(threading.Thread):
    """Ghi log ngay; gui Telegram o luong rieng, gioi han toc do, gop tin, thu lai."""

    MAX_BACKLOG = 500

    def __init__(self, cfg: dict):
        super().__init__(daemon=True, name="notifier")
        self.cfg = cfg
        self.q: queue.Queue = queue.Queue()
        self.stop_ev = threading.Event()
        self.token = os.environ.get("TELEGRAM_BOT_TOKEN")
        self.chat_id = os.environ.get("TELEGRAM_CHAT_ID")
        self.min_interval = cfg["alert_min_interval_sec"]

    def emit(self, alert: Alert) -> None:
        log_alert(self.cfg, alert)
        self.q.put(alert)

    def _send(self, text: str) -> bool:
        if not (self.token and self.chat_id):
            return True                      # chua cau hinh Telegram -> chi ghi log
        data = urllib.parse.urlencode({"chat_id": self.chat_id,
                                       "text": text[:4096]}).encode()
        url = f"https://api.telegram.org/bot{self.token}/sendMessage"
        try:
            with urllib.request.urlopen(urllib.request.Request(url, data=data),
                                        timeout=10) as r:
                return r.status == 200
        except Exception as e:               # khong in URL de khong lo token
            print(f"[WARN] Gui Telegram that bai: {type(e).__name__}", file=sys.stderr)
            return False

    def _drain(self, backlog: list) -> None:
        while True:
            try:
                backlog.append(self.q.get_nowait())
            except queue.Empty:
                return

    def _flush(self, backlog: list) -> bool:
        text = format_single(backlog[0]) if len(backlog) == 1 else format_summary(backlog)
        return self._send(text)

    def run(self) -> None:
        backlog: list[Alert] = []
        last_sent = 0.0
        while not self.stop_ev.is_set():
            try:
                backlog.append(self.q.get(timeout=1))
            except queue.Empty:
                pass
            if backlog and time.time() - last_sent >= self.min_interval:
                self._drain(backlog)
                if self._flush(backlog):
                    backlog = []
                else:
                    backlog = backlog[-self.MAX_BACKLOG:]   # giu lai de thu lai
                last_sent = time.time()
        self._drain(backlog)                 # lan gui cuoi khi dung
        if backlog:
            self._flush(backlog)

    def close(self) -> None:
        self.stop_ev.set()
        self.join(timeout=15)


# --------------------------------------------------------------------------
# Module 2: Giam sat thoi gian thuc
# --------------------------------------------------------------------------
class Monitor:
    def __init__(self, cfg: dict, baseline: dict, notifier: Notifier):
        self.cfg = cfg
        self.state = dict(baseline)          # trang thai dang theo doi (khong ghi de baseline)
        self.notifier = notifier
        self.lock = threading.Lock()
        self.events: queue.Queue = queue.Queue()
        self.stop_ev = threading.Event()
        self.session_alerts: list[Alert] = []

    def _emit(self, alerts: list[Alert]) -> None:
        for a in alerts:
            self.session_alerts.append(a)
            self.notifier.emit(a)

    def check_path(self, path: str) -> None:
        key = norm(path)
        strict = self.cfg["scan_mode"] == "strict"
        with self.lock:
            old = self.state.get(key)
            new = None
            if os.path.isfile(path):
                try:
                    new = build_record(path, old, strict)
                except OSError:
                    return                   # se duoc bat o dot quet du phong
            change = classify(old, new)
            if not change:
                return
            if new is None:
                self.state.pop(key, None)
            else:
                self.state[key] = new
            alert = make_alert(change, key, old, new, self.cfg)
        self._emit([alert])

    def full_scan(self) -> None:
        with self.lock:
            current = scan(self.cfg, self.state)
            alerts = compare(self.state, current, self.cfg)
            self.state = current
        self._emit(alerts)

    def _worker(self) -> None:
        pending: dict[str, float] = {}
        delay = self.cfg["debounce_sec"]
        while not self.stop_ev.is_set():
            try:
                pending[self.events.get(timeout=0.2)] = time.time()
            except queue.Empty:
                pass
            now = time.time()
            for p in [p for p, t in pending.items() if now - t >= delay]:
                del pending[p]
                try:
                    self.check_path(p)
                except Exception as e:
                    print(f"[WARN] Loi xu ly {p}: {type(e).__name__}", file=sys.stderr)

    def _periodic(self) -> None:
        self.full_scan()                     # quet khi khoi dong
        while not self.stop_ev.wait(self.cfg["scan_interval_sec"]):
            self.full_scan()

    def run(self) -> None:
        from watchdog.events import FileSystemEventHandler
        from watchdog.observers import Observer

        mon = self
        roots = self.cfg["watch_paths"]

        class Handler(FileSystemEventHandler):
            def on_any_event(self, ev):
                if ev.is_directory or ev.event_type not in (
                        "created", "modified", "deleted", "moved"):
                    return
                paths = [ev.src_path]
                if ev.event_type == "moved":
                    paths.append(ev.dest_path)
                for p in paths:
                    if in_scope(p, roots) and not is_excluded(p, mon.cfg["exclude"]):
                        mon.events.put(p)

        observer = Observer()
        for r in roots:
            if os.path.isfile(r):
                observer.schedule(Handler(), os.path.dirname(r), recursive=False)
            else:
                observer.schedule(Handler(), r, recursive=True)
        observer.start()
        threading.Thread(target=self._worker, daemon=True, name="worker").start()
        threading.Thread(target=self._periodic, daemon=True, name="periodic").start()
        print("[OK] Dang giam sat. Nhan Ctrl+C de dung va sinh bao cao.")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop_ev.set()
            observer.stop()
            observer.join()


# --------------------------------------------------------------------------
# Module 5: Bao cao
# --------------------------------------------------------------------------
def render_report(cfg: dict, alerts: list[Alert], baseline_ok: bool,
                  total_files: int, started: datetime) -> str:
    from jinja2 import Environment, FileSystemLoader, select_autoescape

    env = Environment(loader=FileSystemLoader(str(BASE_DIR)),
                      autoescape=select_autoescape(["html", "j2"]))
    tpl = env.get_template("report.html.j2")
    by_type: dict[str, int] = {}
    for a in alerts:
        by_type[a.type] = by_type.get(a.type, 0) + 1
    rows = [{
        "type": a.type, "path": a.path, "severity": a.severity, "time": a.timestamp,
        "old_hash": a.old["sha256"] if a.old else "-",
        "new_hash": a.new["sha256"] if a.new else "-",
        "old_acl": a.old["acl"] if a.old else "-",
        "new_acl": a.new["acl"] if a.new else "-",
    } for a in alerts]
    finished = datetime.now()
    html = tpl.render(host=HOST, started=started.strftime("%Y-%m-%d %H:%M:%S"),
                      finished=finished.strftime("%Y-%m-%d %H:%M:%S"),
                      watch_paths=cfg["watch_paths"], total_files=total_files,
                      total_changes=len(alerts), by_type=by_type, rows=rows,
                      baseline_ok=baseline_ok)
    out_dir = Path(cfg["report_dir"])
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"report_{finished.strftime('%Y%m%d_%H%M')}.html"
    out.write_text(html, encoding="utf-8")
    return str(out)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def tamper_alert(cfg: dict) -> Alert:
    return Alert("BASELINE_TAMPERED", str(_paths(cfg)[0]), None, None, "CRITICAL",
                 datetime.now().strftime("%Y-%m-%d %H:%M:%S"))


def cmd_init(cfg: dict, args) -> int:
    jp, _ = _paths(cfg)
    if jp.exists() and not args.force:
        print("Baseline da ton tai. Dung --force de tao lai.")
        return 1
    n = build_baseline(cfg, get_hmac_key())
    print(f"[OK] Da tao baseline ({n} tep) va tep HMAC.")
    return 0


def cmd_verify(cfg: dict, args) -> int:
    try:
        b = load_baseline(cfg, get_hmac_key())
    except BaselineError as e:
        msg = "chua co baseline" if str(e) == "missing" else "HMAC KHONG KHOP"
        print(f"[CRITICAL] {msg}")
        return 2
    print(f"[OK]       Baseline HMAC hop le ({len(b)} tep)")
    return 0


def cmd_check(cfg: dict, args) -> int:
    started = datetime.now()
    try:
        baseline = load_baseline(cfg, get_hmac_key())
    except BaselineError as e:
        if str(e) == "missing":
            print("Chua co baseline. Chay: python fim.py init")
            return 2
        log_alert(cfg, tamper_alert(cfg))
        print("[CRITICAL] Baseline bi can thiep (HMAC khong khop). Dung so sanh.")
        print("Bao cao:", render_report(cfg, [], False, 0, started))
        return 2
    print(f"[OK]       Baseline HMAC hop le ({len(baseline)} tep)")
    current = scan(cfg, baseline)
    alerts = compare(baseline, current, cfg)
    for a in alerts:
        log_alert(cfg, a)
        print(f"[{a.severity}]".ljust(11), a.type.ljust(13), a.path)
    report = render_report(cfg, alerts, True, len(current), started)
    print(f"Tong: {len(alerts)} thay doi. Bao cao: {os.path.relpath(report)}")
    return 1 if alerts else 0


def cmd_watch(cfg: dict, args) -> int:
    started = datetime.now()
    notifier = Notifier(cfg)
    notifier.start()
    try:
        baseline = load_baseline(cfg, get_hmac_key())
    except BaselineError as e:
        if str(e) == "missing":
            print("Chua co baseline. Chay: python fim.py init")
            notifier.close()
            return 2
        notifier.emit(tamper_alert(cfg))
        print("[CRITICAL] Baseline bi can thiep (HMAC khong khop). Dung.")
        notifier.close()
        print("Bao cao:", render_report(cfg, [], False, 0, started))
        return 2
    print(f"[OK] Baseline HMAC hop le ({len(baseline)} tep)")
    mon = Monitor(cfg, baseline, notifier)
    mon.run()
    notifier.close()
    report = render_report(cfg, mon.session_alerts, True, len(mon.state), started)
    print(f"Tong: {len(mon.session_alerts)} thay doi. Bao cao: {os.path.relpath(report)}")
    return 0


def main() -> int:
    load_env_file(BASE_DIR / ".env")
    ap = argparse.ArgumentParser(description="File Integrity Monitoring cho Windows")
    ap.add_argument("-c", "--config", default=str(BASE_DIR / "config.json"))
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_init = sub.add_parser("init", help="tao baseline")
    p_init.add_argument("--force", action="store_true")
    sub.add_parser("verify", help="kiem tra HMAC baseline")
    sub.add_parser("check", help="quet mot lan va bao cao")
    sub.add_parser("watch", help="giam sat thoi gian thuc")
    args = ap.parse_args()

    if os.name == "nt" and not is_admin():
        print("[WARN] Nen chay bang quyen Administrator de doc duoc ACL tep he thong.",
              file=sys.stderr)
    cfg = load_config(args.config)
    return {"init": cmd_init, "verify": cmd_verify,
            "check": cmd_check, "watch": cmd_watch}[args.cmd](cfg, args)


if __name__ == "__main__":
    sys.exit(main())