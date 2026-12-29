#!/usr/bin/env python3
"""
Lumora — Full-Stack Backend Server (Zero External Dependencies)
Uses Python 3 standard library: http.server, sqlite3, hashlib, hmac, secrets.

Run:
    python server.py
Environment variables:
    HOST                  Bind address (default: 0.0.0.0)
    PORT                  Port number (default: 8000)
    LUMORA_DB_PATH        SQLite database path (default: ./data/lumora.db)
    LUMORA_SECURE_COOKIE  Force Secure flag on cookies (auto when HTTPS)
    ALLOW_ORIGINS         Optional comma-separated allowed CORS origins
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import mimetypes
import os
import re
import secrets
import signal
import sqlite3
import sys
import threading
import time
from collections import defaultdict, deque
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

# ============================================================
# Configuration
# ============================================================
APP_VERSION = "2.0.0"
BASE_DIR = Path(__file__).resolve().parent
PUBLIC_DIR = (BASE_DIR / "public").resolve()
DATA_DIR = Path(os.environ.get("LUMORA_DATA_DIR", BASE_DIR / "data")).resolve()
DB_PATH = Path(os.environ.get("LUMORA_DB_PATH", DATA_DIR / "lumora.db")).resolve()
HOST = os.environ.get("HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", "8000"))
FORCE_SECURE_COOKIE = os.environ.get("LUMORA_SECURE_COOKIE", "").lower() in ("1", "true", "yes")
ALLOW_ORIGINS = {o.strip() for o in os.environ.get("ALLOW_ORIGINS", "").split(",") if o.strip()}

COOKIE_NAME = "lumora_session"
SESSION_TTL_SEC = 7 * 24 * 3600
SESSION_REMEMBER_TTL_SEC = 30 * 24 * 3600
MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MB
START_TIME = time.time()

# Exact defaults preserved from original Lumora app
DEFAULT_SUBJECTS = [
    {"id": "sb1", "name": "Mathematics", "color": "#6366F1"},
    {"id": "sb2", "name": "Physics", "color": "#3B82F6"},
    {"id": "sb3", "name": "Chemistry", "color": "#A855F7"},
    {"id": "sb4", "name": "Programming", "color": "#06B6D4"},
    {"id": "sb5", "name": "English", "color": "#8B5CF6"},
    {"id": "sb6", "name": "Revision", "color": "#14B8A6"},
]

DEFAULT_SETTINGS = {
    "focusMin": 25,
    "shortMin": 5,
    "longMin": 15,
    "sessions": 4,
    "deepMin": 50,
    "countMin": 90,
    "theme": "system",
    "animations": True,
    "gradientIntensity": "full",
    "ambient": "none",
    "ambientVol": 0.45,
    "audioMuted": False,
    "completionSound": True,
    "haptics": True,
    "autoBreak": True,
    "autoFocus": False,
    "keepAwake": True,
    "notifyFocus": True,
    "notifyBreak": True,
    "dailyGoalMin": 180,
}

DEFAULT_DRAFT = {
    "subjectId": "sb1",
    "taskId": None,
    "mode": "pomodoro",
    "minutes": 25,
    "sessions": 4,
}

VALID_THEMES = {"system", "dark", "light"}
VALID_INTENSITIES = {"full", "soft", "subtle"}
VALID_AMBIENTS = {"none", "rain", "brown", "wind", "tone"}
VALID_MODES = {"pomodoro", "deep", "countdown", "stopwatch"}
HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")

mimetypes.add_type("application/manifest+json", ".webmanifest")
mimetypes.add_type("application/json", ".json")
mimetypes.add_type("image/svg+xml", ".svg")
mimetypes.add_type("application/javascript", ".js")


# ============================================================
# Utility & Security Helpers
# ============================================================
def now_ms() -> int:
    return int(time.time() * 1000)


def uid(prefix: str = "") -> str:
    token = secrets.token_hex(6)
    return f"{prefix}{token}" if prefix else token


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def hash_password(password: str, salt_hex: str | None = None) -> tuple[str, str]:
    if salt_hex is None:
        salt_hex = secrets.token_hex(16)
    salt = bytes.fromhex(salt_hex)
    if hasattr(hashlib, "scrypt"):
        dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
        return "scrypt$" + dk.hex(), salt_hex
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 310_000, dklen=32)
    return "pbkdf2$" + dk.hex(), salt_hex


def verify_password(password: str, stored_hash: str, salt_hex: str) -> bool:
    try:
        salt = bytes.fromhex(salt_hex)
        if stored_hash.startswith("scrypt$") and hasattr(hashlib, "scrypt"):
            expected = stored_hash.split("$", 1)[1]
            dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
            return hmac.compare_digest(dk.hex(), expected)
        if stored_hash.startswith("pbkdf2$"):
            expected = stored_hash.split("$", 1)[1]
            dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 310_000, dklen=32)
            return hmac.compare_digest(dk.hex(), expected)
        return False
    except Exception:
        return False


def generate_recovery_key() -> str:
    # Human-friendly format: XXXX-XXXX-XXXX-XXXX
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    groups = ["".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(4)]
    return "-".join(groups)


def normalize_recovery_key(key: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "", str(key or "")).upper()


def clamp_int(val: Any, lo: int, hi: int, default: int) -> int:
    try:
        n = int(round(float(val)))
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, n))


def clamp_float(val: Any, lo: float, hi: float, default: float) -> float:
    try:
        n = float(val)
    except (TypeError, ValueError):
        return default
    if n != n:  # NaN
        return default
    return max(lo, min(hi, n))


def clean_str(val: Any, max_len: int, default: str = "") -> str:
    if val is None:
        return default
    s = str(val).strip()
    return s[:max_len]


def sanitize_settings(raw: dict[str, Any] | None, base: dict[str, Any] | None = None) -> dict[str, Any]:
    out = dict(DEFAULT_SETTINGS if base is None else base)
    if not isinstance(raw, dict):
        return out
    int_rules = {
        "focusMin": (1, 180),
        "shortMin": (1, 60),
        "longMin": (1, 90),
        "sessions": (1, 12),
        "deepMin": (5, 240),
        "countMin": (1, 360),
        "dailyGoalMin": (10, 960),
    }
    for key, (lo, hi) in int_rules.items():
        if key in raw:
            out[key] = clamp_int(raw[key], lo, hi, out[key])
    if "ambientVol" in raw:
        out["ambientVol"] = round(clamp_float(raw["ambientVol"], 0.0, 1.0, out["ambientVol"]), 3)
    if "theme" in raw and raw["theme"] in VALID_THEMES:
        out["theme"] = raw["theme"]
    if "gradientIntensity" in raw and raw["gradientIntensity"] in VALID_INTENSITIES:
        out["gradientIntensity"] = raw["gradientIntensity"]
    if "ambient" in raw and raw["ambient"] in VALID_AMBIENTS:
        out["ambient"] = raw["ambient"]
    bool_keys = (
        "animations", "audioMuted", "completionSound", "haptics",
        "autoBreak", "autoFocus", "keepAwake", "notifyFocus", "notifyBreak",
    )
    for key in bool_keys:
        if key in raw:
            out[key] = bool(raw[key])
    return out


def sanitize_draft(raw: dict[str, Any] | None, base: dict[str, Any] | None = None) -> dict[str, Any]:
    out = dict(DEFAULT_DRAFT if base is None else base)
    if not isinstance(raw, dict):
        return out
    if "subjectId" in raw:
        sid = clean_str(raw["subjectId"], 64)
        out["subjectId"] = sid if ID_RE.match(sid) else out["subjectId"]
    if "taskId" in raw:
        tid = raw["taskId"]
        if tid in (None, ""):
            out["taskId"] = None
        else:
            tids = clean_str(tid, 64)
            out["taskId"] = tids if ID_RE.match(tids) else None
    if "mode" in raw and raw["mode"] in VALID_MODES:
        out["mode"] = raw["mode"]
    if "minutes" in raw:
        out["minutes"] = clamp_int(raw["minutes"], 1, 360, out["minutes"])
    if "sessions" in raw:
        out["sessions"] = clamp_int(raw["sessions"], 1, 12, out["sessions"])
    return out


def sanitize_subject(raw: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    name = clean_str(raw.get("name"), 40)
    if not name:
        return None
    sid = clean_str(raw.get("id"), 64)
    if not sid or not ID_RE.match(sid):
        sid = uid("sb_")
    color = clean_str(raw.get("color"), 7, "#6366F1")
    if not HEX_COLOR_RE.match(color):
        color = "#6366F1"
    return {"id": sid, "name": name, "color": color}


def sanitize_task(raw: dict[str, Any], default_subject_id: str) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    title = clean_str(raw.get("title"), 160)
    if not title:
        return None
    tid = clean_str(raw.get("id"), 64)
    if not tid or not ID_RE.match(tid):
        tid = uid("tk_")
    sid = clean_str(raw.get("subjectId"), 64, default_subject_id)
    if not ID_RE.match(sid):
        sid = default_subject_id
    est = clamp_int(raw.get("estSessions", 1), 1, 20, 1)
    done = bool(raw.get("done", False))
    created_at = clamp_int(raw.get("createdAt"), 0, 9_999_999_999_999, now_ms())
    completed_at = None
    if done:
        completed_at = clamp_int(raw.get("completedAt"), 0, 9_999_999_999_999, now_ms())
    elif raw.get("completedAt"):
        completed_at = clamp_int(raw.get("completedAt"), 0, 9_999_999_999_999, now_ms())
    return {
        "id": tid,
        "title": title,
        "subjectId": sid,
        "estSessions": est,
        "done": done,
        "createdAt": created_at,
        "completedAt": completed_at,
    }


def sanitize_session(raw: dict[str, Any], default_subject_id: str) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    sid = clean_str(raw.get("id"), 64)
    if not sid or not ID_RE.match(sid):
        sid = uid("ss_")
    subject_id = clean_str(raw.get("subjectId"), 64, default_subject_id)
    if not ID_RE.match(subject_id):
        subject_id = default_subject_id
    task_id = raw.get("taskId")
    if task_id in (None, ""):
        task_id = None
    else:
        t = clean_str(task_id, 64)
        task_id = t if ID_RE.match(t) else None
    mode = clean_str(raw.get("mode"), 20, "pomodoro")
    if mode not in VALID_MODES:
        mode = "pomodoro"
    actual_ms = clamp_int(raw.get("actualMs"), 1000, 24 * 3600 * 1000, 0)
    if actual_ms <= 0:
        return None
    planned_ms = clamp_int(raw.get("plannedMs"), 0, 24 * 3600 * 1000, actual_ms)
    completed_at = clamp_int(raw.get("completedAt"), 0, 9_999_999_999_999, now_ms())
    started_at = clamp_int(raw.get("startedAt"), 0, 9_999_999_999_999, max(0, completed_at - actual_ms))
    return {
        "id": sid,
        "subjectId": subject_id,
        "taskId": task_id,
        "mode": mode,
        "plannedMs": planned_ms,
        "actualMs": actual_ms,
        "startedAt": started_at,
        "completedAt": completed_at,
    }


def day_key(ts_ms: int) -> str:
    d = dt.datetime.fromtimestamp(ts_ms / 1000.0)
    return d.strftime("%Y-%m-%d")


def start_of_day_ms(d: dt.datetime | None = None) -> int:
    if d is None:
        d = dt.datetime.now()
    midnight = dt.datetime(d.year, d.month, d.day, 0, 0, 0)
    return int(midnight.timestamp() * 1000)


# ============================================================
# Simple In-Memory Rate Limiter (Auth Protection)
# ============================================================
class RateLimiter:
    def __init__(self, max_hits: int = 25, window_sec: int = 300):
        self.max_hits = max_hits
        self.window_sec = window_sec
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now_t = time.time()
        with self._lock:
            q = self._hits[key]
            cutoff = now_t - self.window_sec
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self.max_hits:
                return False
            q.append(now_t)
            return True


AUTH_LIMITER = RateLimiter(max_hits=25, window_sec=300)


# ============================================================
# SQLite Database Layer
# ============================================================
class Database:
    def __init__(self, path: Path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.init_schema()

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=15, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        return conn

    def init_schema(self) -> None:
        with self._lock:
            conn = self.connect()
            try:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS users (
                        id TEXT PRIMARY KEY,
                        name TEXT NOT NULL,
                        email TEXT NOT NULL UNIQUE,
                        password_hash TEXT NOT NULL,
                        password_salt TEXT NOT NULL,
                        recovery_hash TEXT,
                        created_at INTEGER NOT NULL,
                        updated_at INTEGER NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS auth_sessions (
                        token_hash TEXT PRIMARY KEY,
                        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                        user_agent TEXT NOT NULL DEFAULT '',
                        created_at INTEGER NOT NULL,
                        last_seen_at INTEGER NOT NULL,
                        expires_at INTEGER NOT NULL,
                        remember INTEGER NOT NULL DEFAULT 0
                    );
                    CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions(user_id);
                    CREATE INDEX IF NOT EXISTS idx_auth_sessions_exp ON auth_sessions(expires_at);

                    CREATE TABLE IF NOT EXISTS user_state (
                        user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                        onboarded INTEGER NOT NULL DEFAULT 0,
                        settings_json TEXT NOT NULL,
                        draft_json TEXT NOT NULL,
                        updated_at INTEGER NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS subjects (
                        id TEXT NOT NULL,
                        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                        name TEXT NOT NULL,
                        color TEXT NOT NULL,
                        sort_order INTEGER NOT NULL DEFAULT 0,
                        created_at INTEGER NOT NULL,
                        PRIMARY KEY (user_id, id)
                    );

                    CREATE TABLE IF NOT EXISTS tasks (
                        id TEXT NOT NULL,
                        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                        title TEXT NOT NULL,
                        subject_id TEXT NOT NULL,
                        est_sessions INTEGER NOT NULL DEFAULT 1,
                        done INTEGER NOT NULL DEFAULT 0,
                        created_at INTEGER NOT NULL,
                        completed_at INTEGER,
                        PRIMARY KEY (user_id, id)
                    );
                    CREATE INDEX IF NOT EXISTS idx_tasks_user ON tasks(user_id, created_at DESC);

                    CREATE TABLE IF NOT EXISTS study_sessions (
                        id TEXT NOT NULL,
                        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                        subject_id TEXT NOT NULL,
                        task_id TEXT,
                        mode TEXT NOT NULL,
                        planned_ms INTEGER NOT NULL,
                        actual_ms INTEGER NOT NULL,
                        started_at INTEGER,
                        completed_at INTEGER NOT NULL,
                        PRIMARY KEY (user_id, id)
                    );
                    CREATE INDEX IF NOT EXISTS idx_study_sessions_user ON study_sessions(user_id, completed_at DESC);
                    """
                )
                # Clean expired auth sessions on boot
                conn.execute("DELETE FROM auth_sessions WHERE expires_at < ?", (now_ms(),))
                conn.commit()
            finally:
                conn.close()

    def seed_user_defaults(self, conn: sqlite3.Connection, user_id: str, local_data: dict[str, Any] | None = None) -> None:
        ts = now_ms()
        onboarded = 0
        settings = dict(DEFAULT_SETTINGS)
        draft = dict(DEFAULT_DRAFT)
        subjects = list(DEFAULT_SUBJECTS)
        tasks: list[dict[str, Any]] = []
        sessions: list[dict[str, Any]] = []

        if isinstance(local_data, dict):
            onboarded = 1 if local_data.get("onboarded") else 0
            settings = sanitize_settings(local_data.get("settings"), DEFAULT_SETTINGS)
            draft = sanitize_draft(local_data.get("draft"), DEFAULT_DRAFT)
            raw_subs = local_data.get("subjects")
            if isinstance(raw_subs, list) and len(raw_subs) > 0:
                cleaned = []
                seen = set()
                for s in raw_subs[:50]:
                    cs = sanitize_subject(s)
                    if cs and cs["id"] not in seen:
                        seen.add(cs["id"])
                        cleaned.append(cs)
                if cleaned:
                    subjects = cleaned
            default_sid = subjects[0]["id"]
            raw_tasks = local_data.get("tasks")
            if isinstance(raw_tasks, list):
                seen_t = set()
                for t in raw_tasks[:1000]:
                    ct = sanitize_task(t, default_sid)
                    if ct and ct["id"] not in seen_t:
                        seen_t.add(ct["id"])
                        tasks.append(ct)
            raw_sess = local_data.get("sessions")
            if isinstance(raw_sess, list):
                seen_s = set()
                for ss in raw_sess[:5000]:
                    cs = sanitize_session(ss, default_sid)
                    if cs and cs["id"] not in seen_s:
                        seen_s.add(cs["id"])
                        sessions.append(cs)

        conn.execute(
            """
            INSERT INTO user_state (user_id, onboarded, settings_json, draft_json, updated_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (user_id, onboarded, json.dumps(settings), json.dumps(draft), ts),
        )
        for idx, sub in enumerate(subjects):
            conn.execute(
                """
                INSERT OR REPLACE INTO subjects (id, user_id, name, color, sort_order, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (sub["id"], user_id, sub["name"], sub["color"], idx, ts),
            )
        for t in tasks:
            conn.execute(
                """
                INSERT OR REPLACE INTO tasks (id, user_id, title, subject_id, est_sessions, done, created_at, completed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (t["id"], user_id, t["title"], t["subjectId"], t["estSessions"], 1 if t["done"] else 0, t["createdAt"], t["completedAt"]),
            )
        for ss in sessions:
            conn.execute(
                """
                INSERT OR REPLACE INTO study_sessions (id, user_id, subject_id, task_id, mode, planned_ms, actual_ms, started_at, completed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (ss["id"], user_id, ss["subjectId"], ss["taskId"], ss["mode"], ss["plannedMs"], ss["actualMs"], ss["startedAt"], ss["completedAt"]),
            )

    def get_user_state(self, conn: sqlite3.Connection, user_id: str) -> dict[str, Any]:
        st = conn.execute(
            "SELECT onboarded, settings_json, draft_json, updated_at FROM user_state WHERE user_id = ?",
            (user_id,),
        ).fetchone()
        if st is None:
            self.seed_user_defaults(conn, user_id)
            conn.commit()
            st = conn.execute(
                "SELECT onboarded, settings_json, draft_json, updated_at FROM user_state WHERE user_id = ?",
                (user_id,),
            ).fetchone()

        subs = [
            {"id": r["id"], "name": r["name"], "color": r["color"]}
            for r in conn.execute(
                "SELECT id, name, color FROM subjects WHERE user_id = ? ORDER BY sort_order ASC, created_at ASC",
                (user_id,),
            ).fetchall()
        ]
        if not subs:
            ts = now_ms()
            for idx, sub in enumerate(DEFAULT_SUBJECTS):
                conn.execute(
                    "INSERT INTO subjects (id, user_id, name, color, sort_order, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (sub["id"], user_id, sub["name"], sub["color"], idx, ts),
                )
            conn.commit()
            subs = list(DEFAULT_SUBJECTS)

        tasks = [
            {
                "id": r["id"],
                "title": r["title"],
                "subjectId": r["subject_id"],
                "estSessions": r["est_sessions"],
                "done": bool(r["done"]),
                "createdAt": r["created_at"],
                "completedAt": r["completed_at"],
            }
            for r in conn.execute(
                "SELECT id, title, subject_id, est_sessions, done, created_at, completed_at FROM tasks WHERE user_id = ? ORDER BY created_at DESC",
                (user_id,),
            ).fetchall()
        ]

        sessions = [
            {
                "id": r["id"],
                "subjectId": r["subject_id"],
                "taskId": r["task_id"],
                "mode": r["mode"],
                "plannedMs": r["planned_ms"],
                "actualMs": r["actual_ms"],
                "startedAt": r["started_at"],
                "completedAt": r["completed_at"],
            }
            for r in conn.execute(
                "SELECT id, subject_id, task_id, mode, planned_ms, actual_ms, started_at, completed_at FROM study_sessions WHERE user_id = ? ORDER BY completed_at DESC",
                (user_id,),
            ).fetchall()
        ]

        try:
            settings = sanitize_settings(json.loads(st["settings_json"]))
        except Exception:
            settings = dict(DEFAULT_SETTINGS)
        try:
            draft = sanitize_draft(json.loads(st["draft_json"]))
        except Exception:
            draft = dict(DEFAULT_DRAFT)

        valid_sub_ids = {s["id"] for s in subs}
        if draft["subjectId"] not in valid_sub_ids:
            draft["subjectId"] = subs[0]["id"]

        return {
            "onboarded": bool(st["onboarded"]),
            "subjects": subs,
            "tasks": tasks,
            "sessions": sessions,
            "settings": settings,
            "draft": draft,
            "updatedAt": st["updated_at"],
            "serverTime": now_ms(),
        }

    def touch_state(self, conn: sqlite3.Connection, user_id: str) -> int:
        ts = now_ms()
        conn.execute("UPDATE user_state SET updated_at = ? WHERE user_id = ?", (ts, user_id))
        return ts

    def compute_stats(self, conn: sqlite3.Connection, user_id: str) -> dict[str, Any]:
        rows = conn.execute(
            "SELECT subject_id, actual_ms, completed_at FROM study_sessions WHERE user_id = ?",
            (user_id,),
        ).fetchall()
        today_start = start_of_day_ms()
        tomorrow_start = today_start + 86400_000
        week_start = today_start - 6 * 86400_000
        now_dt = dt.datetime.now()
        month_start = int(dt.datetime(now_dt.year, now_dt.month, 1).timestamp() * 1000)

        today_ms = 0
        week_ms = 0
        month_ms = 0
        total_ms = 0
        by_sub: dict[str, int] = defaultdict(int)
        by_day: dict[str, int] = defaultdict(int)
        days_present: set[str] = set()

        for r in rows:
            ms = int(r["actual_ms"])
            ts = int(r["completed_at"])
            total_ms += ms
            dk = day_key(ts)
            days_present.add(dk)
            by_day[dk] += ms
            by_sub[r["subject_id"]] += ms
            if today_start <= ts < tomorrow_start:
                today_ms += ms
            if week_start <= ts < tomorrow_start:
                week_ms += ms
            if month_start <= ts < tomorrow_start:
                month_ms += ms

        # Streaks
        sorted_days = sorted(days_present)
        longest = 0
        run = 0
        prev_date: dt.date | None = None
        for dk in sorted_days:
            cur_date = dt.date.fromisoformat(dk)
            if prev_date and (cur_date - prev_date).days == 1:
                run += 1
            else:
                run = 1
            prev_date = cur_date
            if run > longest:
                longest = run

        cur_streak = 0
        cursor = dt.date.today()
        if cursor.isoformat() not in days_present:
            cursor -= dt.timedelta(days=1)
        while cursor.isoformat() in days_present:
            cur_streak += 1
            cursor -= dt.timedelta(days=1)
        longest = max(longest, cur_streak)

        week = []
        for i in range(6, -1, -1):
            d = dt.date.today() - dt.timedelta(days=i)
            dk = d.isoformat()
            week.append({"date": dk, "label": d.strftime("%a"), "ms": by_day.get(dk, 0), "today": i == 0})

        return {
            "todayMs": today_ms,
            "weekMs": week_ms,
            "monthMs": month_ms,
            "totalMs": total_ms,
            "totalSessions": len(rows),
            "currentStreak": cur_streak,
            "longestStreak": longest,
            "bySubject": dict(by_sub),
            "week": week,
        }


DB = Database(DB_PATH)


# ============================================================
# HTTP Request Handler
# ============================================================
class LumoraHandler(BaseHTTPRequestHandler):
    server_version = f"Lumora/{APP_VERSION}"

    def log_message(self, format: str, *args: Any) -> None:
        ts = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        sys.stderr.write(f"[{ts}] {self.client_address[0]} {format % args}\n")

    # ---------- helpers ----------
    def client_ip(self) -> str:
        fwd = self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        return fwd or self.client_address[0]

    def is_https(self) -> bool:
        if FORCE_SECURE_COOKIE:
            return True
        proto = self.headers.get("X-Forwarded-Proto", "").lower()
        return proto == "https"

    def set_security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Permissions-Policy", "geolocation=(), camera=(), microphone=()")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com data:; "
            "img-src 'self' data: blob:; "
            "connect-src 'self'; "
            "manifest-src 'self'; "
            "worker-src 'self'; "
            "frame-ancestors 'none';",
        )
        origin = self.headers.get("Origin")
        if origin and origin in ALLOW_ORIGINS:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
            self.send_header("Vary", "Origin")

    def send_json(self, payload: Any, status: int = 200, extra_headers: list[tuple[str, str]] | None = None) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.set_security_headers()
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def send_error_json(self, status: int, message: str, code: str = "error") -> None:
        self.send_json({"error": message, "code": code}, status=status)

    def read_json(self) -> dict[str, Any] | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_error_json(400, "Invalid Content-Length header.", "bad_request")
            return None
        if length < 0 or length > MAX_BODY_BYTES:
            self.send_error_json(413, "Request payload too large.", "payload_too_large")
            return None
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception:
            self.send_error_json(400, "Invalid JSON body.", "invalid_json")
            return None
        if not isinstance(data, dict):
            self.send_error_json(400, "JSON body must be an object.", "invalid_json")
            return None
        return data

    def build_session_cookie(self, raw_token: str, max_age: int) -> tuple[str, str]:
        parts = [
            f"{COOKIE_NAME}={raw_token}",
            "Path=/",
            f"Max-Age={max_age}",
            "HttpOnly",
            "SameSite=Lax",
        ]
        if self.is_https():
            parts.append("Secure")
        return ("Set-Cookie", "; ".join(parts))

    def build_clear_cookie(self) -> tuple[str, str]:
        parts = [
            f"{COOKIE_NAME}=",
            "Path=/",
            "Max-Age=0",
            "HttpOnly",
            "SameSite=Lax",
        ]
        if self.is_https():
            parts.append("Secure")
        return ("Set-Cookie", "; ".join(parts))

    def extract_token(self) -> str | None:
        auth = self.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            tok = auth[7:].strip()
            if tok:
                return tok
        cookie_header = self.headers.get("Cookie", "")
        if cookie_header:
            c = SimpleCookie()
            try:
                c.load(cookie_header)
                if COOKIE_NAME in c and c[COOKIE_NAME].value:
                    return c[COOKIE_NAME].value
            except Exception:
                pass
        return None

    def get_current_auth(self, conn: sqlite3.Connection) -> tuple[sqlite3.Row, str] | None:
        raw_token = self.extract_token()
        if not raw_token:
            return None
        token_hash = sha256_hex(raw_token)
        ts = now_ms()
        row = conn.execute(
            """
            SELECT u.id, u.name, u.email, u.created_at, u.updated_at, u.password_hash, u.password_salt,
                   s.token_hash, s.expires_at
            FROM auth_sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = ? AND s.expires_at > ?
            """,
            (token_hash, ts),
        ).fetchone()
        if not row:
            return None
        conn.execute("UPDATE auth_sessions SET last_seen_at = ? WHERE token_hash = ?", (ts, token_hash))
        conn.commit()
        return row, token_hash

    def require_auth(self, conn: sqlite3.Connection) -> tuple[sqlite3.Row, str] | None:
        auth = self.get_current_auth(conn)
        if not auth:
            self.send_error_json(401, "Please sign in to continue.", "unauthorized")
            return None
        return auth

    def create_auth_session(self, conn: sqlite3.Connection, user_id: str, remember: bool) -> tuple[str, int]:
        raw_token = secrets.token_urlsafe(32)
        token_hash = sha256_hex(raw_token)
        ttl_sec = SESSION_REMEMBER_TTL_SEC if remember else SESSION_TTL_SEC
        ts = now_ms()
        exp = ts + ttl_sec * 1000
        ua = clean_str(self.headers.get("User-Agent", ""), 200)
        conn.execute(
            """
            INSERT INTO auth_sessions (token_hash, user_id, user_agent, created_at, last_seen_at, expires_at, remember)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (token_hash, user_id, ua, ts, ts, exp, 1 if remember else 0),
        )
        # Keep DB tidy
        conn.execute("DELETE FROM auth_sessions WHERE expires_at < ?", (ts,))
        return raw_token, ttl_sec

    def user_payload(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "name": row["name"],
            "email": row["email"],
            "createdAt": row["created_at"],
            "updatedAt": row["updated_at"],
        }

    # ---------- HTTP verbs ----------
    def do_OPTIONS(self) -> None:
        self.send_response(HTTPStatus.NO_CONTENT)
        self.set_security_headers()
        self.end_headers()

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        query = parse_qs(parsed.query)
        if path.startswith("/api/"):
            self.route_api("GET", path, query)
        else:
            self.serve_static(path)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        if path.startswith("/api/"):
            self.route_api("POST", path, parse_qs(parsed.query))
        else:
            self.send_error_json(404, "Not found.", "not_found")

    def do_PUT(self) -> None:
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        if path.startswith("/api/"):
            self.route_api("PUT", path, parse_qs(parsed.query))
        else:
            self.send_error_json(404, "Not found.", "not_found")

    def do_PATCH(self) -> None:
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        if path.startswith("/api/"):
            self.route_api("PATCH", path, parse_qs(parsed.query))
        else:
            self.send_error_json(404, "Not found.", "not_found")

    def do_DELETE(self) -> None:
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        if path.startswith("/api/"):
            self.route_api("DELETE", path, parse_qs(parsed.query))
        else:
            self.send_error_json(404, "Not found.", "not_found")

    # ---------- Static File Server ----------
    def serve_static(self, req_path: str) -> None:
        if req_path in ("/", "/index.html", "/app"):
            file_path = PUBLIC_DIR / "index.html"
        elif req_path in ("/login", "/signin", "/signup", "/register", "/login.html"):
            file_path = PUBLIC_DIR / "login.html"
        else:
            rel = req_path.lstrip("/")
            file_path = (PUBLIC_DIR / rel).resolve()
            if not str(file_path).startswith(str(PUBLIC_DIR) + os.sep) and file_path != PUBLIC_DIR:
                self.send_error_json(403, "Forbidden.", "forbidden")
                return
            if not file_path.is_file():
                # SPA fallback for clean browser paths
                if "." not in Path(rel).name:
                    file_path = PUBLIC_DIR / "index.html"
                else:
                    self.send_error(HTTPStatus.NOT_FOUND, "File not found")
                    return

        if not file_path.is_file():
            self.send_error(HTTPStatus.NOT_FOUND, "File not found")
            return

        data = file_path.read_bytes()
        ctype, _ = mimetypes.guess_type(str(file_path))
        if not ctype:
            ctype = "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript", "application/json", "image/svg+xml"):
            ctype = f"{ctype}; charset=utf-8"

        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        if file_path.suffix in (".html", ".js") and file_path.name in ("index.html", "login.html", "sw.js"):
            self.send_header("Cache-Control", "no-cache")
        else:
            self.send_header("Cache-Control", "public, max-age=86400")
        self.set_security_headers()
        self.end_headers()
        self.wfile.write(data)

    # ---------- API Router ----------
    def route_api(self, method: str, path: str, query: dict[str, list[str]]) -> None:
        try:
            # Public health endpoint
            if method == "GET" and path == "/api/health":
                self.send_json({
                    "ok": True,
                    "app": "Lumora",
                    "version": APP_VERSION,
                    "db": "sqlite",
                    "uptimeSec": int(time.time() - START_TIME),
                    "serverTime": now_ms(),
                })
                return

            # Same-origin check for state-mutating cookie requests
            if method in ("POST", "PUT", "PATCH", "DELETE"):
                origin = self.headers.get("Origin")
                host = self.headers.get("Host", "")
                if origin and ALLOW_ORIGINS and origin not in ALLOW_ORIGINS:
                    self.send_error_json(403, "Origin not allowed.", "forbidden_origin")
                    return
                if origin and not ALLOW_ORIGINS:
                    orig_host = urlparse(origin).netloc
                    if orig_host and host and orig_host.lower() != host.lower():
                        self.send_error_json(403, "Cross-origin request blocked.", "csrf_blocked")
                        return

            with DB._lock:
                conn = DB.connect()
                try:
                    # ---- Auth Endpoints ----
                    if method == "POST" and path == "/api/auth/register":
                        self.handle_register(conn)
                        return
                    if method == "POST" and path == "/api/auth/login":
                        self.handle_login(conn)
                        return
                    if method == "POST" and path == "/api/auth/reset-password":
                        self.handle_reset_password(conn)
                        return
                    if method == "POST" and path == "/api/auth/logout":
                        self.handle_logout(conn)
                        return
                    if method == "GET" and path == "/api/auth/me":
                        auth = self.get_current_auth(conn)
                        if not auth:
                            self.send_json({"authenticated": False, "user": None})
                            return
                        user, _ = auth
                        count = conn.execute(
                            "SELECT COUNT(*) AS c FROM auth_sessions WHERE user_id = ? AND expires_at > ?",
                            (user["id"], now_ms()),
                        ).fetchone()["c"]
                        self.send_json({
                            "authenticated": True,
                            "user": self.user_payload(user),
                            "sessionsCount": count,
                            "serverTime": now_ms(),
                        })
                        return

                    # ---- Protected Endpoints ----
                    auth = self.require_auth(conn)
                    if not auth:
                        return
                    user, token_hash = auth
                    user_id = user["id"]

                    if method == "POST" and path == "/api/auth/logout-all":
                        conn.execute(
                            "DELETE FROM auth_sessions WHERE user_id = ? AND token_hash != ?",
                            (user_id, token_hash),
                        )
                        conn.commit()
                        self.send_json({"ok": True})
                        return

                    if method == "GET" and path == "/api/auth/sessions":
                        rows = conn.execute(
                            """
                            SELECT token_hash, user_agent, created_at, last_seen_at, expires_at, remember
                            FROM auth_sessions
                            WHERE user_id = ? AND expires_at > ?
                            ORDER BY last_seen_at DESC
                            """,
                            (user_id, now_ms()),
                        ).fetchall()
                        items = [
                            {
                                "id": r["token_hash"][:12],
                                "userAgent": r["user_agent"],
                                "createdAt": r["created_at"],
                                "lastSeenAt": r["last_seen_at"],
                                "expiresAt": r["expires_at"],
                                "remember": bool(r["remember"]),
                                "current": r["token_hash"] == token_hash,
                            }
                            for r in rows
                        ]
                        self.send_json({"sessions": items})
                        return

                    if method == "DELETE" and path.startswith("/api/auth/sessions/"):
                        prefix = path[len("/api/auth/sessions/"):]
                        if not re.match(r"^[a-f0-9]{8,64}$", prefix):
                            self.send_error_json(400, "Invalid session id.", "bad_request")
                            return
                        conn.execute(
                            "DELETE FROM auth_sessions WHERE user_id = ? AND token_hash LIKE ?",
                            (user_id, prefix + "%"),
                        )
                        conn.commit()
                        self.send_json({"ok": True})
                        return

                    if method == "PATCH" and path == "/api/auth/profile":
                        self.handle_update_profile(conn, user)
                        return
                    if method == "POST" and path == "/api/auth/password":
                        self.handle_change_password(conn, user, token_hash)
                        return
                    if method == "POST" and path == "/api/auth/recovery-key":
                        self.handle_regen_recovery_key(conn, user)
                        return
                    if method == "DELETE" and path == "/api/auth/account":
                        self.handle_delete_account(conn, user)
                        return

                    # ---- State & Sync ----
                    if method == "GET" and path == "/api/state":
                        state = DB.get_user_state(conn, user_id)
                        state["user"] = self.user_payload(user)
                        self.send_json(state)
                        return

                    if method == "PUT" and path == "/api/state":
                        self.handle_put_state(conn, user_id)
                        return

                    if method == "POST" and path == "/api/onboarded":
                        body = self.read_json()
                        if body is None:
                            return
                        val = 1 if body.get("onboarded", True) else 0
                        ts = now_ms()
                        conn.execute("UPDATE user_state SET onboarded = ?, updated_at = ? WHERE user_id = ?", (val, ts, user_id))
                        conn.commit()
                        self.send_json({"ok": True, "onboarded": bool(val), "updatedAt": ts})
                        return

                    if method == "PATCH" and path == "/api/settings":
                        body = self.read_json()
                        if body is None:
                            return
                        row = conn.execute("SELECT settings_json FROM user_state WHERE user_id = ?", (user_id,)).fetchone()
                        cur = json.loads(row["settings_json"]) if row else dict(DEFAULT_SETTINGS)
                        updated = sanitize_settings(body, cur)
                        ts = now_ms()
                        conn.execute(
                            "UPDATE user_state SET settings_json = ?, updated_at = ? WHERE user_id = ?",
                            (json.dumps(updated), ts, user_id),
                        )
                        conn.commit()
                        self.send_json({"settings": updated, "updatedAt": ts})
                        return

                    if method == "PATCH" and path == "/api/draft":
                        body = self.read_json()
                        if body is None:
                            return
                        row = conn.execute("SELECT draft_json FROM user_state WHERE user_id = ?", (user_id,)).fetchone()
                        cur = json.loads(row["draft_json"]) if row else dict(DEFAULT_DRAFT)
                        updated = sanitize_draft(body, cur)
                        ts = now_ms()
                        conn.execute(
                            "UPDATE user_state SET draft_json = ?, updated_at = ? WHERE user_id = ?",
                            (json.dumps(updated), ts, user_id),
                        )
                        conn.commit()
                        self.send_json({"draft": updated, "updatedAt": ts})
                        return

                    # ---- Subjects ----
                    if method == "GET" and path == "/api/subjects":
                        state = DB.get_user_state(conn, user_id)
                        self.send_json({"subjects": state["subjects"]})
                        return

                    if method == "POST" and path == "/api/subjects":
                        body = self.read_json()
                        if body is None:
                            return
                        sub = sanitize_subject(body)
                        if not sub:
                            self.send_error_json(400, "Subject name is required.", "validation_error")
                            return
                        max_ord = conn.execute(
                            "SELECT COALESCE(MAX(sort_order), -1) AS m FROM subjects WHERE user_id = ?",
                            (user_id,),
                        ).fetchone()["m"]
                        conn.execute(
                            """
                            INSERT OR REPLACE INTO subjects (id, user_id, name, color, sort_order, created_at)
                            VALUES (?, ?, ?, ?, ?, ?)
                            """,
                            (sub["id"], user_id, sub["name"], sub["color"], max_ord + 1, now_ms()),
                        )
                        ts = DB.touch_state(conn, user_id)
                        conn.commit()
                        self.send_json({"subject": sub, "updatedAt": ts}, status=201)
                        return

                    if method == "PATCH" and path.startswith("/api/subjects/"):
                        sid = path[len("/api/subjects/"):]
                        body = self.read_json()
                        if body is None:
                            return
                        row = conn.execute("SELECT id, name, color FROM subjects WHERE user_id = ? AND id = ?", (user_id, sid)).fetchone()
                        if not row:
                            self.send_error_json(404, "Subject not found.", "not_found")
                            return
                        name = clean_str(body.get("name", row["name"]), 40)
                        if not name:
                            self.send_error_json(400, "Subject name cannot be empty.", "validation_error")
                            return
                        color = clean_str(body.get("color", row["color"]), 7)
                        if not HEX_COLOR_RE.match(color):
                            color = row["color"]
                        conn.execute("UPDATE subjects SET name = ?, color = ? WHERE user_id = ? AND id = ?", (name, color, user_id, sid))
                        ts = DB.touch_state(conn, user_id)
                        conn.commit()
                        self.send_json({"subject": {"id": sid, "name": name, "color": color}, "updatedAt": ts})
                        return

                    if method == "DELETE" and path.startswith("/api/subjects/"):
                        sid = path[len("/api/subjects/"):]
                        cnt = conn.execute("SELECT COUNT(*) AS c FROM subjects WHERE user_id = ?", (user_id,)).fetchone()["c"]
                        if cnt <= 1:
                            self.send_error_json(400, "You must keep at least one subject.", "validation_error")
                            return
                        conn.execute("DELETE FROM subjects WHERE user_id = ? AND id = ?", (user_id, sid))
                        ts = DB.touch_state(conn, user_id)
                        conn.commit()
                        self.send_json({"ok": True, "updatedAt": ts})
                        return

                    # ---- Tasks ----
                    if method == "GET" and path == "/api/tasks":
                        state = DB.get_user_state(conn, user_id)
                        self.send_json({"tasks": state["tasks"]})
                        return

                    if method == "POST" and path == "/api/tasks/clear-done":
                        conn.execute("DELETE FROM tasks WHERE user_id = ? AND done = 1", (user_id,))
                        ts = DB.touch_state(conn, user_id)
                        conn.commit()
                        self.send_json({"ok": True, "updatedAt": ts})
                        return

                    if method == "POST" and path == "/api/tasks":
                        body = self.read_json()
                        if body is None:
                            return
                        first_sub = conn.execute("SELECT id FROM subjects WHERE user_id = ? ORDER BY sort_order ASC LIMIT 1", (user_id,)).fetchone()
                        default_sid = first_sub["id"] if first_sub else "sb1"
                        task = sanitize_task(body, default_sid)
                        if not task:
                            self.send_error_json(400, "Task title is required.", "validation_error")
                            return
                        conn.execute(
                            """
                            INSERT OR REPLACE INTO tasks (id, user_id, title, subject_id, est_sessions, done, created_at, completed_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (task["id"], user_id, task["title"], task["subjectId"], task["estSessions"], 1 if task["done"] else 0, task["createdAt"], task["completedAt"]),
                        )
                        ts = DB.touch_state(conn, user_id)
                        conn.commit()
                        self.send_json({"task": task, "updatedAt": ts}, status=201)
                        return

                    if method == "PATCH" and path.startswith("/api/tasks/"):
                        tid = path[len("/api/tasks/"):]
                        body = self.read_json()
                        if body is None:
                            return
                        row = conn.execute(
                            "SELECT id, title, subject_id, est_sessions, done, created_at, completed_at FROM tasks WHERE user_id = ? AND id = ?",
                            (user_id, tid),
                        ).fetchone()
                        if not row:
                            self.send_error_json(404, "Task not found.", "not_found")
                            return
                        title = clean_str(body.get("title", row["title"]), 160)
                        if not title:
                            self.send_error_json(400, "Task title cannot be empty.", "validation_error")
                            return
                        sid = clean_str(body.get("subjectId", row["subject_id"]), 64)
                        if not ID_RE.match(sid):
                            sid = row["subject_id"]
                        est = clamp_int(body.get("estSessions", row["est_sessions"]), 1, 20, row["est_sessions"])
                        done = bool(body.get("done", bool(row["done"])))
                        completed_at = row["completed_at"]
                        if done and not completed_at:
                            completed_at = clamp_int(body.get("completedAt"), 0, 9_999_999_999_999, now_ms())
                        elif not done:
                            completed_at = None
                        conn.execute(
                            "UPDATE tasks SET title = ?, subject_id = ?, est_sessions = ?, done = ?, completed_at = ? WHERE user_id = ? AND id = ?",
                            (title, sid, est, 1 if done else 0, completed_at, user_id, tid),
                        )
                        ts = DB.touch_state(conn, user_id)
                        conn.commit()
                        self.send_json({
                            "task": {
                                "id": tid,
                                "title": title,
                                "subjectId": sid,
                                "estSessions": est,
                                "done": done,
                                "createdAt": row["created_at"],
                                "completedAt": completed_at,
                            },
                            "updatedAt": ts,
                        })
                        return

                    if method == "DELETE" and path.startswith("/api/tasks/"):
                        tid = path[len("/api/tasks/"):]
                        conn.execute("DELETE FROM tasks WHERE user_id = ? AND id = ?", (user_id, tid))
                        ts = DB.touch_state(conn, user_id)
                        conn.commit()
                        self.send_json({"ok": True, "updatedAt": ts})
                        return

                    # ---- Study Sessions ----
                    if method == "GET" and path == "/api/sessions":
                        sql = "SELECT id, subject_id, task_id, mode, planned_ms, actual_ms, started_at, completed_at FROM study_sessions WHERE user_id = ?"
                        params: list[Any] = [user_id]
                        if "from" in query:
                            sql += " AND completed_at >= ?"
                            params.append(clamp_int(query["from"][0], 0, 9_999_999_999_999, 0))
                        if "to" in query:
                            sql += " AND completed_at < ?"
                            params.append(clamp_int(query["to"][0], 0, 9_999_999_999_999, 9_999_999_999_999))
                        if "subjectId" in query:
                            sql += " AND subject_id = ?"
                            params.append(clean_str(query["subjectId"][0], 64))
                        sql += " ORDER BY completed_at DESC LIMIT ?"
                        limit = clamp_int(query.get("limit", ["500"])[0], 1, 5000, 500)
                        params.append(limit)
                        rows = conn.execute(sql, params).fetchall()
                        items = [
                            {
                                "id": r["id"],
                                "subjectId": r["subject_id"],
                                "taskId": r["task_id"],
                                "mode": r["mode"],
                                "plannedMs": r["planned_ms"],
                                "actualMs": r["actual_ms"],
                                "startedAt": r["started_at"],
                                "completedAt": r["completed_at"],
                            }
                            for r in rows
                        ]
                        self.send_json({"sessions": items})
                        return

                    if method == "POST" and path == "/api/sessions":
                        body = self.read_json()
                        if body is None:
                            return
                        first_sub = conn.execute("SELECT id FROM subjects WHERE user_id = ? ORDER BY sort_order ASC LIMIT 1", (user_id,)).fetchone()
                        default_sid = first_sub["id"] if first_sub else "sb1"
                        ss = sanitize_session(body, default_sid)
                        if not ss:
                            self.send_error_json(400, "Valid session duration is required.", "validation_error")
                            return
                        conn.execute(
                            """
                            INSERT OR REPLACE INTO study_sessions (id, user_id, subject_id, task_id, mode, planned_ms, actual_ms, started_at, completed_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (ss["id"], user_id, ss["subjectId"], ss["taskId"], ss["mode"], ss["plannedMs"], ss["actualMs"], ss["startedAt"], ss["completedAt"]),
                        )
                        ts = DB.touch_state(conn, user_id)
                        conn.commit()
                        self.send_json({"session": ss, "updatedAt": ts}, status=201)
                        return

                    if method == "DELETE" and path.startswith("/api/sessions/"):
                        ssid = path[len("/api/sessions/"):]
                        conn.execute("DELETE FROM study_sessions WHERE user_id = ? AND id = ?", (user_id, ssid))
                        ts = DB.touch_state(conn, user_id)
                        conn.commit()
                        self.send_json({"ok": True, "updatedAt": ts})
                        return

                    if method == "GET" and path == "/api/stats":
                        self.send_json(DB.compute_stats(conn, user_id))
                        return

                    # ---- Export / Import / Reset ----
                    if method == "GET" and path == "/api/export":
                        state = DB.get_user_state(conn, user_id)
                        export_obj = {
                            "app": "Lumora",
                            "version": APP_VERSION,
                            "exportedAt": dt.datetime.now(dt.timezone.utc).isoformat(),
                            "user": {"name": user["name"], "email": user["email"]},
                            "data": {
                                "onboarded": state["onboarded"],
                                "subjects": state["subjects"],
                                "tasks": state["tasks"],
                                "sessions": state["sessions"],
                                "settings": state["settings"],
                                "draft": state["draft"],
                            },
                        }
                        fname = f"lumora-backup-{dt.date.today().isoformat()}.json"
                        body = json.dumps(export_obj, indent=2).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json; charset=utf-8")
                        self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
                        self.send_header("Cache-Control", "no-store")
                        self.send_header("Content-Length", str(len(body)))
                        self.set_security_headers()
                        self.end_headers()
                        self.wfile.write(body)
                        return

                    if method == "POST" and path == "/api/import":
                        self.handle_import(conn, user_id)
                        return

                    if method == "POST" and path == "/api/data/reset":
                        self.handle_reset_data(conn, user)
                        return

                    self.send_error_json(404, "API endpoint not found.", "not_found")
                finally:
                    conn.close()
        except Exception as exc:
            sys.stderr.write(f"[ERROR] {method} {path}: {exc}\n")
            self.send_error_json(500, "Internal server error.", "internal_error")

    # ---------- Auth Handlers ----------
    def handle_register(self, conn: sqlite3.Connection) -> None:
        if not AUTH_LIMITER.allow("reg:" + self.client_ip()):
            self.send_error_json(429, "Too many attempts. Please wait a few minutes.", "rate_limited")
            return
        body = self.read_json()
        if body is None:
            return
        name = clean_str(body.get("name"), 80)
        email = clean_str(body.get("email"), 160).lower()
        password = str(body.get("password") or "")
        remember = bool(body.get("remember", True))
        local_data = body.get("localData")

        if len(name) < 1:
            self.send_error_json(400, "Please enter your name.", "validation_error")
            return
        if not EMAIL_RE.match(email):
            self.send_error_json(400, "Please enter a valid email address.", "validation_error")
            return
        if len(password) < 8:
            self.send_error_json(400, "Password must be at least 8 characters.", "validation_error")
            return
        if len(password) > 128:
            self.send_error_json(400, "Password is too long.", "validation_error")
            return

        exists = conn.execute("SELECT 1 FROM users WHERE email = ?", (email,)).fetchone()
        if exists:
            self.send_error_json(409, "An account with this email already exists.", "email_exists")
            return

        user_id = uid("u_")
        pw_hash, pw_salt = hash_password(password)
        recovery_key = generate_recovery_key()
        recovery_hash = sha256_hex(normalize_recovery_key(recovery_key))
        ts = now_ms()

        conn.execute(
            """
            INSERT INTO users (id, name, email, password_hash, password_salt, recovery_hash, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (user_id, name, email, pw_hash, pw_salt, recovery_hash, ts, ts),
        )
        DB.seed_user_defaults(conn, user_id, local_data if isinstance(local_data, dict) else None)
        raw_token, ttl_sec = self.create_auth_session(conn, user_id, remember)
        conn.commit()

        user_row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        state = DB.get_user_state(conn, user_id)
        self.send_json(
            {
                "user": self.user_payload(user_row),
                "recoveryKey": recovery_key,
                "state": state,
            },
            status=201,
            extra_headers=[self.build_session_cookie(raw_token, ttl_sec)],
        )

    def handle_login(self, conn: sqlite3.Connection) -> None:
        if not AUTH_LIMITER.allow("login:" + self.client_ip()):
            self.send_error_json(429, "Too many sign-in attempts. Please wait a few minutes.", "rate_limited")
            return
        body = self.read_json()
        if body is None:
            return
        email = clean_str(body.get("email"), 160).lower()
        password = str(body.get("password") or "")
        remember = bool(body.get("remember", True))

        if not EMAIL_RE.match(email) or not password:
            self.send_error_json(400, "Please enter your email and password.", "validation_error")
            return

        user_row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if not user_row or not verify_password(password, user_row["password_hash"], user_row["password_salt"]):
            self.send_error_json(401, "Incorrect email or password.", "invalid_credentials")
            return

        raw_token, ttl_sec = self.create_auth_session(conn, user_row["id"], remember)
        conn.commit()
        state = DB.get_user_state(conn, user_row["id"])
        self.send_json(
            {"user": self.user_payload(user_row), "state": state},
            extra_headers=[self.build_session_cookie(raw_token, ttl_sec)],
        )

    def handle_logout(self, conn: sqlite3.Connection) -> None:
        raw_token = self.extract_token()
        if raw_token:
            conn.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (sha256_hex(raw_token),))
            conn.commit()
        self.send_json({"ok": True}, extra_headers=[self.build_clear_cookie()])

    def handle_reset_password(self, conn: sqlite3.Connection) -> None:
        if not AUTH_LIMITER.allow("reset:" + self.client_ip()):
            self.send_error_json(429, "Too many attempts. Please wait a few minutes.", "rate_limited")
            return
        body = self.read_json()
        if body is None:
            return
        email = clean_str(body.get("email"), 160).lower()
        recovery_key = normalize_recovery_key(body.get("recoveryKey", ""))
        new_password = str(body.get("newPassword") or "")

        if not EMAIL_RE.match(email) or len(recovery_key) < 12:
            self.send_error_json(400, "Enter your email and valid recovery key.", "validation_error")
            return
        if len(new_password) < 8 or len(new_password) > 128:
            self.send_error_json(400, "New password must be 8–128 characters.", "validation_error")
            return

        user_row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if not user_row or not user_row["recovery_hash"]:
            self.send_error_json(401, "Invalid email or recovery key.", "invalid_recovery")
            return
        if not hmac.compare_digest(sha256_hex(recovery_key), user_row["recovery_hash"]):
            self.send_error_json(401, "Invalid email or recovery key.", "invalid_recovery")
            return

        pw_hash, pw_salt = hash_password(new_password)
        new_key = generate_recovery_key()
        new_key_hash = sha256_hex(normalize_recovery_key(new_key))
        ts = now_ms()
        conn.execute(
            "UPDATE users SET password_hash = ?, password_salt = ?, recovery_hash = ?, updated_at = ? WHERE id = ?",
            (pw_hash, pw_salt, new_key_hash, ts, user_row["id"]),
        )
        conn.execute("DELETE FROM auth_sessions WHERE user_id = ?", (user_row["id"],))
        raw_token, ttl_sec = self.create_auth_session(conn, user_row["id"], True)
        conn.commit()
        user_row = conn.execute("SELECT * FROM users WHERE id = ?", (user_row["id"],)).fetchone()
        self.send_json(
            {"ok": True, "user": self.user_payload(user_row), "recoveryKey": new_key},
            extra_headers=[self.build_session_cookie(raw_token, ttl_sec)],
        )

    def handle_update_profile(self, conn: sqlite3.Connection, user: sqlite3.Row) -> None:
        body = self.read_json()
        if body is None:
            return
        name = clean_str(body.get("name", user["name"]), 80)
        email = clean_str(body.get("email", user["email"]), 160).lower()
        if not name:
            self.send_error_json(400, "Name cannot be empty.", "validation_error")
            return
        if not EMAIL_RE.match(email):
            self.send_error_json(400, "Please enter a valid email address.", "validation_error")
            return
        if email != user["email"]:
            dup = conn.execute("SELECT 1 FROM users WHERE email = ? AND id != ?", (email, user["id"])).fetchone()
            if dup:
                self.send_error_json(409, "That email is already registered.", "email_exists")
                return
        ts = now_ms()
        conn.execute("UPDATE users SET name = ?, email = ?, updated_at = ? WHERE id = ?", (name, email, ts, user["id"]))
        conn.commit()
        updated = conn.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()
        self.send_json({"user": self.user_payload(updated)})

    def handle_change_password(self, conn: sqlite3.Connection, user: sqlite3.Row, token_hash: str) -> None:
        body = self.read_json()
        if body is None:
            return
        cur = str(body.get("currentPassword") or "")
        new_pw = str(body.get("newPassword") or "")
        if not verify_password(cur, user["password_hash"], user["password_salt"]):
            self.send_error_json(401, "Current password is incorrect.", "invalid_credentials")
            return
        if len(new_pw) < 8 or len(new_pw) > 128:
            self.send_error_json(400, "New password must be 8–128 characters.", "validation_error")
            return
        pw_hash, pw_salt = hash_password(new_pw)
        ts = now_ms()
        conn.execute(
            "UPDATE users SET password_hash = ?, password_salt = ?, updated_at = ? WHERE id = ?",
            (pw_hash, pw_salt, ts, user["id"]),
        )
        # Sign out other devices for security
        conn.execute("DELETE FROM auth_sessions WHERE user_id = ? AND token_hash != ?", (user["id"], token_hash))
        conn.commit()
        self.send_json({"ok": True})

    def handle_regen_recovery_key(self, conn: sqlite3.Connection, user: sqlite3.Row) -> None:
        body = self.read_json()
        if body is None:
            return
        pw = str(body.get("password") or "")
        if not verify_password(pw, user["password_hash"], user["password_salt"]):
            self.send_error_json(401, "Password is incorrect.", "invalid_credentials")
            return
        new_key = generate_recovery_key()
        new_hash = sha256_hex(normalize_recovery_key(new_key))
        conn.execute("UPDATE users SET recovery_hash = ?, updated_at = ? WHERE id = ?", (new_hash, now_ms(), user["id"]))
        conn.commit()
        self.send_json({"recoveryKey": new_key})

    def handle_delete_account(self, conn: sqlite3.Connection, user: sqlite3.Row) -> None:
        body = self.read_json()
        if body is None:
            return
        pw = str(body.get("password") or "")
        if not verify_password(pw, user["password_hash"], user["password_salt"]):
            self.send_error_json(401, "Password is incorrect.", "invalid_credentials")
            return
        conn.execute("DELETE FROM users WHERE id = ?", (user["id"],))
        conn.commit()
        self.send_json({"ok": True}, extra_headers=[self.build_clear_cookie()])

    # ---------- State Sync / Import / Reset ----------
    def handle_put_state(self, conn: sqlite3.Connection, user_id: str) -> None:
        body = self.read_json()
        if body is None:
            return
        ts = now_ms()
        if "settings" in body:
            row = conn.execute("SELECT settings_json FROM user_state WHERE user_id = ?", (user_id,)).fetchone()
            cur = json.loads(row["settings_json"]) if row else dict(DEFAULT_SETTINGS)
            conn.execute(
                "UPDATE user_state SET settings_json = ?, updated_at = ? WHERE user_id = ?",
                (json.dumps(sanitize_settings(body["settings"], cur)), ts, user_id),
            )
        if "draft" in body:
            row = conn.execute("SELECT draft_json FROM user_state WHERE user_id = ?", (user_id,)).fetchone()
            cur = json.loads(row["draft_json"]) if row else dict(DEFAULT_DRAFT)
            conn.execute(
                "UPDATE user_state SET draft_json = ?, updated_at = ? WHERE user_id = ?",
                (json.dumps(sanitize_draft(body["draft"], cur)), ts, user_id),
            )
        if "onboarded" in body:
            conn.execute(
                "UPDATE user_state SET onboarded = ?, updated_at = ? WHERE user_id = ?",
                (1 if body["onboarded"] else 0, ts, user_id),
            )
        if isinstance(body.get("subjects"), list):
            cleaned_subs = []
            seen = set()
            for s in body["subjects"][:50]:
                cs = sanitize_subject(s)
                if cs and cs["id"] not in seen:
                    seen.add(cs["id"])
                    cleaned_subs.append(cs)
            if cleaned_subs:
                conn.execute("DELETE FROM subjects WHERE user_id = ?", (user_id,))
                for idx, sub in enumerate(cleaned_subs):
                    conn.execute(
                        "INSERT INTO subjects (id, user_id, name, color, sort_order, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                        (sub["id"], user_id, sub["name"], sub["color"], idx, ts),
                    )
        first_sub = conn.execute("SELECT id FROM subjects WHERE user_id = ? ORDER BY sort_order ASC LIMIT 1", (user_id,)).fetchone()
        default_sid = first_sub["id"] if first_sub else "sb1"
        if isinstance(body.get("tasks"), list):
            conn.execute("DELETE FROM tasks WHERE user_id = ?", (user_id,))
            seen_t = set()
            for t in body["tasks"][:1000]:
                ct = sanitize_task(t, default_sid)
                if ct and ct["id"] not in seen_t:
                    seen_t.add(ct["id"])
                    conn.execute(
                        "INSERT INTO tasks (id, user_id, title, subject_id, est_sessions, done, created_at, completed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (ct["id"], user_id, ct["title"], ct["subjectId"], ct["estSessions"], 1 if ct["done"] else 0, ct["createdAt"], ct["completedAt"]),
                    )
        if isinstance(body.get("sessions"), list):
            conn.execute("DELETE FROM study_sessions WHERE user_id = ?", (user_id,))
            seen_s = set()
            for ss in body["sessions"][:5000]:
                cs = sanitize_session(ss, default_sid)
                if cs and cs["id"] not in seen_s:
                    seen_s.add(cs["id"])
                    conn.execute(
                        "INSERT INTO study_sessions (id, user_id, subject_id, task_id, mode, planned_ms, actual_ms, started_at, completed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (cs["id"], user_id, cs["subjectId"], cs["taskId"], cs["mode"], cs["plannedMs"], cs["actualMs"], cs["startedAt"], cs["completedAt"]),
                    )
        DB.touch_state(conn, user_id)
        conn.commit()
        self.send_json(DB.get_user_state(conn, user_id))

    def handle_import(self, conn: sqlite3.Connection, user_id: str) -> None:
        body = self.read_json()
        if body is None:
            return
        mode = body.get("mode", "merge")
        src = body.get("data") if isinstance(body.get("data"), dict) else body
        if not isinstance(src, dict):
            self.send_error_json(400, "Invalid backup format.", "validation_error")
            return
        ts = now_ms()
        if mode == "replace":
            if isinstance(src.get("subjects"), list) and src["subjects"]:
                conn.execute("DELETE FROM subjects WHERE user_id = ?", (user_id,))
                for idx, s in enumerate(src["subjects"][:50]):
                    cs = sanitize_subject(s)
                    if cs:
                        conn.execute(
                            "INSERT OR REPLACE INTO subjects (id, user_id, name, color, sort_order, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                            (cs["id"], user_id, cs["name"], cs["color"], idx, ts),
                        )
            conn.execute("DELETE FROM tasks WHERE user_id = ?", (user_id,))
            conn.execute("DELETE FROM study_sessions WHERE user_id = ?", (user_id,))
        else:
            if isinstance(src.get("subjects"), list):
                max_ord = conn.execute("SELECT COALESCE(MAX(sort_order), -1) AS m FROM subjects WHERE user_id = ?", (user_id,)).fetchone()["m"]
                for s in src["subjects"][:50]:
                    cs = sanitize_subject(s)
                    if cs:
                        exists = conn.execute("SELECT 1 FROM subjects WHERE user_id = ? AND id = ?", (user_id, cs["id"])).fetchone()
                        if not exists:
                            max_ord += 1
                            conn.execute(
                                "INSERT INTO subjects (id, user_id, name, color, sort_order, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                                (cs["id"], user_id, cs["name"], cs["color"], max_ord, ts),
                            )

        first_sub = conn.execute("SELECT id FROM subjects WHERE user_id = ? ORDER BY sort_order ASC LIMIT 1", (user_id,)).fetchone()
        default_sid = first_sub["id"] if first_sub else "sb1"

        if isinstance(src.get("tasks"), list):
            for t in src["tasks"][:1000]:
                ct = sanitize_task(t, default_sid)
                if ct:
                    conn.execute(
                        "INSERT OR REPLACE INTO tasks (id, user_id, title, subject_id, est_sessions, done, created_at, completed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (ct["id"], user_id, ct["title"], ct["subjectId"], ct["estSessions"], 1 if ct["done"] else 0, ct["createdAt"], ct["completedAt"]),
                    )
        if isinstance(src.get("sessions"), list):
            for ss in src["sessions"][:5000]:
                cs = sanitize_session(ss, default_sid)
                if cs:
                    conn.execute(
                        "INSERT OR REPLACE INTO study_sessions (id, user_id, subject_id, task_id, mode, planned_ms, actual_ms, started_at, completed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (cs["id"], user_id, cs["subjectId"], cs["taskId"], cs["mode"], cs["plannedMs"], cs["actualMs"], cs["startedAt"], cs["completedAt"]),
                    )
        if isinstance(src.get("settings"), dict):
            row = conn.execute("SELECT settings_json FROM user_state WHERE user_id = ?", (user_id,)).fetchone()
            cur = json.loads(row["settings_json"]) if row else dict(DEFAULT_SETTINGS)
            conn.execute(
                "UPDATE user_state SET settings_json = ?, updated_at = ? WHERE user_id = ?",
                (json.dumps(sanitize_settings(src["settings"], cur)), ts, user_id),
            )
        if isinstance(src.get("draft"), dict):
            row = conn.execute("SELECT draft_json FROM user_state WHERE user_id = ?", (user_id,)).fetchone()
            cur = json.loads(row["draft_json"]) if row else dict(DEFAULT_DRAFT)
            conn.execute(
                "UPDATE user_state SET draft_json = ?, updated_at = ? WHERE user_id = ?",
                (json.dumps(sanitize_draft(src["draft"], cur)), ts, user_id),
            )
        DB.touch_state(conn, user_id)
        conn.commit()
        self.send_json(DB.get_user_state(conn, user_id))

    def handle_reset_data(self, conn: sqlite3.Connection, user: sqlite3.Row) -> None:
        body = self.read_json()
        if body is None:
            return
        scope = body.get("scope", "sessions")
        user_id = user["id"]
        if scope == "sessions":
            conn.execute("DELETE FROM study_sessions WHERE user_id = ?", (user_id,))
        elif scope == "tasks":
            conn.execute("DELETE FROM tasks WHERE user_id = ?", (user_id,))
        elif scope == "all":
            pw = str(body.get("password") or "")
            if pw and not verify_password(pw, user["password_hash"], user["password_salt"]):
                self.send_error_json(401, "Password is incorrect.", "invalid_credentials")
                return
            conn.execute("DELETE FROM study_sessions WHERE user_id = ?", (user_id,))
            conn.execute("DELETE FROM tasks WHERE user_id = ?", (user_id,))
            conn.execute("DELETE FROM subjects WHERE user_id = ?", (user_id,))
            ts = now_ms()
            for idx, sub in enumerate(DEFAULT_SUBJECTS):
                conn.execute(
                    "INSERT INTO subjects (id, user_id, name, color, sort_order, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (sub["id"], user_id, sub["name"], sub["color"], idx, ts),
                )
            conn.execute(
                "UPDATE user_state SET settings_json = ?, draft_json = ?, updated_at = ? WHERE user_id = ?",
                (json.dumps(DEFAULT_SETTINGS), json.dumps(DEFAULT_DRAFT), ts, user_id),
            )
        else:
            self.send_error_json(400, "Invalid reset scope.", "validation_error")
            return
        DB.touch_state(conn, user_id)
        conn.commit()
        self.send_json(DB.get_user_state(conn, user_id))


def main() -> None:
    if not PUBLIC_DIR.is_dir():
        sys.stderr.write(f"Missing public directory: {PUBLIC_DIR}\n")
        sys.exit(1)

    server = ThreadingHTTPServer((HOST, PORT), LumoraHandler)
    server.daemon_threads = True

    def shutdown_handler(_signum: int, _frame: Any) -> None:
        print("\nStopping Lumora server...")
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, shutdown_handler)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, shutdown_handler)

    display_host = "localhost" if HOST in ("0.0.0.0", "::") else HOST
    print("=" * 52)
    print(f"  Lumora v{APP_VERSION} — Backend Server Running")
    print("=" * 52)
    print(f"  App URL   : http://{display_host}:{PORT}/")
    print(f"  Login URL : http://{display_host}:{PORT}/login")
    print(f"  Health    : http://{display_host}:{PORT}/api/health")
    print(f"  Database  : {DB_PATH}")
    print("  Press Ctrl+C to stop.")
    print("=" * 52)
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
