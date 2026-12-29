# Lumora — A quiet room for focused minds (Full-Stack)

Complete study timer web app with a built-in Python 3 + SQLite backend server, authentication (sign in, create account, password reset via recovery key, active device management), cloud sync, offline guest mode, PWA icons, and backup/restore.

**Zero external dependencies required** — runs directly with Python 3.10+.

---

## Quick Start

### Windows
Double-click `start.bat`, or run in terminal:
```powershell
python server.py
```

### macOS / Linux
```bash
./start.sh
# or:
python3 server.py
```

Then open:
- **App:** http://localhost:8000/
- **Login / Sign up:** http://localhost:8000/login
- **Health check:** http://localhost:8000/api/health

Your SQLite database is created automatically at `data/lumora.db`.

---

## Features Included

### Authentication & Security (`server.py` + `public/login.html`)
- **Create Account** with name, email, password strength meter, confirm password, and automatic import of any existing local browser data (`lumora.tasks`, `lumora.sessions`, etc.).
- **Sign In** with optional 30-day **Keep me signed in** session.
- **Forgot Password / Reset** using a one-time **Recovery Key** (works completely locally with no email server required).
- **Account Management** in Settings:
  - Edit Profile (name & email)
  - Change Password (automatically signs out other devices)
  - Active Sessions / Devices list (view & revoke individual sessions or sign out all others)
  - Regenerate Recovery Key
  - Sign Out
  - Delete Account (password-confirmed, cascades all data)
- **Offline Guest Mode**: continue without signing in; data stays in `localStorage` until you decide to create an account and import it.
- **Security hardening**: `scrypt` password hashing with per-user random salt, constant-time digest checks (`hmac.compare_digest`), SHA-256 hashed session tokens in `HttpOnly; SameSite=Lax` cookies, CSRF origin checks, auth rate limiting, strict input validation, path traversal protection, and Content Security Policy headers.

### Study Timer App (`public/index.html`)
- Exact original **Lumora** color grading, design tokens, typography (`Inter` & `Plus Jakarta Sans`), dark/light/system themes, ambient washes, and PWA metadata.
- **Focus / Home**: daily goal progress meter, streak counter, subject selector (+ add/edit/delete subjects with custom colors), optional task link, modes (**Pomodoro**, **Deep Work**, **Countdown**, **Stopwatch**), duration & rounds selector.
- **Full-Screen Focus Mode**: timestamp-based accurate timer engine, drifting ambient orbs & particle canvas, SVG glowing progress ring, pause/resume/skip/finish, mute toggle, screen Wake Lock, browser notifications, haptic feedback, break wellness tips, completion seal animation, and keyboard shortcuts (`Space` pause/resume, `M` mute, `Esc` end).
- **Ambient Audio Synthesizer** (Web Audio API — zero audio file dependencies): Rain, Brown Noise, Wind, Soft Tone + volume slider + completion chime.
- **Tasks**: add tasks with subject & estimated sessions, filter (All / Active / Done), check-off animation, quick-launch Focus, clear done, delete.
- **History**: Today / Week / Month / Streak stat cards, 7-day bar chart, time-by-subject bars, recent sessions list, delete session, Export JSON backup.
- **Settings**: Account & Sync controls, Timer durations, Focus room toggles, Ambient audio, Appearance (Theme, Glow intensity, Ambient motion), Subjects manager, JSON Export/Import (Merge or Replace), Replay onboarding, Clear history.
- **PWA**: `manifest.json`, `sw.js` (caches static assets, bypasses `/api/*`), and generated PNG icons in `public/icons/`.

---

## REST API Overview

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `GET` | `/api/health` | No | Server health & uptime |
| `POST` | `/api/auth/register` | No | Create account (+ optional `localData` import) |
| `POST` | `/api/auth/login` | No | Sign in and set session cookie |
| `POST` | `/api/auth/logout` | Any | Sign out current session |
| `GET` | `/api/auth/me` | Any | Check current session & user |
| `POST` | `/api/auth/reset-password` | No | Reset password using recovery key |
| `PATCH` | `/api/auth/profile` | Yes | Update display name / email |
| `POST` | `/api/auth/password` | Yes | Change password (revokes other devices) |
| `POST` | `/api/auth/recovery-key` | Yes | Regenerate recovery key |
| `GET` | `/api/auth/sessions` | Yes | List active sessions |
| `DELETE` | `/api/auth/sessions/:id` | Yes | Revoke a session |
| `POST` | `/api/auth/logout-all` | Yes | Sign out all other devices |
| `DELETE` | `/api/auth/account` | Yes | Permanently delete account & data |
| `GET` | `/api/state` | Yes | Fetch complete user state |
| `PUT` | `/api/state` | Yes | Sync full state snapshot |
| `POST` | `/api/onboarded` | Yes | Update onboarding status |
| `PATCH` | `/api/settings` | Yes | Update user settings |
| `PATCH` | `/api/draft` | Yes | Update home screen timer draft |
| `GET/POST/PATCH/DELETE` | `/api/subjects` | Yes | Manage subjects |
| `GET/POST/PATCH/DELETE` | `/api/tasks` | Yes | Manage tasks (+ `/api/tasks/clear-done`) |
| `GET/POST/DELETE` | `/api/sessions` | Yes | Log, query, or delete study sessions |
| `GET` | `/api/stats` | Yes | Server-computed totals, week chart, streaks |
| `GET` | `/api/export` | Yes | Download JSON backup file |
| `POST` | `/api/import` | Yes | Restore JSON backup (`merge` or `replace`) |
| `POST` | `/api/data/reset` | Yes | Clear `sessions`, `tasks`, or `all` |

---

## Environment Variables

| Variable | Default | Purpose |
|----------|---------|---------|
| `HOST` | `0.0.0.0` | Bind host address |
| `PORT` | `8000` | HTTP port |
| `LUMORA_DATA_DIR` | `./data` | Directory for `lumora.db` |
| `LUMORA_DB_PATH` | `./data/lumora.db` | Explicit SQLite DB file path |
| `LUMORA_SECURE_COOKIE` | auto | Set `true` behind HTTPS reverse proxy |
| `ALLOW_ORIGINS` | empty | Optional comma-separated CORS origins |

---

## Deploying Online

- **Docker**: `docker build -t lumora . && docker run -p 8000:8000 -v lumora-data:/data lumora`
- **Render**: Push this folder to GitHub and connect using the included `render.yaml`.
