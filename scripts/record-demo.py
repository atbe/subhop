#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = [
#   "pillow>=10.0",
#   "pyte>=0.8.2",
# ]
# ///
"""Deterministic, self-contained 3-provider PTY-to-GIF demo recorder for subhop.

Spins up an isolated temporary HOME and SUBHOP_HOME with 100% synthetic accounts
across all 3 providers (claude, agy, codex), seeds a fresh UsageCache and fake
rex multiplexer stub (zero network calls, zero real credentials), drives the real
subhop binary over a real Linux PTY, and renders a crisp dark-theme animated GIF.
"""

from __future__ import annotations

import argparse
import base64
import fcntl
import json
import os
import pty
import select
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import termios
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw, ImageFont
import pyte


COLS = 104
ROWS = 28

# Visual theme matching docs/assets/banner-dark.svg (zinc dark + vivid accents).
BG_COLOR = (9, 9, 11)
TITLEBAR_BG = (24, 24, 27)
BORDER_COLOR = (39, 39, 42)
TITLE_TEXT = (161, 161, 170)
FG_DEFAULT = (244, 244, 245)
FG_DIM = (113, 113, 122)
TRACK_COLOR = (39, 39, 42)

ANSI_COLORS: dict[str, tuple[int, int, int]] = {
    "black": (24, 24, 27),
    "red": (239, 68, 68),
    "green": (16, 185, 129),
    "brown": (245, 158, 11),
    "yellow": (245, 158, 11),
    "blue": (59, 130, 246),
    "magenta": (192, 132, 252),
    "cyan": (34, 211, 238),
    "white": (244, 244, 245),
    "brightblack": (113, 113, 122),
    "brightred": (248, 113, 113),
    "brightgreen": (52, 211, 153),
    "brightyellow": (251, 191, 36),
    "brightblue": (96, 165, 250),
    "brightmagenta": (216, 180, 254),
    "brightcyan": (103, 232, 249),
    "brightwhite": (255, 255, 255),
}

FONT_CANDIDATES_REGULAR = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
    "/usr/share/fonts/truetype/freefont/FreeMono.ttf",
    "/System/Library/Fonts/Menlo.ttc",
    "/System/Library/Fonts/SFNSMono.ttf",
]

FONT_CANDIDATES_BOLD = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf",
    "/usr/share/fonts/truetype/freefont/FreeMonoBold.ttf",
    "/System/Library/Fonts/Menlo.ttc",
]


def load_font(candidates: list[str], size: int) -> ImageFont.FreeTypeFont:
    for path in candidates:
        if os.path.exists(path):
            try:
                return ImageFont.truetype(path, size)
            except OSError:
                continue
    return ImageFont.load_default()


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def make_synthetic_jwt(claims: dict[str, Any]) -> str:
    hdr = b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = b64url(json.dumps(claims, separators=(",", ":")).encode())
    return f"{hdr}.{payload}.demo-sig"


def make_codex_auth(email: str, acct_id: str, user_id: str, plan: str, exp_unix: int) -> dict[str, Any]:
    id_tok = make_synthetic_jwt(
        {
            "email": email,
            "name": email.split("@")[0].title(),
            "sub": f"auth0|{user_id}",
            "https://api.openai.com/auth": {
                "chatgpt_account_id": acct_id,
                "chatgpt_user_id": user_id,
                "chatgpt_plan_type": plan,
                "organizations": [
                    {"id": f"org-{user_id}", "title": "Personal", "role": "owner", "is_default": True}
                ],
            },
        }
    )
    access_tok = make_synthetic_jwt(
        {
            "exp": exp_unix,
            "sub": f"auth0|{user_id}",
            "client_id": "demo-codex-client",
            "https://api.openai.com/auth": {
                "chatgpt_account_id": acct_id,
                "chatgpt_user_id": user_id,
                "chatgpt_plan_type": plan,
            },
            "https://api.openai.com/profile": {"email": email},
        }
    )
    return {
        "auth_mode": "chatgpt",
        "OPENAI_API_KEY": None,
        "tokens": {
            "id_token": id_tok,
            "access_token": access_tok,
            "refresh_token": f"demo-codex-refresh-{user_id}",
            "account_id": acct_id,
            "login_owner_id": f"owner-{user_id}",
            "oauth_provenance": {
                "issuer": "https://auth.openai.com",
                "client_id": "demo-codex-client",
            },
        },
        "last_refresh": "2026-12-08T16:00:00Z",
    }


def write_private_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.chmod(path, 0o600)


def install_fake_rex(bin_dir: Path) -> None:
    bin_dir.mkdir(parents=True, exist_ok=True)
    rex_path = bin_dir / "rex"
    script = """#!/usr/bin/env python3
import json
import sys

args = sys.argv[1:]
if args[:1] == ["ls"]:
    print(json.dumps({"sessions": [{"session_id": "sess-demo", "label": "dev"}]}))
    sys.exit(0)
if args[:2] == ["block", "ls"]:
    print(json.dumps({
        "blocks": [
            {"block_id": "blk-agy-idle", "label": "agy-api", "creator_name": "terminal", "flavor": "terminal", "window_id": "win-1"},
            {"block_id": "blk-agy-busy", "label": "agy-web", "creator_name": "terminal", "flavor": "terminal", "window_id": "win-1"},
        ]
    }))
    sys.exit(0)
if args[:1] == ["capture"]:
    if "blk-agy-busy" in args:
        print("⠋ Generating...\\nGemini 3.1 Pro · High   esc to cancel")
    else:
        print("Ready.\\nGemini 3.1 Pro · High   ? for shortcuts")
    sys.exit(0)
if args[:2] == ["block", "call"]:
    print("{}")
    sys.exit(0)
sys.exit(0)
"""
    rex_path.write_text(script, encoding="utf-8")
    os.chmod(rex_path, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)


def seed_synthetic_environment(binary: Path, root: Path) -> dict[str, str]:
    home = root / "home"
    subhop_home = root / "subhop-home"
    bin_dir = root / "bin"
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    subhop_home.mkdir(mode=0o700, parents=True, exist_ok=True)
    install_fake_rex(bin_dir)

    env: dict[str, str] = {}
    for keep in ("PATH", "LANG", "LC_ALL", "TMPDIR", "XDG_RUNTIME_DIR"):
        if keep in os.environ:
            env[keep] = os.environ[keep]
    env.update(
        {
            "HOME": str(home),
            "SUBHOP_HOME": str(subhop_home),
            "XDG_CONFIG_HOME": str(home / ".config"),
            "CLAUDE_CONFIG_DIR": str(home / ".claude"),
            "CODEX_HOME": str(home / ".codex"),
            "SUBHOP_AGY_TOKEN_FILE": str(home / ".gemini" / "antigravity-cli" / "antigravity-oauth-token"),
            "SUBHOP_AGY_STORAGE": "file",
            "SUBHOP_NO_UPDATE_CHECK": "1",
            "TERM": "xterm-256color",
            "COLORTERM": "truecolor",
            "TZ": "America/Los_Angeles",
            "PATH": f"{bin_dir}:{env.get('PATH', '/usr/bin:/bin')}",
            "NO_COLOR": "",
        }
    )

    write_private_json(
        subhop_home / "config.json",
        {
            "schema_version": 1,
            "encrypt_snapshots": False,
            "agy_storage_mode": "file",
            "auto_reload": False,
            "no_update_check": True,
        },
    )

    now = datetime.now(timezone.utc)
    future_ms = int((now + timedelta(hours=12)).timestamp() * 1000)
    future_sec = int((now + timedelta(hours=12)).timestamp())

    def run_subhop(*sub_args: str) -> dict[str, Any]:
        proc = subprocess.run(
            [str(binary), *sub_args, "--json"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"subhop {' '.join(sub_args)} failed ({proc.returncode}): {proc.stderr or proc.stdout}")
        return json.loads(proc.stdout)

    # 1. Adopt synthetic Antigravity accounts (alice first, then work so work is initially active).
    agy_token_file = home / ".gemini" / "antigravity-cli" / "antigravity-oauth-token"
    agy_settings_file = home / ".gemini" / "antigravity-cli" / "settings.json"
    agy_accounts = [
        ("alice", "alice@example.com", "gcp", "demo-gcp-proj"),
        ("work", "work@example.com", "consumer", ""),
    ]
    agy_ids: dict[str, str] = {}
    for alias, email, method, project_id in agy_accounts:
        token_payload: dict[str, Any] = {
            "token": {
                "access_token": f"demo-agy-access-{alias}",
                "refresh_token": f"demo-agy-refresh-{alias}",
                "token_type": "Bearer",
            },
            "auth_method": method,
            "id_token_email": email,
        }
        if project_id:
            token_payload["project_id"] = project_id
            write_private_json(agy_settings_file, {"gcp": {"project": project_id, "location": "us"}})
        elif agy_settings_file.exists():
            agy_settings_file.unlink()
        write_private_json(agy_token_file, token_payload)
        res = run_subhop("add", "--provider", "agy", "--alias", alias)
        agy_ids[alias] = res["account"]["id"]

    # 2. Adopt synthetic Claude Code accounts (alice first, then work so work is initially active).
    claude_creds_file = home / ".claude" / ".credentials.json"
    claude_cfg_file = home / ".claude.json"
    claude_accounts = [
        ("alice", "alice@example.com", "uuid-demo-alice", "org-demo-alice", "pro"),
        ("work", "work@example.com", "uuid-demo-work", "org-demo-work", "max"),
    ]
    claude_ids: dict[str, str] = {}
    for alias, email, uid, org_id, plan in claude_accounts:
        write_private_json(
            claude_creds_file,
            {
                "claudeAiOauth": {
                    "accessToken": f"demo-claude-access-{alias}",
                    "refreshToken": f"demo-claude-refresh-{alias}",
                    "accountUuid": uid,
                    "organizationUuid": org_id,
                    "emailAddress": email,
                    "subscriptionType": plan,
                    "expiresAt": future_ms,
                    "scopes": ["user:profile", "user:inference"],
                }
            },
        )
        write_private_json(
            claude_cfg_file,
            {
                "oauthAccount": {
                    "accountUuid": uid,
                    "emailAddress": email,
                    "organizationUuid": org_id,
                    "organizationName": f"Demo {alias.title()}",
                }
            },
        )
        res = run_subhop("add", "--provider", "claude", "--alias", alias)
        claude_ids[alias] = res["account"]["id"]

    # 3. Adopt synthetic OpenAI Codex accounts (backup first, then work so work is initially active).
    codex_auth_file = home / ".codex" / "auth.json"
    codex_accounts = [
        ("backup", "backup@example.com", "acct-demo-backup", "user-demo-backup", "plus"),
        ("work", "work@example.com", "acct-demo-work", "user-demo-work", "pro"),
    ]
    codex_ids: dict[str, str] = {}
    for alias, email, acct_id, user_id, plan in codex_accounts:
        write_private_json(codex_auth_file, make_codex_auth(email, acct_id, user_id, plan, future_sec))
        res = run_subhop("add", "--provider", "codex", "--alias", alias)
        codex_ids[alias] = res["account"]["id"]

    # 4. Seed fresh UsageCache entries for all 6 synthetic accounts (zero network calls).
    def iso(delta: timedelta) -> str:
        return (now + delta).strftime("%Y-%m-%dT%H:%M:%SZ")

    fetched_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")

    def make_entry(prov: str, acct_id: str, plan: str, buckets: list[dict[str, Any]]) -> dict[str, Any]:
        binding = min(buckets, key=lambda b: b["remaining_pct"])
        return {
            "last_good": {
                "provider": prov,
                "account_id": acct_id,
                "plan": plan,
                "source": "api",
                "buckets": buckets,
                "binding_remaining_pct": binding["remaining_pct"],
                "limiting_group": binding["group"],
                "fetched_at": fetched_iso,
            },
            "poll_interval_sec": 300,
            "updated_at": fetched_iso,
        }

    entries = {
        f"agy:{agy_ids['work']}": make_entry(
            "agy",
            agy_ids["work"],
            "consumer",
            [
                {"id": "gemini_5h", "group": "Gemini", "window": "5h", "remaining_pct": 14, "resets_at": iso(timedelta(hours=2, minutes=18))},
                {"id": "gemini_weekly", "group": "Gemini", "window": "weekly", "remaining_pct": 42, "resets_at": iso(timedelta(days=4, hours=6))},
                {"id": "3p_5h", "group": "Claude/GPT", "window": "5h", "remaining_pct": 8, "resets_at": iso(timedelta(hours=2, minutes=18))},
                {"id": "3p_weekly", "group": "Claude/GPT", "window": "weekly", "remaining_pct": 36, "resets_at": iso(timedelta(days=4, hours=6))},
            ],
        ),
        f"agy:{agy_ids['alice']}": make_entry(
            "agy",
            agy_ids["alice"],
            "gcp",
            [
                {"id": "gemini_5h", "group": "Gemini", "window": "5h", "remaining_pct": 94, "resets_at": iso(timedelta(hours=4, minutes=42))},
                {"id": "gemini_weekly", "group": "Gemini", "window": "weekly", "remaining_pct": 91, "resets_at": iso(timedelta(days=6, hours=9))},
                {"id": "3p_5h", "group": "Claude/GPT", "window": "5h", "remaining_pct": 88, "resets_at": iso(timedelta(hours=4, minutes=42))},
                {"id": "3p_weekly", "group": "Claude/GPT", "window": "weekly", "remaining_pct": 84, "resets_at": iso(timedelta(days=6, hours=9))},
            ],
        ),
        f"claude:{claude_ids['work']}": make_entry(
            "claude",
            claude_ids["work"],
            "max",
            [
                {"id": "5h", "group": "Claude", "window": "5h", "remaining_pct": 48, "resets_at": iso(timedelta(hours=1, minutes=55))},
                {"id": "weekly", "group": "Claude", "window": "weekly", "remaining_pct": 72, "resets_at": iso(timedelta(days=5, hours=11))},
            ],
        ),
        f"claude:{claude_ids['alice']}": make_entry(
            "claude",
            claude_ids["alice"],
            "pro",
            [
                {"id": "5h", "group": "Claude", "window": "5h", "remaining_pct": 96, "resets_at": iso(timedelta(hours=4, minutes=30))},
                {"id": "weekly", "group": "Claude", "window": "weekly", "remaining_pct": 89, "resets_at": iso(timedelta(days=6, hours=4))},
            ],
        ),
        f"codex:{codex_ids['work']}": make_entry(
            "codex",
            codex_ids["work"],
            "pro",
            [
                {"id": "codex_5h", "group": "Codex", "window": "5h", "remaining_pct": 82, "resets_at": iso(timedelta(hours=3, minutes=12))},
                {"id": "codex_weekly", "group": "Codex", "window": "weekly", "remaining_pct": 79, "resets_at": iso(timedelta(days=5, hours=18))},
            ],
        ),
        f"codex:{codex_ids['backup']}": make_entry(
            "codex",
            codex_ids["backup"],
            "plus",
            [
                {"id": "codex_5h", "group": "Codex", "window": "5h", "remaining_pct": 100, "resets_at": iso(timedelta(hours=4, minutes=58))},
                {"id": "codex_weekly", "group": "Codex", "window": "weekly", "remaining_pct": 95, "resets_at": iso(timedelta(days=6, hours=20))},
            ],
        ),
    }
    write_private_json(
        subhop_home / "usage-cache.json",
        {"schema_version": 1, "entries": entries},
    )
    return env


class DimAwareScreen(pyte.Screen):
    """pyte Screen preserving SGR 2 (dim) via the unused italics bit."""

    def select_graphic_rendition(self, *attrs: int) -> None:
        if not attrs or attrs == (0,):
            self.cursor.attrs = self.default_char
            return
        dim_override: bool | None = None
        passthrough: list[int] = []
        for attr in attrs:
            if attr == 2:
                dim_override = True
            elif attr == 22:
                dim_override = False
                passthrough.append(attr)
            elif attr == 0:
                dim_override = False
                passthrough.append(attr)
            else:
                passthrough.append(attr)
        if passthrough:
            super().select_graphic_rendition(*passthrough)
        if dim_override is not None:
            self.cursor.attrs = self.cursor.attrs._replace(italics=dim_override)


class TerminalEmulator:
    """Minimal pyte wrapper with main/alt-screen switching for TUI recordings."""

    def __init__(self, cols: int, rows: int) -> None:
        self.cols = cols
        self.rows = rows
        self.main_screen = DimAwareScreen(cols, rows)
        self.main_stream = pyte.Stream(self.main_screen)
        self.alt_screen = DimAwareScreen(cols, rows)
        self.alt_stream = pyte.Stream(self.alt_screen)
        self.in_alt = False
        self.show_cursor = True
        self._pending = ""

    @property
    def screen(self) -> pyte.Screen:
        return self.alt_screen if self.in_alt else self.main_screen

    def text(self) -> str:
        return "\n".join(self.screen.display)

    def feed_text(self, text: str) -> None:
        data = self._pending + text
        self._pending = ""
        tokens = ("\x1b[?1049h", "\x1b[?1049l", "\x1b[?25l", "\x1b[?25h")

        # Keep partial trailing ESC sequence for next read.
        for tok in tokens:
            for k in range(1, len(tok)):
                if data.endswith(tok[:k]):
                    self._pending = data[-k:]
                    data = data[:-k]
                    break
            if self._pending:
                break

        pos = 0
        while pos < len(data):
            best_idx = -1
            best_tok = ""
            for tok in tokens:
                idx = data.find(tok, pos)
                if idx != -1 and (best_idx == -1 or idx < best_idx):
                    best_idx = idx
                    best_tok = tok
            if best_idx == -1:
                self._feed_active(data[pos:])
                break
            if best_idx > pos:
                self._feed_active(data[pos:best_idx])
            if best_tok == "\x1b[?1049h":
                self.in_alt = True
                self.alt_screen.reset()
            elif best_tok == "\x1b[?1049l":
                self.in_alt = False
            elif best_tok == "\x1b[?25l":
                self.show_cursor = False
            elif best_tok == "\x1b[?25h":
                self.show_cursor = True
            pos = best_idx + len(best_tok)

    def _feed_active(self, chunk: str) -> None:
        if not chunk:
            return
        if self.in_alt:
            self.alt_stream.feed(chunk)
        else:
            self.main_stream.feed(chunk)


def resolve_rgb(color: str, default: tuple[int, int, int], dim: bool = False) -> tuple[int, int, int]:
    if not color or color == "default":
        rgb = default
    elif color in ANSI_COLORS:
        rgb = ANSI_COLORS[color]
    elif len(color) == 6:
        try:
            rgb = (int(color[0:2], 16), int(color[2:4], 16), int(color[4:6], 16))
        except ValueError:
            rgb = default
    else:
        rgb = default
    if dim:
        return (
            int(rgb[0] * 0.52 + BG_COLOR[0] * 0.48),
            int(rgb[1] * 0.52 + BG_COLOR[1] * 0.48),
            int(rgb[2] * 0.52 + BG_COLOR[2] * 0.48),
        )
    return rgb


class TerminalRenderer:
    """Renders a TerminalEmulator frame to a crisp dark macOS-style PIL image."""

    def __init__(self, cols: int, rows: int, title: str = "subhop - interactive account switcher") -> None:
        self.cols = cols
        self.rows = rows
        self.title = title
        self.font_reg = load_font(FONT_CANDIDATES_REGULAR, 13)
        self.font_bold = load_font(FONT_CANDIDATES_BOLD, 13)
        self.font_title = load_font(FONT_CANDIDATES_REGULAR, 12)

        bbox = self.font_reg.getbbox("M")
        self.cell_w = max(8, bbox[2] - bbox[0])
        self.cell_h = 18
        self.pad_x = 18
        self.pad_y = 14
        self.title_h = 34
        self.width = self.pad_x * 2 + self.cols * self.cell_w
        self.height = self.title_h + self.pad_y * 2 + self.rows * self.cell_h

    def render(self, term: TerminalEmulator) -> Image.Image:
        img = Image.new("RGB", (self.width, self.height), BG_COLOR)
        draw = ImageDraw.Draw(img)

        # Title bar and subtle border.
        draw.rectangle([0, 0, self.width - 1, self.title_h], fill=TITLEBAR_BG)
        draw.line([0, self.title_h, self.width - 1, self.title_h], fill=BORDER_COLOR, width=1)
        draw.rectangle([0, 0, self.width - 1, self.height - 1], outline=BORDER_COLOR, width=1)

        # Window traffic lights.
        dot_y = self.title_h // 2
        for idx, color in enumerate(((239, 68, 68), (245, 158, 11), (16, 185, 129))):
            cx = 22 + idx * 18
            draw.ellipse([cx - 5, dot_y - 5, cx + 5, dot_y + 5], fill=color)

        # Centered window title.
        tb = draw.textbbox((0, 0), self.title, font=self.font_title)
        tw = tb[2] - tb[0]
        th = tb[3] - tb[1]
        draw.text(((self.width - tw) // 2, (self.title_h - th) // 2 - 1), self.title, font=self.font_title, fill=TITLE_TEXT)

        screen = term.screen
        origin_y = self.title_h + self.pad_y

        for row in range(self.rows):
            line = screen.buffer[row]
            y0 = origin_y + row * self.cell_h
            for col in range(self.cols):
                char = line[col]
                ch = char.data
                x0 = self.pad_x + col * self.cell_w

                fg_rgb = resolve_rgb(char.fg, FG_DEFAULT, dim=bool(char.italics))
                if getattr(char, "dim", False) or char.fg == "brightblack":
                    fg_rgb = resolve_rgb(char.fg if char.fg != "default" else "white", FG_DEFAULT, dim=True)
                bg_rgb = resolve_rgb(char.bg, BG_COLOR)

                if char.reverse:
                    fg_rgb, bg_rgb = BG_COLOR, FG_DEFAULT

                if bg_rgb != BG_COLOR:
                    draw.rectangle([x0, y0, x0 + self.cell_w, y0 + self.cell_h], fill=bg_rgb)

                if not ch or ch == " ":
                    continue

                # Render quota bar cells as seamless crisp rectangles.
                if ch == "█":
                    draw.rectangle([x0, y0 + 3, x0 + self.cell_w, y0 + self.cell_h - 4], fill=fg_rgb)
                    continue
                if ch == "░":
                    draw.rectangle([x0, y0 + 3, x0 + self.cell_w, y0 + self.cell_h - 4], fill=TRACK_COLOR)
                    continue
                if ch == "─":
                    ym = y0 + self.cell_h // 2
                    draw.line([x0, ym, x0 + self.cell_w, ym], fill=BORDER_COLOR, width=1)
                    continue

                font = self.font_bold if char.bold else self.font_reg
                draw.text((x0, y0 + 1), ch, font=font, fill=fg_rgb)

        # Draw block cursor when visible on main screen.
        if term.show_cursor and not term.in_alt:
            cx = self.pad_x + min(screen.cursor.x, self.cols - 1) * self.cell_w
            cy = origin_y + min(screen.cursor.y, self.rows - 1) * self.cell_h
            draw.rectangle([cx, cy + 2, cx + self.cell_w - 1, cy + self.cell_h - 3], fill=(161, 161, 170))

        return img


def set_pty_size(fd: int, cols: int, rows: int) -> None:
    winsize = struct.pack("HHHH", rows, cols, 0, 0)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, winsize)


def drain_pty(master_fd: int, term: TerminalEmulator, wait_s: float, idle_s: float = 0.08) -> None:
    deadline = time.monotonic() + wait_s
    last_data = time.monotonic()
    while time.monotonic() < deadline:
        rem = min(0.03, max(0.0, deadline - time.monotonic()))
        rlist, _, _ = select.select([master_fd], [], [], rem)
        if rlist:
            try:
                chunk = os.read(master_fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            term.feed_text(chunk.decode("utf-8", errors="replace"))
            last_data = time.monotonic()
        elif time.monotonic() - last_data >= idle_s:
            break


def wait_for_text(master_fd: int, term: TerminalEmulator, needle: str, timeout_s: float = 4.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if needle in term.text():
            drain_pty(master_fd, term, 0.12, idle_s=0.05)
            return True
        rlist, _, _ = select.select([master_fd], [], [], 0.04)
        if rlist:
            try:
                chunk = os.read(master_fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            term.feed_text(chunk.decode("utf-8", errors="replace"))
    return needle in term.text()


def run_interactive_pty(
    cmd: list[str],
    env: dict[str, str],
    term: TerminalEmulator,
    renderer: TerminalRenderer,
    frames: list[tuple[Image.Image, int]],
) -> None:
    master_fd, slave_fd = pty.openpty()
    set_pty_size(slave_fd, COLS, ROWS)
    proc = subprocess.Popen(
        cmd,
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        env=env,
        close_fds=True,
    )
    os.close(slave_fd)

    def snap(duration_ms: int) -> None:
        frames.append((renderer.render(term), duration_ms))

    try:
        # 1. Initial All tab + wait for background rex pane probe badge.
        wait_for_text(master_fd, term, "subhop", timeout_s=4.0)
        wait_for_text(master_fd, term, "2 agy panes", timeout_s=3.0)
        snap(1350)

        # 2. Browse provider tabs: All -> Claude -> Antigravity -> Codex -> All.
        for hold_ms in (800, 950, 850, 700):
            os.write(master_fd, b"\t")
            drain_pty(master_fd, term, 0.35, idle_s=0.06)
            snap(hold_ms)

        # 3. Exercise live fuzzy filter '/' if supported by this binary (v0.4.0+).
        before_slash = term.text()
        os.write(master_fd, b"/")
        drain_pty(master_fd, term, 0.25, idle_s=0.06)
        if term.text() != before_slash:
            snap(300)
            for ch in "alice":
                os.write(master_fd, ch.encode("ascii"))
                drain_pty(master_fd, term, 0.16, idle_s=0.04)
                snap(130)
            snap(1000)
            os.write(master_fd, b"\x1b")
            drain_pty(master_fd, term, 0.25, idle_s=0.06)
            snap(600)

        # 4. Tab to Claude (work active at 48%, alice at 96%) and switch to best!
        os.write(master_fd, b"\t")
        drain_pty(master_fd, term, 0.25, idle_s=0.06)
        snap(800)

        if "b best" in term.text():
            os.write(master_fd, b"b")
        else:
            # Fallback for binaries without 'b' in picker: select slot 1 (alice) and press Enter.
            os.write(master_fd, b"1")
            drain_pty(master_fd, term, 0.25, idle_s=0.06)
            snap(450)
            os.write(master_fd, b"\r")

        exit_deadline = time.monotonic() + 8.0
        while time.monotonic() < exit_deadline:
            rlist, _, _ = select.select([master_fd], [], [], 0.05)
            if rlist:
                try:
                    chunk = os.read(master_fd, 4096)
                except OSError:
                    break
                if chunk:
                    term.feed_text(chunk.decode("utf-8", errors="replace"))
            if proc.poll() is not None:
                drain_pty(master_fd, term, 0.2, idle_s=0.05)
                break

        if proc.poll() is None:
            raise RuntimeError(f"interactive {' '.join(cmd)} timed out; in_alt={term.in_alt} screen:\n{term.text()}")
        rc = proc.wait(timeout=3)
        if rc != 0:
            raise RuntimeError(f"interactive {' '.join(cmd)} exited with {rc}:\n{term.text()}")
        snap(900)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
        os.close(master_fd)


def run_command_in_pty(
    cmd: list[str],
    env: dict[str, str],
    term: TerminalEmulator,
    renderer: TerminalRenderer | None = None,
    frames: list[tuple[Image.Image, int]] | None = None,
) -> None:
    master_fd, slave_fd = pty.openpty()
    set_pty_size(slave_fd, COLS, ROWS)
    proc = subprocess.Popen(
        cmd,
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        env=env,
        close_fds=True,
    )
    os.close(slave_fd)
    answered_reload = False
    cmd_output = ""
    try:
        while True:
            rlist, _, _ = select.select([master_fd], [], [], 0.05)
            if rlist:
                try:
                    chunk = os.read(master_fd, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                decoded = chunk.decode("utf-8", errors="replace")
                cmd_output += decoded
                term.feed_text(decoded)
            if not answered_reload and "[Y/n]" in cmd_output:
                answered_reload = True
                if renderer is not None and frames is not None:
                    frames.append((renderer.render(term), 600))
                os.write(master_fd, b"n\n")
            elif proc.poll() is not None:
                drain_pty(master_fd, term, 0.15, idle_s=0.05)
                break
        rc = proc.wait(timeout=5)
        if rc != 0:
            raise RuntimeError(f"command {' '.join(cmd)} exited with {rc}:\n{term.text()}")
    finally:
        os.close(master_fd)


def type_prompt_command(
    term: TerminalEmulator,
    renderer: TerminalRenderer,
    frames: list[tuple[Image.Image, int]],
    cmd_text: str,
) -> None:
    term.feed_text("\x1b[32m$\x1b[0m ")
    frames.append((renderer.render(term), 320))
    for ch in cmd_text:
        term.feed_text(ch)
        frames.append((renderer.render(term), 50))
    frames.append((renderer.render(term), 280))
    term.feed_text("\r\n")


def save_gif(frames: list[tuple[Image.Image, int]], out_path: Path) -> None:
    if not frames:
        raise RuntimeError("no frames captured")
    # Build a shared adaptive palette across key frames to keep file size small and colors crisp.
    sample_stride = max(1, len(frames) // 12)
    samples = [img for img, _ in frames[::sample_stride]]
    strip = Image.new("RGB", (samples[0].width, samples[0].height * len(samples)))
    for i, s in enumerate(samples):
        strip.paste(s, (0, i * samples[0].height))
    palette_img = strip.quantize(colors=256, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)

    quantized = [
        img.quantize(palette=palette_img, dither=Image.Dither.NONE)
        for img, _ in frames
    ]
    durations = [ms for _, ms in frames]

    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_suffix(".gif.tmp")
    quantized[0].save(
        tmp_path,
        format="GIF",
        save_all=True,
        append_images=quantized[1:],
        duration=durations,
        loop=0,
        optimize=True,
    )
    os.replace(tmp_path, out_path)


def build_temp_binary(repo_root: Path, tmp_dir: Path) -> Path:
    bin_path = tmp_dir / "subhop"
    subprocess.run(
        ["go", "build", "-trimpath", "-o", str(bin_path), "."],
        cwd=str(repo_root),
        check=True,
    )
    return bin_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Record a deterministic 3-provider subhop PTY demo GIF.")
    parser.add_argument("--binary", type=Path, default=None, help="Path to subhop binary (builds from repo root if omitted)")
    parser.add_argument("--out", type=Path, default=Path("docs/assets/demo.gif"), help="Output GIF path")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    out_path = args.out if args.out.is_absolute() else (repo_root / args.out)

    with tempfile.TemporaryDirectory(prefix="subhop-demo-") as tmp:
        tmp_root = Path(tmp)
        binary = args.binary.resolve() if args.binary else build_temp_binary(repo_root, tmp_root)
        env = seed_synthetic_environment(binary, tmp_root)

        term = TerminalEmulator(COLS, ROWS)
        renderer = TerminalRenderer(COLS, ROWS, title="subhop - live 3-provider account switcher")
        frames: list[tuple[Image.Image, int]] = []

        # Scene 1-4: Interactive 3-provider TUI picker + tabs + fuzzy filter + switch to best.
        type_prompt_command(term, renderer, frames, "subhop")
        run_interactive_pty([str(binary)], env, term, renderer, frames)

        # Scene 5: Switch Antigravity to best healthy account (8% -> 94%).
        type_prompt_command(term, renderer, frames, "subhop best agy")
        run_command_in_pty([str(binary), "best", "agy", "--color"], env, term, renderer, frames)
        frames.append((renderer.render(term), 950))

        # Scene 6: Instant 0ms cache-only statusline across all 3 providers.
        type_prompt_command(term, renderer, frames, "subhop statusline")
        run_command_in_pty([str(binary), "statusline", "--color"], env, term)
        frames.append((renderer.render(term), 1050))

        # Scene 7: 3-provider status summary showing switched active accounts + bars.
        type_prompt_command(term, renderer, frames, "subhop status")
        run_command_in_pty([str(binary), "status", "--color"], env, term)
        frames.append((renderer.render(term), 2400))

        save_gif(frames, out_path)

    size_kb = out_path.stat().st_size / 1024.0
    print(f"Wrote {out_path} ({len(frames)} frames, {size_kb:.1f} KiB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
