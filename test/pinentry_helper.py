#!/usr/bin/env python3
"""Minimal Assuan pinentry helper for automated GnuPG smartcard testing.

Usage (via wrapper script configured in gpg-agent.conf as `pinentry-program`):
    pinentry_helper.py <state_json_path> <events_jsonl_path>
"""

from __future__ import annotations

import json
import os
import sys
import urllib.parse
from datetime import datetime
from pathlib import Path


def _unescape(text: str) -> str:
    return urllib.parse.unquote(text)


def _escape_assuan_data(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _select_pin(state_path: Path, desc: str, prompt: str, error: str) -> tuple[str, str]:
    """Read state JSON, pick the appropriate PIN, and return (pin, source_tag)."""
    if not state_path.exists():
        return "", "missing-state"

    data = json.loads(state_path.read_text(encoding="utf-8"))
    queue = data.get("queue")
    if isinstance(queue, list) and queue:
        pin = str(queue.pop(0))
        data["queue"] = queue
        tmp = state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(state_path)
        return pin, "queue"

    combined = f"{desc}\n{prompt}".lower()
    if (
        "new " in combined
        or "new:" in combined
        or "re-enter" in combined
        or "repeat" in combined
        or "again" in combined
    ):
        return str(data.get("new_pin", data.get("user_pin", ""))), "role:new_pin"
    if "reset code" in combined:
        return str(data.get("reset_code", "")), "role:reset_code"
    if "admin pin" in combined or "admin" in combined:
        return str(data.get("admin_pin", "")), "role:admin_pin"
    return str(data.get("user_pin", "")), "role:user_pin"


def _record_event(events_path: Path, event: dict) -> None:
    try:
        with events_path.open("a", encoding="utf-8") as fp:
            fp.write(json.dumps(event, ensure_ascii=False) + "\n")
    except OSError:
        pass


def main() -> int:
    if len(sys.argv) < 3:
        sys.stderr.write("Usage: pinentry_helper.py <state_json> <events_jsonl>\n")
        return 2

    state_path = Path(sys.argv[1])
    events_path = Path(sys.argv[2])

    desc = ""
    prompt = ""
    error = ""
    repeat_requested = False
    getpin_count = 0

    def reply(line: str) -> None:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()

    reply("OK Pleased to meet you")

    for raw_line in sys.stdin:
        line = raw_line.rstrip("\r\n")
        if not line:
            continue
        parts = line.split(" ", 1)
        cmd = parts[0].upper()
        arg = parts[1] if len(parts) > 1 else ""

        if cmd == "SETDESC":
            desc = _unescape(arg)
            reply("OK")
        elif cmd == "SETPROMPT":
            prompt = _unescape(arg)
            reply("OK")
        elif cmd == "SETERROR":
            error = _unescape(arg)
            reply("OK")
        elif cmd == "SETREPEAT":
            repeat_requested = True
            reply("OK")
        elif cmd == "RESET":
            desc = ""
            prompt = ""
            error = ""
            repeat_requested = False
            reply("OK")
        elif cmd == "GETINFO":
            if arg == "pid":
                reply(f"D {os.getpid()}")
                reply("OK")
            elif arg == "version":
                reply("D 1.0-pico-test")
                reply("OK")
            else:
                reply("OK")
        elif cmd == "GETPIN":
            getpin_count += 1
            pin, source = _select_pin(state_path, desc, prompt, error)
            _record_event(
                events_path,
                {
                    "ts": datetime.now().isoformat(timespec="milliseconds"),
                    "cmd": "GETPIN",
                    "count": getpin_count,
                    "desc": desc,
                    "prompt": prompt,
                    "error": error,
                    "repeat": repeat_requested,
                    "source": source,
                    "pin_len": len(pin),
                },
            )
            if getpin_count > 6:
                reply("ERR 83886179 Operation cancelled")
                continue
            reply(f"D {_escape_assuan_data(pin)}")
            if repeat_requested:
                reply("S PIN_REPEATED")
            reply("OK")
            # Clear transient prompt state
            error = ""
            repeat_requested = False
        elif cmd in ("CONFIRM", "MESSAGE"):
            _record_event(
                events_path,
                {
                    "ts": datetime.now().isoformat(timespec="milliseconds"),
                    "cmd": cmd,
                    "desc": desc,
                },
            )
            reply("OK")
        elif cmd == "BYE":
            reply("OK closing connection")
            break
        else:
            reply("OK")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
