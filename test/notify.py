"""Audio chimes and visual banners for interactive token prompts."""

from __future__ import annotations

import math
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unicodedata
import wave
from pathlib import Path
from typing import Iterable, Sequence

# ANSI color helpers
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
BLUE = "\033[34m"
MAGENTA = "\033[35m"
CYAN = "\033[36m"
BG_YELLOW = "\033[43m"
BLACK = "\033[30m"

SOUND_DIR = Path(tempfile.gettempdir()) / "pico-fido2-test-sounds"


def _display_width(text: str) -> int:
    width = 0
    for ch in text:
        width += 2 if unicodedata.east_asian_width(ch) in ("F", "W") else 1
    return width


def _box_line(inner: str, box_width: int = 66) -> str:
    pad = max(0, box_width - _display_width(inner))
    return f"║{inner}{' ' * pad}║"


def _synthesize_wav(
    path: Path,
    notes: Sequence[tuple[float, float, float]],
    sample_rate: int = 44100,
    volume: float = 0.45,
) -> Path:
    """Synthesize a sequence of (freq_hz, duration_sec, gap_sec) into a 16-bit mono WAV."""
    path.parent.mkdir(parents=True, exist_ok=True)
    frames = bytearray()
    for freq, dur, gap in notes:
        n_samples = int(sample_rate * dur)
        fade = max(1, int(sample_rate * 0.012))
        for i in range(n_samples):
            env = 1.0
            if i < fade:
                env = i / fade
            elif i > n_samples - fade:
                env = (n_samples - i) / fade
            # Fundamental + gentle 2nd harmonic for a clear chime tone
            t = i / sample_rate
            sample = (
                0.80 * math.sin(2.0 * math.pi * freq * t)
                + 0.20 * math.sin(2.0 * math.pi * (freq * 2.0) * t)
            )
            val = int(max(-1.0, min(1.0, sample * volume * env)) * 32767)
            frames.extend(struct.pack("<h", val))
        gap_samples = int(sample_rate * gap)
        if gap_samples > 0:
            frames.extend(b"\x00\x00" * gap_samples)

    with wave.open(str(path), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(bytes(frames))
    return path


class Notifier:
    """Plays synthesized chimes and prints eye-catching banners for user actions."""

    def __init__(self, enabled: bool = True) -> None:
        self.enabled = enabled
        self.player_cmd: list[str] | None = self._detect_player()
        self._sounds: dict[str, Path] = {}
        if self.enabled:
            self._prepare_sounds()

    @staticmethod
    def _detect_player() -> list[str] | None:
        candidates: list[list[str]] = [
            ["pw-play"],
            ["paplay"],
            ["aplay", "-q"],
            ["ffplay", "-nodisp", "-autoexit", "-loglevel", "quiet"],
            ["canberra-gtk-play", "-f"],
        ]
        for cmd in candidates:
            if shutil.which(cmd[0]):
                return cmd
        return None

    def _prepare_sounds(self) -> None:
        patterns: dict[str, list[tuple[float, float, float]]] = {
            # Rising two-tone chime: clearly signals "press button now!"
            "touch": [(880.0, 0.13, 0.04), (1174.66, 0.18, 0.0)],
            # Three-tone attention alert: USB replug or manual confirmation
            "action": [(659.25, 0.12, 0.05), (880.0, 0.12, 0.05), (1046.5, 0.20, 0.0)],
            # Pleasant major arpeggio: all tests passed
            "pass": [
                (523.25, 0.10, 0.03),
                (659.25, 0.10, 0.03),
                (783.99, 0.10, 0.03),
                (1046.50, 0.25, 0.0),
            ],
            # Descending two-tone: test failed
            "fail": [(440.0, 0.18, 0.05), (311.13, 0.30, 0.0)],
        }
        for name, notes in patterns.items():
            wav_path = SOUND_DIR / f"{name}.wav"
            try:
                self._sounds[name] = _synthesize_wav(wav_path, notes)
            except OSError:
                pass

    @property
    def backend_description(self) -> str:
        if not self.enabled:
            return "disabled (--no-sound)"
        if self.player_cmd:
            return f"{self.player_cmd[0]} + terminal bell"
        return "terminal bell only (no audio player found)"

    def play(self, kind: str, blocking: bool = False) -> None:
        """Play a sound cue ('touch', 'action', 'pass', 'fail')."""
        if not self.enabled:
            return

        # Always send terminal bell as an extra fallback
        try:
            sys.stdout.write("\a")
            sys.stdout.flush()
        except OSError:
            pass

        wav = self._sounds.get(kind)
        if not wav or not self.player_cmd:
            return

        cmd = [*self.player_cmd, str(wav)]
        try:
            if blocking:
                subprocess.run(
                    cmd,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                    check=False,
                )
            else:
                subprocess.Popen(
                    cmd,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
        except Exception:
            pass

    def prompt_touch(self, context: str, log_fn=None) -> None:
        """Display a bright banner and play the touch chime."""
        self.play("touch", blocking=False)
        w = 66
        border = "═" * w
        lines = [
            "",
            f"{BOLD}{YELLOW}╔{border}╗{RESET}",
            f"{BOLD}{YELLOW}{_box_line('  >>>  トークンの BOOT ボタンを押してください！（LED 黄色点滅） <<<', w)}{RESET}",
            f"{BOLD}{YELLOW}{_box_line('       15秒以内に押して離してください', w)}{RESET}",
            f"{BOLD}{YELLOW}{_box_line(f'       操作: {context}', w)}{RESET}",
            f"{BOLD}{YELLOW}╚{border}╝{RESET}",
            "",
        ]
        msg = "\n".join(lines)
        if log_fn:
            log_fn(msg)
        else:
            print(msg, flush=True)

    def prompt_action(self, title: str, details: Iterable[str], log_fn=None) -> None:
        """Display a cyan action banner (e.g. USB replug) and play the action chime."""
        self.play("action", blocking=False)
        w = 66
        border = "═" * w
        lines = [
            "",
            f"{BOLD}{CYAN}╔{border}╗{RESET}",
            f"{BOLD}{CYAN}{_box_line(f'  [操作が必要です] {title}', w)}{RESET}",
        ]
        for line in details:
            lines.append(f"{BOLD}{CYAN}{_box_line(f'   {line}', w)}{RESET}")
        lines.append(f"{BOLD}{CYAN}╚{border}╝{RESET}")
        lines.append("")
        msg = "\n".join(lines)
        if log_fn:
            log_fn(msg)
        else:
            print(msg, flush=True)
