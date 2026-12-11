"""Logging, subprocess/PTY execution, and test-suite bookkeeping."""

from __future__ import annotations

import errno
import os
import pty
import re
import select
import shlex
import signal
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable, Sequence

from notify import BOLD, CYAN, DIM, GREEN, MAGENTA, RED, RESET, YELLOW

ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


class TeeLogger:
    """Writes colorized messages to stdout and timestamped plain text to a log file."""

    def __init__(self, log_dir: Path, verbose: bool = False) -> None:
        log_dir.mkdir(parents=True, exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.log_path = log_dir / f"test_{ts}.log"
        self.verbose = verbose
        self._fp = self.log_path.open("w", encoding="utf-8", buffering=1)

        latest = log_dir / "latest.log"
        try:
            if latest.is_symlink() or latest.exists():
                latest.unlink()
            latest.symlink_to(self.log_path.name)
        except OSError:
            pass

    def close(self) -> None:
        try:
            self._fp.close()
        except OSError:
            pass

    def _ts(self) -> str:
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]

    def file_only(self, text: str) -> None:
        plain = strip_ansi(text)
        for line in plain.splitlines() or [""]:
            self._fp.write(f"[{self._ts()}] {line}\n")

    def info(self, text: str) -> None:
        print(text, flush=True)
        self.file_only(text)

    def debug(self, text: str) -> None:
        self.file_only(text)
        if self.verbose:
            print(f"{DIM}{text}{RESET}", flush=True)

    def section(self, title: str) -> None:
        bar = "=" * 70
        self.info(f"\n{BOLD}{CYAN}{bar}\n  {title}\n{bar}{RESET}")

    def step(self, name: str) -> None:
        self.info(f"\n{BOLD}{MAGENTA}▶ {name}{RESET}")


@dataclass
class CommandResult:
    argv: list[str]
    returncode: int
    stdout: str
    stderr: str
    elapsed_sec: float


@dataclass
class PtyRule:
    """Matches a regex in PTY output and sends a response and/or triggers a callback."""

    pattern: str
    send: str | None = None
    callback: Callable[[str], None] | None = None
    once: bool = False
    delay_sec: float = 0.08
    _regex: re.Pattern[str] = field(init=False, repr=False)
    _fired: bool = field(default=False, init=False, repr=False)

    def __post_init__(self) -> None:
        self._regex = re.compile(self.pattern, re.IGNORECASE)


def run_cmd(
    argv: Sequence[str],
    logger: TeeLogger,
    *,
    input_data: str | bytes | None = None,
    env: dict[str, str] | None = None,
    cwd: str | Path | None = None,
    timeout: float = 30.0,
    check: bool = False,
) -> CommandResult:
    """Run a subprocess, recording full argv/env/output/exit code into the log."""
    cmd_list = [str(a) for a in argv]
    cmd_str = shlex.join(cmd_list)
    logger.debug(f"$ {cmd_str}" + (f"  (cwd={cwd})" if cwd else ""))

    run_env = os.environ.copy()
    if env:
        run_env.update(env)
        overrides = ", ".join(f"{k}={v}" for k, v in env.items())
        logger.file_only(f"  env overrides: {overrides}")

    t0 = time.monotonic()
    try:
        if isinstance(input_data, bytes):
            proc = subprocess.run(
                cmd_list,
                input=input_data,
                capture_output=True,
                env=run_env,
                cwd=str(cwd) if cwd else None,
                timeout=timeout,
            )
            stdout = proc.stdout.decode("utf-8", errors="replace")
            stderr = proc.stderr.decode("utf-8", errors="replace")
        else:
            proc = subprocess.run(
                cmd_list,
                input=input_data,
                text=True,
                capture_output=True,
                env=run_env,
                cwd=str(cwd) if cwd else None,
                timeout=timeout,
            )
            stdout = proc.stdout or ""
            stderr = proc.stderr or ""
        rc = proc.returncode
    except subprocess.TimeoutExpired as exc:
        elapsed = time.monotonic() - t0
        stdout = (
            exc.stdout.decode("utf-8", errors="replace")
            if isinstance(exc.stdout, bytes)
            else (exc.stdout or "")
        )
        stderr = (
            exc.stderr.decode("utf-8", errors="replace")
            if isinstance(exc.stderr, bytes)
            else (exc.stderr or "")
        )
        logger.file_only(f"  TIMEOUT after {elapsed:.2f}s")
        if stdout:
            logger.file_only(f"  [stdout]\n{stdout}")
        if stderr:
            logger.file_only(f"  [stderr]\n{stderr}")
        raise RuntimeError(f"Command timed out ({timeout}s): {cmd_str}") from exc

    elapsed = time.monotonic() - t0
    logger.file_only(f"  exit={rc} ({elapsed:.2f}s)")
    if stdout:
        logger.file_only(f"  [stdout]\n{stdout.rstrip()}")
        if logger.verbose:
            print(f"{DIM}{stdout.rstrip()}{RESET}", flush=True)
    if stderr:
        logger.file_only(f"  [stderr]\n{stderr.rstrip()}")
        if logger.verbose:
            print(f"{DIM}{stderr.rstrip()}{RESET}", flush=True)

    res = CommandResult(
        argv=cmd_list,
        returncode=rc,
        stdout=stdout,
        stderr=stderr,
        elapsed_sec=elapsed,
    )
    if check and rc != 0:
        raise RuntimeError(
            f"Command failed (exit={rc}): {cmd_str}\n"
            f"stdout: {stdout.strip()}\nstderr: {stderr.strip()}"
        )
    return res


def run_pty(
    argv: Sequence[str],
    logger: TeeLogger,
    rules: Sequence[PtyRule] = (),
    *,
    env: dict[str, str] | None = None,
    cwd: str | Path | None = None,
    timeout: float = 30.0,
    check: bool = False,
    on_start: Callable[[], None] | None = None,
) -> CommandResult:
    """Run an interactive command attached to a PTY, responding to prompts via rules."""
    cmd_list = [str(a) for a in argv]
    cmd_str = shlex.join(cmd_list)
    logger.debug(f"$ [pty] {cmd_str}" + (f"  (cwd={cwd})" if cwd else ""))

    run_env = os.environ.copy()
    run_env.setdefault("TERM", "dumb")
    if env:
        run_env.update(env)
        overrides = ", ".join(f"{k}={v}" for k, v in env.items())
        logger.file_only(f"  env overrides: {overrides}")

    master_fd, slave_fd = pty.openpty()
    t0 = time.monotonic()
    proc = subprocess.Popen(
        cmd_list,
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        env=run_env,
        cwd=str(cwd) if cwd else None,
        close_fds=True,
        start_new_session=True,
    )
    os.close(slave_fd)

    if on_start:
        on_start()

    full_output: list[str] = []
    # Rolling buffer of unmatched text since the last rule match
    unmatched_buf = ""

    try:
        while True:
            remaining = timeout - (time.monotonic() - t0)
            if remaining <= 0:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except OSError:
                    pass
                proc.wait(timeout=5)
                transcript = "".join(full_output)
                logger.file_only(f"  [pty TIMEOUT after {timeout}s]\n{transcript}")
                raise RuntimeError(
                    f"Interactive command timed out ({timeout}s): {cmd_str}\n"
                    f"output:\n{transcript.strip()}"
                )

            rlist, _, _ = select.select([master_fd], [], [], min(0.25, remaining))
            if rlist:
                try:
                    chunk = os.read(master_fd, 4096)
                except OSError as exc:
                    if exc.errno == errno.EIO:
                        chunk = b""
                    else:
                        raise
                if not chunk:
                    break
                text = chunk.decode("utf-8", errors="replace")
                full_output.append(text)
                unmatched_buf += text
                if logger.verbose:
                    sys.stdout.write(f"{DIM}{text}{RESET}")
                    sys.stdout.flush()

                # Evaluate rules against unmatched buffer
                for rule in rules:
                    if rule.once and rule._fired:
                        continue
                    m = rule._regex.search(unmatched_buf)
                    if m:
                        rule._fired = True
                        matched_text = m.group(0)
                        # Advance buffer past the match so it doesn't re-trigger
                        unmatched_buf = unmatched_buf[m.end() :]
                        if rule.callback:
                            rule.callback(matched_text)
                        if rule.send is not None:
                            if rule.delay_sec > 0:
                                time.sleep(rule.delay_sec)
                            os.write(master_fd, rule.send.encode("utf-8"))
                            # Mask secret-looking responses in log? Log length only for PINs
                            logger.file_only(
                                f"  [pty matched {rule.pattern!r} -> sent {len(rule.send)} byte(s)]"
                            )
                        break
            else:
                if proc.poll() is not None:
                    # Drain any remaining bytes
                    while True:
                        r2, _, _ = select.select([master_fd], [], [], 0.05)
                        if not r2:
                            break
                        try:
                            chunk = os.read(master_fd, 4096)
                        except OSError:
                            break
                        if not chunk:
                            break
                        full_output.append(chunk.decode("utf-8", errors="replace"))
                    break
    finally:
        try:
            os.close(master_fd)
        except OSError:
            pass

    rc = proc.wait(timeout=10)
    elapsed = time.monotonic() - t0
    transcript = "".join(full_output)
    logger.file_only(f"  [pty exit={rc} ({elapsed:.2f}s)]")
    if transcript:
        logger.file_only(f"  [pty output]\n{transcript.rstrip()}")

    res = CommandResult(
        argv=cmd_list,
        returncode=rc,
        stdout=transcript,
        stderr="",
        elapsed_sec=elapsed,
    )
    if check and rc != 0:
        raise RuntimeError(
            f"Interactive command failed (exit={rc}): {cmd_str}\n"
            f"output:\n{transcript.strip()}"
        )
    return res


@dataclass
class TestRecord:
    suite: str
    name: str
    status: str  # PASS, FAIL, SKIP
    elapsed_sec: float
    detail: str = ""


class TestTracker:
    """Runs named test cases, catches failures, and prints a summary table."""

    def __init__(self, logger: TeeLogger, stop_on_fail: bool = False) -> None:
        self.logger = logger
        self.stop_on_fail = stop_on_fail
        self.records: list[TestRecord] = []

    def run_test(
        self,
        suite: str,
        name: str,
        fn: Callable[[], str | None],
    ) -> bool:
        self.logger.step(f"[{suite}] {name}")
        t0 = time.monotonic()
        try:
            detail = fn() or ""
            elapsed = time.monotonic() - t0
            self.records.append(TestRecord(suite, name, "PASS", elapsed, detail))
            suffix = f" ({detail})" if detail else ""
            self.logger.info(f"  {BOLD}{GREEN}[PASS]{RESET} {name}{suffix} [{elapsed:.1f}s]")
            return True
        except KeyboardInterrupt:
            raise
        except Exception as exc:
            elapsed = time.monotonic() - t0
            msg = str(exc)
            self.records.append(TestRecord(suite, name, "FAIL", elapsed, msg))
            self.logger.info(f"  {BOLD}{RED}[FAIL]{RESET} {name} [{elapsed:.1f}s]")
            for line in msg.splitlines():
                self.logger.info(f"    {RED}{line}{RESET}")
            if self.stop_on_fail:
                raise
            return False

    def skip_test(self, suite: str, name: str, reason: str) -> None:
        self.records.append(TestRecord(suite, name, "SKIP", 0.0, reason))
        self.logger.info(f"  {BOLD}{YELLOW}[SKIP]{RESET} [{suite}] {name} — {reason}")

    @property
    def failed_count(self) -> int:
        return sum(1 for r in self.records if r.status == "FAIL")

    @property
    def passed_count(self) -> int:
        return sum(1 for r in self.records if r.status == "PASS")

    @property
    def skipped_count(self) -> int:
        return sum(1 for r in self.records if r.status == "SKIP")

    def print_summary(self) -> None:
        self.logger.section("テスト結果サマリー")
        for rec in self.records:
            color = (
                GREEN if rec.status == "PASS" else RED if rec.status == "FAIL" else YELLOW
            )
            line = f"  {BOLD}{color}[{rec.status:4s}]{RESET} [{rec.suite:<9s}] {rec.name} ({rec.elapsed_sec:.1f}s)"
            self.logger.info(line)
            if rec.status == "FAIL" and rec.detail:
                first_line = rec.detail.splitlines()[0]
                self.logger.info(f"         {RED}-> {first_line}{RESET}")

        total = len(self.records)
        self.logger.info(
            f"\n合計: {total} 件  "
            f"{GREEN}PASS: {self.passed_count}{RESET}  "
            f"{RED}FAIL: {self.failed_count}{RESET}  "
            f"{YELLOW}SKIP: {self.skipped_count}{RESET}"
        )
        self.logger.info(f"詳細ログ: {self.logger.log_path}")
