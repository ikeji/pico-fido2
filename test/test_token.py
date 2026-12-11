#!/usr/bin/env python3
"""Interactive end-to-end test suite for the custom RP2350 pico-fido2 token.

Covers:
  - FIDO2: factory reset, PIN setup/change/wrong-PIN retry, ES256 & EdDSA
           credential creation & assertion, resident key listing & deletion
  - SSH  : ed25519-sk resident + verify-required key creation, ssh-keygen -K
           export to a fresh directory, ssh-keygen -Y sign & verify round-trip
  - OpenPGP (GnuPG in isolated temp GNUPGHOME):
           factory reset, Admin/User PIN change, Reset Code setup, cardholder
           name, Ed25519/Cv25519 key-attr, UIF touch policy (1/2/3 on),
           on-card key generation, file detach-sign & verify (+ tamper test),
           file encrypt & decrypt round-trip, Git commit signing & verify,
           second-PC public-key import + card stub recovery,
           User PIN lock (3x wrong) -> Reset Code unblock -> verify keys work,
           User PIN lock (3x wrong) -> Admin PIN unblock -> verify keys work.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import platform
import pty
import re
import select
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

# Allow running from repo root or test/ directory
SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from notify import BOLD, CYAN, GREEN, Notifier, RED, RESET, YELLOW  # noqa: E402
from runner import (  # noqa: E402
    PtyRule,
    TeeLogger,
    TestTracker,
    run_cmd,
    run_pty,
)

# Default test secrets (temporary; token is initialized during tests)
FIDO_PIN_1 = "123456"
FIDO_PIN_2 = "654321"
FIDO_PIN_WRONG = "000000"

PGP_DEFAULT_USER_PIN = "123456"
PGP_DEFAULT_ADMIN_PIN = "12345678"
PGP_USER_PIN_1 = "654321"
PGP_USER_PIN_2 = "246810"
PGP_USER_PIN_WRONG = "999999"
PGP_ADMIN_PIN = "87654321"
PGP_RESET_CODE = "11223344"

C_LOCALE_ENV = {"LC_ALL": "C", "LANG": "C"}


# ---------------------------------------------------------------------------
# Helpers: FIDO2 device discovery
# ---------------------------------------------------------------------------

def detect_fido2_device(
    logger: TeeLogger,
    explicit_dev: str | None = None,
    retries: int = 1,
    retry_delay: float = 0.7,
) -> str:
    """Return /dev/hidraw* path of the connected pico-fido2 token."""
    if explicit_dev:
        return explicit_dev

    last_out = ""
    for attempt in range(retries):
        res = run_cmd(["fido2-token", "-L"], logger, env=C_LOCALE_ENV)
        last_out = res.stdout.strip()
        lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
        preferred: list[str] = []
        fallback: list[str] = []
        for ln in lines:
            m = re.match(r"^(/dev/\S+):\s*(.*)$", ln)
            if not m:
                continue
            dev, desc = m.group(1), m.group(2)
            if (
                "vendor=0x1050" in desc.lower() and "product=0x0407" in desc.lower()
            ) or "pico" in desc.lower():
                preferred.append(dev)
            else:
                fallback.append(dev)
        if preferred:
            return preferred[0]
        if fallback:
            return fallback[0]
        if attempt + 1 < retries:
            time.sleep(retry_delay)

    raise RuntimeError(
        "FIDO2 デバイスが見つかりません (`fido2-token -L` の出力が空でした)。\n"
        f"出力: {last_out or '(empty)'}\n"
        "トークンが接続されているか、/dev/hidraw* の権限があるか確認してください。"
    )


def parse_fido2_info(info_text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for ln in info_text.splitlines():
        if ":" in ln:
            k, v = ln.split(":", 1)
            parsed[k.strip().lower()] = v.strip()
    return parsed


# ---------------------------------------------------------------------------
# Helpers: Isolated GnuPG environment with mock pinentry
# ---------------------------------------------------------------------------

class IsolatedGpgEnv:
    """Manages a temporary GNUPGHOME with our Assuan pinentry helper."""

    def __init__(self, base_dir: Path, name: str, logger: TeeLogger) -> None:
        self.logger = logger
        self.home = base_dir / name
        self.home.mkdir(parents=True, exist_ok=True)
        os.chmod(self.home, 0o700)

        self.state_path = self.home / "pinentry_state.json"
        self.events_path = self.home / "pinentry_events.jsonl"
        self.wrapper_path = self.home / "pinentry.sh"
        self.scd_log_path = self.home / "scdaemon.log"

        # Copy host scdaemon.conf if present so pcscd settings are respected,
        # and append debug logging so CCID/USB issues are captured in test logs.
        scd_lines: list[str] = []
        host_scd = Path.home() / ".gnupg" / "scdaemon.conf"
        if host_scd.is_file():
            scd_lines.append(host_scd.read_text(encoding="utf-8").rstrip())
            logger.debug(f"Copied host scdaemon.conf into {self.home}")
        scd_lines.extend(
            [
                "debug-level basic",
                "debug-ccid-driver",
                f"log-file {self.scd_log_path}",
            ]
        )
        (self.home / "scdaemon.conf").write_text(
            "\n".join(scd_lines) + "\n", encoding="utf-8"
        )

        helper_script = SCRIPT_DIR / "pinentry_helper.py"
        wrapper_content = (
            "#!/bin/sh\n"
            f'exec "{sys.executable}" "{helper_script}" '
            f'"{self.state_path}" "{self.events_path}"\n'
        )
        self.wrapper_path.write_text(wrapper_content, encoding="utf-8")
        os.chmod(
            self.wrapper_path,
            stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR,
        )

        # Disable PIN caching so every PIN test hits the card cleanly
        agent_conf = (
            f"pinentry-program {self.wrapper_path}\n"
            "default-cache-ttl 0\n"
            "max-cache-ttl 0\n"
            "allow-loopback-pinentry\n"
        )
        (self.home / "gpg-agent.conf").write_text(agent_conf, encoding="utf-8")

        self.set_pins(
            user_pin=PGP_DEFAULT_USER_PIN,
            admin_pin=PGP_DEFAULT_ADMIN_PIN,
            reset_code="",
            new_pin="",
        )

    @property
    def env(self) -> dict[str, str]:
        return {
            "GNUPGHOME": str(self.home),
            "LC_ALL": "C",
            "LANG": "C",
            "GPG_TTY": "",
        }

    def set_pins(
        self,
        *,
        user_pin: str | None = None,
        admin_pin: str | None = None,
        reset_code: str | None = None,
        new_pin: str | None = None,
        queue: list[str] | None = None,
    ) -> None:
        data: dict = {}
        if self.state_path.exists():
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        if user_pin is not None:
            data["user_pin"] = user_pin
        if admin_pin is not None:
            data["admin_pin"] = admin_pin
        if reset_code is not None:
            data["reset_code"] = reset_code
        if new_pin is not None:
            data["new_pin"] = new_pin
        if queue is not None:
            data["queue"] = list(queue)
        else:
            data["queue"] = []
        self.state_path.write_text(
            json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8"
        )

    def clear_events(self) -> None:
        if self.events_path.exists():
            self.events_path.unlink()

    def read_events(self) -> list[dict]:
        if not self.events_path.exists():
            return []
        events: list[dict] = []
        for ln in self.events_path.read_text(encoding="utf-8").splitlines():
            ln = ln.strip()
            if ln:
                try:
                    events.append(json.loads(ln))
                except json.JSONDecodeError:
                    pass
        return events

    def dump_scdaemon_log(self, label: str = "scdaemon.log") -> None:
        if self.scd_log_path.is_file():
            text = self.scd_log_path.read_text(encoding="utf-8", errors="replace").strip()
            if text:
                self.logger.file_only(f"  [{label}]\n{text}")

    def dump_pinentry_events(self, label: str = "pinentry_events.jsonl") -> None:
        if self.events_path.is_file():
            text = self.events_path.read_text(encoding="utf-8", errors="replace").strip()
            if text:
                self.logger.file_only(f"  [{label}]\n{text}")

    def kill_daemons(self) -> None:
        run_cmd(
            ["gpgconf", "--kill", "all"],
            self.logger,
            env=self.env,
            timeout=10.0,
            check=False,
        )
        self.dump_pinentry_events(f"{self.home.name}/pinentry_events.jsonl")
        self.dump_scdaemon_log(f"{self.home.name}/scdaemon.log")

    def reset_card_session(self) -> None:
        """Reset scdaemon card session so cached card PIN state is cleared."""
        run_cmd(
            ["gpg-connect-agent", "SCD RESET", "/bye"],
            self.logger,
            env=self.env,
            timeout=15.0,
            check=False,
        )

    def card_status(self) -> str:
        res = run_cmd(
            ["gpg", "--card-status"],
            self.logger,
            env=self.env,
            timeout=15.0,
            check=True,
        )
        return res.stdout

    def card_edit(self, commands: list[str], timeout: float = 25.0) -> str:
        script = "\n".join(commands) + "\n"
        res = run_cmd(
            [
                "gpg",
                "--command-fd",
                "0",
                "--status-fd",
                "2",
                "--no-tty",
                "--edit-card",
            ],
            self.logger,
            input_data=script,
            env=self.env,
            timeout=timeout,
            check=True,
        )
        return res.stdout + "\n" + res.stderr


def parse_pgp_pin_retries(card_status_text: str) -> tuple[int, int, int]:
    m = re.search(
        r"PIN retry counter\s*:\s*(\d+)\s+(\d+)\s+(\d+)",
        card_status_text,
        re.IGNORECASE,
    )
    if not m:
        raise RuntimeError(
            "gpg --card-status から PIN retry counter を読み取れませんでした:\n"
            + card_status_text
        )
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def parse_pgp_key_id(card_status_text: str) -> str:
    m = re.search(r"Signature key\s*\.+:\s*([0-9A-F ]+)", card_status_text)
    if not m:
        raise RuntimeError("gpg --card-status から Signature key を読み取れませんでした。")
    fpr = m.group(1).replace(" ", "").strip()
    if len(fpr) < 16 or set(fpr) == {"["}:
        raise RuntimeError(f"有効な Signature key が見つかりません: {fpr!r}")
    return fpr


# ---------------------------------------------------------------------------
# Suite 0: Pre-flight checks
# ---------------------------------------------------------------------------

def run_preflight(
    suites: set[str],
    logger: TeeLogger,
    tracker: TestTracker,
    explicit_dev: str | None,
) -> dict[str, str]:
    logger.section("0. 事前チェック (Pre-flight)")
    ctx: dict[str, str] = {}

    def check_tools() -> str:
        needed: list[str] = []
        if "fido2" in suites:
            needed.extend(["fido2-token", "fido2-cred", "fido2-assert"])
        if "ssh" in suites:
            needed.append("ssh-keygen")
        if "gpg" in suites:
            needed.extend(["gpg", "gpg-connect-agent", "gpgconf", "git"])
        missing = [t for t in needed if not shutil.which(t)]
        if missing:
            raise RuntimeError(
                f"必要なコマンドが見つかりません: {', '.join(missing)}\n"
                "例 (Debian/Ubuntu): sudo apt install fido2-tools gnupg openssh-client git"
            )
        return f"OK ({', '.join(needed)})"

    if not tracker.run_test("preflight", "必要コマンドの確認", check_tools):
        raise RuntimeError("必要なコマンドが不足しているため中断します。")

    if "fido2" in suites or "ssh" in suites:
        def check_fido_dev() -> str:
            if shutil.which("fido2-token"):
                dev = detect_fido2_device(
                    logger, explicit_dev, retries=10, retry_delay=0.5
                )
                ctx["fido_dev"] = dev
                res = run_cmd(
                    ["fido2-token", "-I", dev],
                    logger,
                    env=C_LOCALE_ENV,
                    check=True,
                )
                info = parse_fido2_info(res.stdout)
                return f"{dev} ({info.get('versions', 'unknown')})"
            return "fido2-token 未使用 (ssh のみ)"

        tracker.run_test("preflight", "FIDO2 デバイス認識", check_fido_dev)

    return ctx


# ---------------------------------------------------------------------------
# Suite 1: FIDO2 tests
# ---------------------------------------------------------------------------

def run_fido2_suite(
    ctx: dict[str, str],
    tmpdir: Path,
    logger: TeeLogger,
    notifier: Notifier,
    tracker: TestTracker,
    *,
    skip_reset: bool,
    explicit_dev: str | None,
) -> None:
    logger.section("1. FIDO2 テスト (初期化・PIN・認証・Resident Key)")
    fido_dir = tmpdir / "fido2"
    fido_dir.mkdir(parents=True, exist_ok=True)
    ctx.setdefault("fido_pin", FIDO_PIN_1)

    # 1-1. Factory reset (requires USB replug within 10s)
    if skip_reset:
        tracker.skip_test("fido2", "FIDO2 初期化 (fido2-token -R)", "--skip-reset 指定")
    else:
        def test_fido_reset() -> str:
            notifier.prompt_action(
                "FIDO2 初期化のためトークンを抜き差ししてください",
                [
                    "CTAP2 の初期化 (Reset) は電源投入後 10 秒以内のみ有効です。",
                    "1) トークンを USB から抜く",
                    "2) もう一度 USB に挿す",
                    "3) 挿したらすぐに Enter を押してください",
                    "   (直後に BOOT ボタン押下の案内が鳴ります)",
                ],
                log_fn=logger.info,
            )
            input("準備ができたら Enter を押してください > ")
            logger.info("  USB デバイスの再認識を待っています...")
            dev = detect_fido2_device(logger, explicit_dev, retries=30, retry_delay=0.3)
            ctx["fido_dev"] = dev

            run_pty(
                ["fido2-token", "-R", dev],
                logger,
                rules=[],
                env=C_LOCALE_ENV,
                timeout=30.0,
                check=True,
                on_start=lambda: notifier.prompt_touch(
                    "FIDO2 ファクトリーリセット (fido2-token -R)", log_fn=logger.info
                ),
            )

            # Give device a moment after reset
            time.sleep(1.0)
            dev = detect_fido2_device(logger, explicit_dev, retries=5, retry_delay=0.5)
            ctx["fido_dev"] = dev
            res = run_cmd(
                ["fido2-token", "-I", dev], logger, env=C_LOCALE_ENV, check=True
            )
            info = parse_fido2_info(res.stdout)
            opts = info.get("options", "")
            if "noclientpin" not in opts.lower() and "clientpin" in opts.lower():
                raise RuntimeError(f"リセット後も clientPin が有効のままです: {opts}")
            return f"reset OK ({dev}, options={opts})"

        tracker.run_test("fido2", "FIDO2 初期化 (fido2-token -R)", test_fido_reset)

    # 1-2. Set initial PIN
    def test_fido_set_pin() -> str:
        dev = ctx["fido_dev"]
        res = run_cmd(["fido2-token", "-I", dev], logger, env=C_LOCALE_ENV, check=True)
        info = parse_fido2_info(res.stdout)
        opts = info.get("options", "").lower()
        if "noclientpin" not in opts and "clientpin" in opts:
            # Already has PIN (e.g. --skip-reset)
            ctx["fido_pin"] = FIDO_PIN_2
            return "既存 PIN が設定済みのためスキップ (想定 PIN を使用)"

        run_pty(
            ["fido2-token", "-S", dev],
            logger,
            rules=[
                PtyRule(r"Enter new PIN.*?:", send=FIDO_PIN_1 + "\n", once=True),
                PtyRule(r"Enter the same PIN.*?:", send=FIDO_PIN_1 + "\n", once=True),
            ],
            env=C_LOCALE_ENV,
            timeout=25.0,
            check=True,
        )
        ctx["fido_pin"] = FIDO_PIN_1

        res2 = run_cmd(["fido2-token", "-I", dev], logger, env=C_LOCALE_ENV, check=True)
        info2 = parse_fido2_info(res2.stdout)
        retries = info2.get("pin retries", "")
        if retries != "8":
            raise RuntimeError(f"PIN 設定後の pin retries が 8 ではありません: {retries!r}")
        return f"PIN 設定完了 (retries={retries})"

    tracker.run_test("fido2", "FIDO2 PIN 設定 (fido2-token -S)", test_fido_set_pin)

    # 1-3. Wrong PIN decrements retry counter, then Change PIN restores retries to 8
    def test_fido_wrong_and_change_pin() -> str:
        dev = ctx["fido_dev"]
        cur_pin = ctx["fido_pin"]
        new_pin = FIDO_PIN_2 if cur_pin == FIDO_PIN_1 else FIDO_PIN_1

        # Intentionally enter wrong current PIN once
        wrong_res = run_pty(
            ["fido2-token", "-C", dev],
            logger,
            rules=[
                PtyRule(r"Enter current PIN.*?:", send=FIDO_PIN_WRONG + "\n", once=True),
                PtyRule(r"Enter new PIN.*?:", send=new_pin + "\n", once=True),
                PtyRule(r"Enter the same PIN.*?:", send=new_pin + "\n", once=True),
            ],
            env=C_LOCALE_ENV,
            timeout=25.0,
            check=False,
        )
        if wrong_res.returncode == 0:
            raise RuntimeError("誤った PIN で fido2-token -C が成功してしまいました！")

        info_after_wrong = parse_fido2_info(
            run_cmd(["fido2-token", "-I", dev], logger, env=C_LOCALE_ENV, check=True).stdout
        )
        retries_wrong = info_after_wrong.get("pin retries", "")
        if retries_wrong != "7":
            raise RuntimeError(
                f"誤 PIN 後の pin retries が 7 ではありません: {retries_wrong!r}"
            )

        # Now change PIN with the correct current PIN
        run_pty(
            ["fido2-token", "-C", dev],
            logger,
            rules=[
                PtyRule(r"Enter current PIN.*?:", send=cur_pin + "\n", once=True),
                PtyRule(r"Enter new PIN.*?:", send=new_pin + "\n", once=True),
                PtyRule(r"Enter the same PIN.*?:", send=new_pin + "\n", once=True),
            ],
            env=C_LOCALE_ENV,
            timeout=25.0,
            check=True,
        )
        ctx["fido_pin"] = new_pin

        info_after_ok = parse_fido2_info(
            run_cmd(["fido2-token", "-I", dev], logger, env=C_LOCALE_ENV, check=True).stdout
        )
        retries_ok = info_after_ok.get("pin retries", "")
        if retries_ok != "8":
            raise RuntimeError(
                f"PIN 変更後の pin retries が 8 に復帰していません: {retries_ok!r}"
            )
        return "誤PINで 8->7 を確認、PIN変更で 7->8 復帰を確認"

    tracker.run_test(
        "fido2", "FIDO2 誤PIN リトライ減少 & PIN 変更復帰", test_fido_wrong_and_change_pin
    )

    # 1-4 & 1-5. Credential creation + verification + assertion for ES256 and EdDSA
    rp_id = "test.pico-fido2.local"

    for alg, is_rk in [("es256", False), ("eddsa", True)]:
        cred_label = f"{alg.upper()}" + (" (resident)" if is_rk else "")

        def make_and_assert(alg=alg, is_rk=is_rk, cred_label=cred_label) -> str:
            dev = ctx["fido_dev"]
            pin = ctx["fido_pin"]
            cdh = base64.b64encode(os.urandom(32)).decode("ascii")
            uid = base64.b64encode(os.urandom(16)).decode("ascii")

            cred_in = fido_dir / f"cred_in_{alg}.txt"
            cred_out = fido_dir / f"cred_out_{alg}.txt"
            cred_ver = fido_dir / f"cred_ver_{alg}.txt"
            cred_in.write_text(
                f"{cdh}\n{rp_id}\npico-{alg}\n{uid}\n", encoding="utf-8"
            )

            cmd_m = ["fido2-cred", "-M", "-v"]
            if is_rk:
                cmd_m.append("-r")
            cmd_m.extend(["-i", str(cred_in), "-o", str(cred_out), dev, alg])

            run_pty(
                cmd_m,
                logger,
                rules=[
                    PtyRule(
                        r"Enter PIN.*?:",
                        send=pin + "\n",
                        callback=lambda _m, lbl=cred_label: notifier.prompt_touch(
                            f"FIDO2 クレデンシャル作成 ({lbl})", log_fn=logger.info
                        ),
                        once=True,
                    )
                ],
                env=C_LOCALE_ENV,
                timeout=35.0,
                check=True,
            )

            # Verify credential & extract cred_id + PEM public key
            run_cmd(
                [
                    "fido2-cred",
                    "-V",
                    "-v",
                    "-i",
                    str(cred_out),
                    "-o",
                    str(cred_ver),
                    alg,
                ],
                logger,
                env=C_LOCALE_ENV,
                check=True,
            )
            ver_lines = cred_ver.read_text(encoding="utf-8").splitlines()
            if len(ver_lines) < 3:
                raise RuntimeError(f"fido2-cred -V の出力が不正です: {ver_lines}")
            cred_id = ver_lines[0].strip()
            pub_pem = "\n".join(ver_lines[1:]) + "\n"
            pub_pem_path = fido_dir / f"pub_{alg}.pem"
            pub_pem_path.write_text(pub_pem, encoding="utf-8")

            if is_rk:
                ctx["fido_rk_cred_id"] = cred_id
            if alg == "es256":
                ctx["fido_es256_cred_id"] = cred_id
                ctx["fido_es256_pub_pem"] = str(pub_pem_path)
                ctx["fido_rp_id"] = rp_id

            # Assertion (authentication)
            assert_cdh = base64.b64encode(os.urandom(32)).decode("ascii")
            assert_in = fido_dir / f"assert_in_{alg}.txt"
            assert_out = fido_dir / f"assert_out_{alg}.txt"
            assert_in.write_text(f"{assert_cdh}\n{rp_id}\n{cred_id}\n", encoding="utf-8")

            run_pty(
                [
                    "fido2-assert",
                    "-G",
                    "-v",
                    "-i",
                    str(assert_in),
                    "-o",
                    str(assert_out),
                    dev,
                ],
                logger,
                rules=[
                    PtyRule(
                        r"Enter PIN.*?:",
                        send=pin + "\n",
                        callback=lambda _m, lbl=cred_label: notifier.prompt_touch(
                            f"FIDO2 認証署名 ({lbl})", log_fn=logger.info
                        ),
                        once=True,
                    )
                ],
                env=C_LOCALE_ENV,
                timeout=35.0,
                check=True,
            )

            # Verify assertion signature
            run_cmd(
                [
                    "fido2-assert",
                    "-V",
                    "-v",
                    "-i",
                    str(assert_out),
                    str(pub_pem_path),
                    alg,
                ],
                logger,
                env=C_LOCALE_ENV,
                check=True,
            )
            return f"cred & assert verified ({cred_label})"

        tracker.run_test(
            "fido2", f"FIDO2 鍵作成・署名・検証 ({cred_label})", make_and_assert
        )

    # 1-6. Resident key listing & deletion
    def test_fido_rk_list_and_delete() -> str:
        dev = ctx["fido_dev"]
        pin = ctx["fido_pin"]

        res_rp = run_pty(
            ["fido2-token", "-L", "-r", dev],
            logger,
            rules=[PtyRule(r"Enter PIN.*?:", send=pin + "\n", once=True)],
            env=C_LOCALE_ENV,
            timeout=25.0,
            check=True,
        )
        if rp_id not in res_rp.stdout:
            raise RuntimeError(
                f"Resident RP 一覧に {rp_id} が見つかりません:\n{res_rp.stdout}"
            )

        res_k = run_pty(
            ["fido2-token", "-L", "-k", rp_id, dev],
            logger,
            rules=[PtyRule(r"Enter PIN.*?:", send=pin + "\n", once=True)],
            env=C_LOCALE_ENV,
            timeout=25.0,
            check=True,
        )
        cred_id = ctx.get("fido_rk_cred_id", "")
        if cred_id and cred_id not in res_k.stdout:
            raise RuntimeError(
                f"Resident Key 一覧に作成した cred_id が見つかりません:\n{res_k.stdout}"
            )

        # Delete the test resident credential
        if cred_id:
            run_pty(
                ["fido2-token", "-D", "-i", cred_id, dev],
                logger,
                rules=[PtyRule(r"Enter PIN.*?:", send=pin + "\n", once=True)],
                env=C_LOCALE_ENV,
                timeout=25.0,
                check=True,
            )
            return f"RP={rp_id} の一覧取得と削除を確認"
        return f"RP={rp_id} の一覧取得を確認"

    tracker.run_test(
        "fido2", "FIDO2 Resident Key 一覧取得・削除", test_fido_rk_list_and_delete
    )

    # 1-7. Regression test: CTAPHID_CANCEL during touch wait & recovery
    if ctx.get("fido_es256_cred_id"):
        def test_fido_cancel_recovery() -> str:
            dev = ctx["fido_dev"]
            pin = ctx["fido_pin"]
            cred_id = ctx["fido_es256_cred_id"]
            assert_cdh = base64.b64encode(os.urandom(32)).decode("ascii")
            cancel_in = fido_dir / "assert_in_cancel.txt"
            cancel_out = fido_dir / "assert_out_cancel.txt"
            cancel_in.write_text(
                f"{assert_cdh}\n{rp_id}\n{cred_id}\n", encoding="utf-8"
            )

            logger.info(
                f"  {CYAN}[自動キャンセルテスト] ボタンは押さずにそのまま 2 秒お待ちください...{RESET}"
            )
            master_fd, slave_fd = pty.openpty()
            run_env = os.environ.copy()
            run_env.update(C_LOCALE_ENV)
            proc = subprocess.Popen(
                [
                    "fido2-assert",
                    "-G",
                    "-v",
                    "-i",
                    str(cancel_in),
                    "-o",
                    str(cancel_out),
                    dev,
                ],
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                env=run_env,
                close_fds=True,
                start_new_session=True,
            )
            os.close(slave_fd)
            pin_sent = False
            sent_cancel = False
            pin_sent_at = 0.0
            buf = ""
            t0 = time.monotonic()
            try:
                while time.monotonic() - t0 < 15.0:
                    rlist, _, _ = select.select([master_fd], [], [], 0.1)
                    if rlist:
                        try:
                            chunk = os.read(master_fd, 4096)
                        except OSError:
                            break
                        if not chunk:
                            break
                        buf += chunk.decode("utf-8", errors="replace")
                        if not pin_sent and re.search(r"Enter PIN.*?:", buf, re.I):
                            time.sleep(0.05)
                            os.write(master_fd, (pin + "\n").encode("utf-8"))
                            pin_sent = True
                            pin_sent_at = time.monotonic()
                    if pin_sent and not sent_cancel and (time.monotonic() - pin_sent_at) >= 1.5:
                        # Send a real CTAPHID_CANCEL frame (CID=0x01000000, CMD=0x91, BCNT=0)
                        # directly to /dev/hidraw* (fido2-assert does not send CTAPHID_CANCEL on SIGINT)
                        cancel_frame = (
                            b"\x00"
                            + struct.pack("<IBH", 0x01000000, 0x91, 0)
                            + b"\x00" * 57
                        )
                        try:
                            fd = os.open(dev, os.O_RDWR)
                            try:
                                os.write(fd, cancel_frame)
                            finally:
                                os.close(fd)
                            logger.file_only(
                                f"  [sent CTAPHID_CANCEL (64B) to {dev}]"
                            )
                        except OSError as exc:
                            logger.file_only(
                                f"  [failed to write CTAPHID_CANCEL to {dev}: {exc}]"
                            )
                            os.kill(proc.pid, signal.SIGINT)
                        sent_cancel = True
                    if proc.poll() is not None:
                        break
                    if sent_cancel and (time.monotonic() - pin_sent_at) >= 5.0:
                        # Fallback if firmware did not cancel promptly
                        os.kill(proc.pid, signal.SIGINT)
                        break
            finally:
                try:
                    os.close(master_fd)
                except OSError:
                    pass
                if proc.poll() is None:
                    proc.kill()
                proc.wait(timeout=5)

            if not sent_cancel:
                raise RuntimeError(f"キャンセル送信前に終了しました: {buf.strip()}")

            time.sleep(0.5)
            # Verify token immediately responds to fido2-token -I after cancel
            run_cmd(
                ["fido2-token", "-I", dev],
                logger,
                env=C_LOCALE_ENV,
                timeout=10.0,
                check=True,
            )
            return "タッチ待ち中の SIGINT (CTAPHID_CANCEL) 後に即時復帰 OK"

        tracker.run_test(
            "fido2",
            "回帰: FIDO2 タッチ待ちキャンセル (CTAPHID_CANCEL) & 復帰",
            test_fido_cancel_recovery,
        )

    # 1-8. Regression test: CCID traffic during FIDO2 touch wait must not corrupt FIDO2
    if ctx.get("fido_es256_cred_id") and ctx.get("fido_es256_pub_pem") and shutil.which("gpg"):
        def test_race_ccid_during_fido_touch() -> str:
            dev = ctx["fido_dev"]
            pin = ctx["fido_pin"]
            cred_id = ctx["fido_es256_cred_id"]
            pub_pem = ctx["fido_es256_pub_pem"]

            # Ensure host scdaemon isn't holding CCID, and use a clean temp GNUPGHOME
            run_cmd(["gpgconf", "--kill", "scdaemon"], logger, env=C_LOCALE_ENV, check=False)
            race_gpg = IsolatedGpgEnv(tmpdir, "gnupghome_fido_race", logger)

            assert_cdh = base64.b64encode(os.urandom(32)).decode("ascii")
            race_in = fido_dir / "fido_race_in.txt"
            race_out = fido_dir / "fido_race_out.txt"
            race_in.write_text(f"{assert_cdh}\n{rp_id}\n{cred_id}\n", encoding="utf-8")

            ccid_thread_holder: list[threading.Thread] = []
            ccid_rc: list[int] = []

            def ccid_hammer() -> None:
                time.sleep(0.8)
                r = run_cmd(
                    ["gpg", "--card-status"],
                    logger,
                    env=race_gpg.env,
                    timeout=5.0,
                    check=False,
                )
                ccid_rc.append(r.returncode)

            def on_pin(_matched: str) -> None:
                notifier.prompt_touch(
                    "回帰テスト: FIDO2 認証 (裏で CCID 並行アクセス中)",
                    log_fn=logger.info,
                )
                th = threading.Thread(target=ccid_hammer, daemon=True)
                th.start()
                ccid_thread_holder.append(th)

            try:
                run_pty(
                    [
                        "fido2-assert",
                        "-G",
                        "-v",
                        "-i",
                        str(race_in),
                        "-o",
                        str(race_out),
                        dev,
                    ],
                    logger,
                    rules=[
                        PtyRule(
                            r"Enter PIN.*?:",
                            send=pin + "\n",
                            callback=on_pin,
                            once=True,
                        )
                    ],
                    env=C_LOCALE_ENV,
                    timeout=35.0,
                    check=True,
                )
                for th in ccid_thread_holder:
                    th.join(timeout=8.0)

                run_cmd(
                    [
                        "fido2-assert",
                        "-V",
                        "-v",
                        "-i",
                        str(race_out),
                        pub_pem,
                        "es256",
                    ],
                    logger,
                    env=C_LOCALE_ENV,
                    check=True,
                )
                # Confirm CCID still works cleanly right after FIDO2 finishes
                race_gpg.kill_daemons()
                race_gpg.card_status()
                return f"CCID 並行プローブ (rc={ccid_rc}) 中も FIDO2 検証＆CCID 復帰 OK"
            finally:
                race_gpg.kill_daemons()

        tracker.run_test(
            "fido2",
            "回帰: FIDO2 タッチ待ち中の CCID 並行アクセス保護",
            test_race_ccid_during_fido_touch,
        )


# ---------------------------------------------------------------------------
# Suite 2: SSH (ed25519-sk) tests
# ---------------------------------------------------------------------------

def run_ssh_suite(
    ctx: dict[str, str],
    tmpdir: Path,
    logger: TeeLogger,
    notifier: Notifier,
    tracker: TestTracker,
) -> None:
    logger.section("2. SSH (ed25519-sk) テスト (鍵作成・-K 取り出し・署名検証)")
    ssh_dir = tmpdir / "ssh"
    ssh_dir.mkdir(parents=True, exist_ok=True)
    export_dir = ssh_dir / "exported"
    export_dir.mkdir(parents=True, exist_ok=True)

    fido_pin = ctx.get("fido_pin", FIDO_PIN_2)
    app_name = "ssh:pico-test"
    key_path = ssh_dir / "id_ed25519_sk_test"

    # 2-1. Generate resident + verify-required ed25519-sk key
    def test_ssh_keygen() -> str:
        run_pty(
            [
                "ssh-keygen",
                "-t",
                "ed25519-sk",
                "-O",
                "resident",
                "-O",
                f"application={app_name}",
                "-O",
                "verify-required",
                "-N",
                "",
                "-C",
                "pico-fido2-test",
                "-f",
                str(key_path),
            ],
            logger,
            rules=[
                PtyRule(
                    r"Enter PIN for authenticator:",
                    send=fido_pin + "\n",
                    callback=lambda _m: notifier.prompt_touch(
                        "SSH 鍵生成 (ed25519-sk resident)", log_fn=logger.info
                    ),
                    once=True,
                ),
                PtyRule(
                    r"Confirm user presence",
                    send=None,
                    callback=lambda _m: None,
                    once=True,
                ),
            ],
            env=C_LOCALE_ENV,
            timeout=40.0,
            check=True,
        )
        pub_path = Path(str(key_path) + ".pub")
        if not key_path.is_file() or not pub_path.is_file():
            raise RuntimeError("SSH 鍵ハンドルまたは .pub ファイルが生成されませんでした。")
        pub_text = pub_path.read_text(encoding="utf-8").strip()
        if not pub_text.startswith("sk-ssh-ed25519@openssh.com "):
            raise RuntimeError(f"想定外の公開鍵形式です: {pub_text}")
        ctx["ssh_orig_pub"] = pub_text
        return f"生成完了 ({pub_path.name})"

    if not tracker.run_test(
        "ssh", "SSH ed25519-sk 鍵作成 (-O resident -O verify-required)", test_ssh_keygen
    ):
        return

    # 2-2. Export resident key from token into a fresh directory (ssh-keygen -K)
    def test_ssh_export_k() -> str:
        # Note: OpenSSH always prints "You may need to touch your authenticator",
        # but pico-fido2 handles CTAP2 credMgmt enumeration with PIN only (no touch).
        run_pty(
            ["ssh-keygen", "-K", "-N", ""],
            logger,
            rules=[
                PtyRule(
                    r"Enter PIN for authenticator:",
                    send=fido_pin + "\n",
                    once=True,
                ),
                PtyRule(r"Enter passphrase.*?:", send="\n", once=False),
            ],
            cwd=export_dir,
            env=C_LOCALE_ENV,
            timeout=30.0,
            check=True,
        )

        exported_pubs = sorted(export_dir.glob("*pico-test*.pub"))
        if not exported_pubs:
            files = [p.name for p in export_dir.iterdir()]
            raise RuntimeError(
                f"ssh-keygen -K で pico-test の鍵が見つかりません。出力ファイル: {files}"
            )
        exp_pub_path = exported_pubs[0]
        exp_key_path = exp_pub_path.with_suffix("")
        exp_pub_parts = exp_pub_path.read_text(encoding="utf-8").strip().split()
        orig_pub_parts = ctx["ssh_orig_pub"].split()
        if exp_pub_parts[:2] != orig_pub_parts[:2]:
            raise RuntimeError(
                "取り出した公開鍵が元の公開鍵と一致しません！\n"
                f"orig: {orig_pub_parts[:2]}\nexp : {exp_pub_parts[:2]}"
            )
        ctx["ssh_exported_key"] = str(exp_key_path)
        ctx["ssh_exported_pub"] = str(exp_pub_path)
        return f"取り出し＆公開鍵一致確認 ({exp_key_path.name})"

    if not tracker.run_test(
        "ssh", "別ディレクトリへ鍵ハンドル取り出し (ssh-keygen -K)", test_ssh_export_k
    ):
        return

    # 2-3. Sign & verify a file using the exported SSH key (ssh-keygen -Y)
    def test_ssh_sign_verify() -> str:
        exp_key = Path(ctx["ssh_exported_key"])
        exp_pub = Path(ctx["ssh_exported_pub"]).read_text(encoding="utf-8").strip()
        sample = ssh_dir / "ssh_sample.txt"
        sample.write_text("pico-fido2 ssh-keygen -Y sign test payload\n", encoding="utf-8")

        run_pty(
            ["ssh-keygen", "-Y", "sign", "-f", str(exp_key), "-n", "file", str(sample)],
            logger,
            rules=[
                PtyRule(
                    r"Enter PIN.*?:",
                    send=fido_pin + "\n",
                    callback=lambda _m: notifier.prompt_touch(
                        "SSH 鍵での署名 (ssh-keygen -Y sign)", log_fn=logger.info
                    ),
                    once=True,
                ),
            ],
            env=C_LOCALE_ENV,
            timeout=40.0,
            check=True,
        )

        sig_file = Path(str(sample) + ".sig")
        if not sig_file.is_file():
            raise RuntimeError("署名ファイル (.sig) が生成されませんでした。")

        allowed = ssh_dir / "allowed_signers"
        pub_cols = exp_pub.split()
        allowed.write_text(f"pico-test@local {pub_cols[0]} {pub_cols[1]}\n", encoding="utf-8")

        res_v = run_cmd(
            [
                "ssh-keygen",
                "-Y",
                "verify",
                "-f",
                str(allowed),
                "-I",
                "pico-test@local",
                "-n",
                "file",
                "-s",
                str(sig_file),
            ],
            logger,
            input_data=sample.read_bytes(),
            env=C_LOCALE_ENV,
            check=True,
        )
        if "Good" not in res_v.stdout and "Good" not in res_v.stderr:
            raise RuntimeError(f"署名検証の出力に Good がありません: {res_v.stdout}")
        return "ssh-keygen -Y sign / verify OK"

    tracker.run_test(
        "ssh", "取り出した SSH 鍵でデータ署名＆検証 (ssh-keygen -Y)", test_ssh_sign_verify
    )

    # 2-4. Cleanup test SSH resident key from token (if fido2-token is available)
    if shutil.which("fido2-token") and "fido_dev" in ctx:
        def test_ssh_cleanup() -> str:
            dev = ctx["fido_dev"]
            res_k = run_pty(
                ["fido2-token", "-L", "-k", app_name, dev],
                logger,
                rules=[PtyRule(r"Enter PIN.*?:", send=fido_pin + "\n", once=True)],
                env=C_LOCALE_ENV,
                timeout=25.0,
                check=False,
            )
            deleted = 0
            for ln in res_k.stdout.splitlines():
                m = re.match(r"^\d+:\s+(\S+)\s+", ln.strip())
                if m:
                    cred_id = m.group(1)
                    run_pty(
                        ["fido2-token", "-D", "-i", cred_id, dev],
                        logger,
                        rules=[PtyRule(r"Enter PIN.*?:", send=fido_pin + "\n", once=True)],
                        env=C_LOCALE_ENV,
                        timeout=25.0,
                        check=True,
                    )
                    deleted += 1
            return f"テスト用 SSH Resident Key を {deleted} 件削除"

        tracker.run_test("ssh", "テスト用 SSH Resident Key の後片付け", test_ssh_cleanup)


# ---------------------------------------------------------------------------
# Suite 3: OpenPGP (GnuPG) tests
# ---------------------------------------------------------------------------

def run_gpg_suite(
    ctx: dict[str, str],
    tmpdir: Path,
    logger: TeeLogger,
    notifier: Notifier,
    tracker: TestTracker,
    *,
    skip_reset: bool,
) -> None:
    logger.section("3. OpenPGP スマートカード (GnuPG) テスト")
    gpg_work = tmpdir / "gpg_work"
    gpg_work.mkdir(parents=True, exist_ok=True)

    # Release USB CCID interface if the host's default ~/.gnupg scdaemon is holding it
    run_cmd(["gpgconf", "--kill", "scdaemon"], logger, env=C_LOCALE_ENV, check=False)

    gpg1 = IsolatedGpgEnv(tmpdir, "gnupghome_1", logger)
    gpg2 = IsolatedGpgEnv(tmpdir, "gnupghome_2", logger)

    try:
        # 3-1. Card detection & Factory Reset
        if skip_reset:
            tracker.skip_test("gpg", "OpenPGP カード初期化 (factory-reset)", "--skip-reset 指定")
        else:
            def test_pgp_factory_reset() -> str:
                # Verify card is visible first
                gpg1.card_status()
                gpg1.card_edit(["admin", "factory-reset", "y", "yes", "quit"])
                gpg1.reset_card_session()
                st = gpg1.card_status()
                retries = parse_pgp_pin_retries(st)
                if retries[0] != 3 or retries[2] != 3 or retries[1] not in (0, 3):
                    raise RuntimeError(
                        f"factory-reset 後の PIN retry counter が想定外です: {retries}"
                    )
                if "Signature key ....: [none]" not in st:
                    raise RuntimeError(
                        f"factory-reset 後も Signature key が残っています:\n{st}"
                    )
                return f"factory-reset OK (retries={retries})"

            if not tracker.run_test(
                "gpg", "OpenPGP カード初期化 (factory-reset)", test_pgp_factory_reset
            ):
                return

        # 3-2. Change Admin PIN, User PIN, and Set Reset Code
        def test_pgp_pins_and_rc() -> str:
            # Change Admin PIN: 12345678 -> 87654321
            gpg1.reset_card_session()
            gpg1.set_pins(
                user_pin=PGP_DEFAULT_USER_PIN,
                admin_pin=PGP_DEFAULT_ADMIN_PIN,
                new_pin=PGP_ADMIN_PIN,
            )
            gpg1.card_edit(["admin", "passwd", "3", "q", "quit"])

            # Change User PIN: 123456 -> 654321
            gpg1.reset_card_session()
            gpg1.set_pins(
                user_pin=PGP_DEFAULT_USER_PIN,
                admin_pin=PGP_ADMIN_PIN,
                new_pin=PGP_USER_PIN_1,
            )
            gpg1.card_edit(["admin", "passwd", "1", "q", "quit"])

            # Set Reset Code: 11223344
            gpg1.reset_card_session()
            gpg1.set_pins(
                user_pin=PGP_USER_PIN_1,
                admin_pin=PGP_ADMIN_PIN,
                new_pin=PGP_RESET_CODE,
                reset_code=PGP_RESET_CODE,
            )
            gpg1.card_edit(["admin", "passwd", "4", "q", "quit"])

            # Update steady-state PINs
            gpg1.set_pins(
                user_pin=PGP_USER_PIN_1,
                admin_pin=PGP_ADMIN_PIN,
                reset_code=PGP_RESET_CODE,
            )
            gpg1.reset_card_session()
            st = gpg1.card_status()
            retries = parse_pgp_pin_retries(st)
            if retries != (3, 3, 3):
                raise RuntimeError(
                    f"Reset Code 設定後の PIN retry counter が (3, 3, 3) ではありません: {retries}"
                )
            return f"Admin/User PIN 変更 & Reset Code 設定 OK (retries={retries})"

        if not tracker.run_test(
            "gpg", "Admin PIN / User PIN 変更 & Reset Code 設定", test_pgp_pins_and_rc
        ):
            return

        # 3-3. Cardholder name, key-attr (Ed25519 / Cv25519), UIF (1/2/3 on)
        def test_pgp_configure() -> str:
            gpg1.reset_card_session()
            gpg1.card_edit(
                [
                    "admin",
                    # Cardholder name (surname, given name)
                    "name",
                    "PicoToken",
                    "TestUser",
                    # Key attributes: ECC (2) -> Curve 25519 (1) for Sig, Enc, Auth
                    "key-attr",
                    "2",
                    "1",
                    "2",
                    "1",
                    "2",
                    "1",
                    # Touch policy (UIF) ON for Sign, Decrypt, Auth
                    "uif 1 on",
                    "uif 2 on",
                    "uif 3 on",
                    "quit",
                ]
            )
            st = gpg1.card_status()
            if "ed25519 cv25519 ed25519" not in st.lower():
                raise RuntimeError(
                    f"key-attr が ed25519 cv25519 ed25519 になっていません:\n{st}"
                )
            if "sign=on" not in st.lower() or "decrypt=on" not in st.lower() or "auth=on" not in st.lower():
                raise RuntimeError(f"UIF 設定が on になっていません:\n{st}")
            return "name / Ed25519+Cv25519 / UIF(1,2,3=on) OK"

        if not tracker.run_test(
            "gpg", "所有者名・鍵方式 (Ed25519/Cv25519)・UIF (タッチ確認) 設定", test_pgp_configure
        ):
            return

        # 3-4. On-card key generation & public key export
        def test_pgp_generate() -> str:
            gpg1.reset_card_session()
            notifier.prompt_touch(
                "OpenPGP 鍵生成の自己署名 (黄色点滅のたびに計4回押す)",
                log_fn=logger.info,
            )
            gpg1.card_edit(
                [
                    "admin",
                    "generate",
                    "n",  # Make off-card backup of encryption key? No
                    "1y",  # Key validity: 1 year
                    "Pico Test Token",  # Real name
                    "test@pico-fido2.local",  # Email
                    "Automated test key",  # Comment
                    "quit",
                ],
                timeout=60.0,
            )
            st = gpg1.card_status()
            fpr = parse_pgp_key_id(st)
            ctx["pgp_fpr"] = fpr

            pub_asc = gpg_work / "public_key.asc"
            res_exp = run_cmd(
                ["gpg", "--armor", "--export", fpr],
                logger,
                env=gpg1.env,
                check=True,
            )
            if "BEGIN PGP PUBLIC KEY BLOCK" not in res_exp.stdout:
                raise RuntimeError("公開鍵のエクスポートに失敗しました。")
            pub_asc.write_text(res_exp.stdout, encoding="utf-8")
            ctx["pgp_pub_asc"] = str(pub_asc)
            return f"鍵生成＆公開鍵エクスポート OK (FPR={fpr[-16:]})"

        if not tracker.run_test(
            "gpg", "トークン内鍵生成 (generate) & 公開鍵エクスポート", test_pgp_generate
        ):
            return

        # 3-5. File detach-sign & verify (+ tamper negative test)
        sample_file = gpg_work / "sample.txt"
        sample_file.write_text(
            "Hello from pico-fido2 OpenPGP test!\n日本語テストデータ 12345\n",
            encoding="utf-8",
        )

        def test_pgp_sign_verify() -> str:
            sig_file = gpg_work / "sample.txt.asc"
            gpg1.reset_card_session()
            notifier.prompt_touch("OpenPGP ファイル署名 (gpg --detach-sign)", log_fn=logger.info)
            run_cmd(
                [
                    "gpg",
                    "--yes",
                    "--detach-sign",
                    "--armor",
                    "-o",
                    str(sig_file),
                    str(sample_file),
                ],
                logger,
                env=gpg1.env,
                timeout=40.0,
                check=True,
            )
            run_cmd(
                ["gpg", "--verify", str(sig_file), str(sample_file)],
                logger,
                env=gpg1.env,
                check=True,
            )

            # Negative test: tampered file must fail verification
            tampered = gpg_work / "sample_tampered.txt"
            tampered.write_text("Tampered content!\n", encoding="utf-8")
            bad_res = run_cmd(
                ["gpg", "--verify", str(sig_file), str(tampered)],
                logger,
                env=gpg1.env,
                check=False,
            )
            if bad_res.returncode == 0:
                raise RuntimeError("改ざんファイルの署名検証が成功してしまいました！")
            return "署名・正常検証・改ざん検知すべて OK"

        tracker.run_test("gpg", "ファイル署名＆検証 (+ 改ざん検知)", test_pgp_sign_verify)

        # 3-6. File encrypt & decrypt round-trip
        enc_file = gpg_work / "sample.txt.gpg"

        def test_pgp_encrypt_decrypt() -> str:
            fpr = ctx["pgp_fpr"]
            dec_file = gpg_work / "sample_decrypted.txt"

            run_cmd(
                [
                    "gpg",
                    "--yes",
                    "--trust-model",
                    "always",
                    "--encrypt",
                    "-r",
                    fpr,
                    "-o",
                    str(enc_file),
                    str(sample_file),
                ],
                logger,
                env=gpg1.env,
                check=True,
            )

            gpg1.reset_card_session()
            notifier.prompt_touch("OpenPGP ファイル復号 (gpg --decrypt)", log_fn=logger.info)
            run_cmd(
                ["gpg", "--yes", "--decrypt", "-o", str(dec_file), str(enc_file)],
                logger,
                env=gpg1.env,
                timeout=40.0,
                check=True,
            )

            if dec_file.read_bytes() != sample_file.read_bytes():
                raise RuntimeError("復号結果が元のファイルと一致しません！")
            return "暗号化・復号・内容一致 OK"

        tracker.run_test("gpg", "ファイル暗号化＆復号ラウンドトリップ", test_pgp_encrypt_decrypt)

        # 3-7. Git commit signing & verify-commit
        def test_pgp_git_commit() -> str:
            fpr = ctx["pgp_fpr"]
            repo = gpg_work / "git_repo"
            repo.mkdir(parents=True, exist_ok=True)
            run_cmd(["git", "init"], logger, cwd=repo, env=gpg1.env, check=True)
            run_cmd(["git", "config", "user.name", "Pico Test Token"], logger, cwd=repo, env=gpg1.env, check=True)
            run_cmd(["git", "config", "user.email", "test@pico-fido2.local"], logger, cwd=repo, env=gpg1.env, check=True)
            run_cmd(["git", "config", "user.signingkey", fpr], logger, cwd=repo, env=gpg1.env, check=True)
            run_cmd(["git", "config", "commit.gpgsign", "true"], logger, cwd=repo, env=gpg1.env, check=True)
            (repo / "README.txt").write_text("signed commit test\n", encoding="utf-8")
            run_cmd(["git", "add", "README.txt"], logger, cwd=repo, env=gpg1.env, check=True)

            gpg1.reset_card_session()
            notifier.prompt_touch("Git コミット署名 (git commit -S)", log_fn=logger.info)
            run_cmd(
                ["git", "commit", "-S", "-m", "Test GPG signed commit"],
                logger,
                cwd=repo,
                env=gpg1.env,
                timeout=40.0,
                check=True,
            )
            run_cmd(["git", "verify-commit", "HEAD"], logger, cwd=repo, env=gpg1.env, check=True)
            return "git commit -S & verify-commit OK"

        tracker.run_test("gpg", "Git コミット署名＆検証", test_pgp_git_commit)

        # 3-8. "Another PC" simulation: fresh GNUPGHOME + public key import + card-status stub + decrypt
        def test_pgp_second_pc() -> str:
            # Kill gpg1's scdaemon so gpg2 can claim the card cleanly
            gpg1.kill_daemons()
            gpg2.set_pins(
                user_pin=PGP_USER_PIN_1,
                admin_pin=PGP_ADMIN_PIN,
                reset_code=PGP_RESET_CODE,
            )
            run_cmd(
                ["gpg", "--import", ctx["pgp_pub_asc"]],
                logger,
                env=gpg2.env,
                check=True,
            )
            gpg2.card_status()

            dec2 = gpg_work / "sample_decrypted_pc2.txt"
            notifier.prompt_touch("別PC想定 GNUPGHOME での復号 (gpg --decrypt)", log_fn=logger.info)
            run_cmd(
                ["gpg", "--yes", "--decrypt", "-o", str(dec2), str(enc_file)],
                logger,
                env=gpg2.env,
                timeout=40.0,
                check=True,
            )
            if dec2.read_bytes() != sample_file.read_bytes():
                raise RuntimeError("別PC想定 GNUPGHOME での復号結果が一致しません！")
            gpg2.kill_daemons()
            return "公開鍵インポート → card-status スタブ生成 → 復号 OK"

        tracker.run_test(
            "gpg", "別 PC 想定 (新規 GNUPGHOME へ公開鍵取込＆復号)", test_pgp_second_pc
        )

        # Helper to intentionally lock User PIN (3 wrong attempts)
        def lock_user_pin(gpg_env: IsolatedGpgEnv) -> None:
            # Power-cycle the card session via scdaemon restart so cached card-side
            # has_pw1/has_pw2 state is cleared and every attempt verifies the PIN.
            gpg_env.kill_daemons()
            gpg_env.set_pins(
                user_pin=PGP_USER_PIN_WRONG,
                admin_pin=PGP_ADMIN_PIN,
                reset_code=PGP_RESET_CODE,
            )
            tmp_in = gpg_work / "lock_probe.txt"
            tmp_in.write_text("probe\n", encoding="utf-8")
            for attempt in range(3):
                gpg_env.reset_card_session()
                res = run_cmd(
                    [
                        "gpg",
                        "--yes",
                        "--detach-sign",
                        "-o",
                        str(gpg_work / "lock_probe.sig"),
                        str(tmp_in),
                    ],
                    logger,
                    env=gpg_env.env,
                    timeout=20.0,
                    check=False,
                )
                if res.returncode == 0:
                    raise RuntimeError(f"誤った User PIN ({attempt + 1}回目) で署名が成功しました！")
            st = gpg_env.card_status()
            retries = parse_pgp_pin_retries(st)
            if retries[0] != 0:
                raise RuntimeError(f"3回誤入力後も User PIN がロックされていません: retries={retries}")

        # 3-9A. Lock User PIN -> Recover with Reset Code -> Verify decrypt still works!
        def test_pgp_lock_and_unblock_reset_code() -> str:
            lock_user_pin(gpg1)

            # Unblock using Reset Code (SCD PASSWD 2 -> P1=0x00 Reset Code unblock)
            gpg1.reset_card_session()
            gpg1.clear_events()
            gpg1.set_pins(
                user_pin=PGP_USER_PIN_2,
                admin_pin=PGP_ADMIN_PIN,
                reset_code=PGP_RESET_CODE,
                new_pin=PGP_USER_PIN_2,
            )
            run_cmd(
                ["gpg-connect-agent", "SCD PASSWD 2", "/bye"],
                logger,
                env=gpg1.env,
                timeout=25.0,
                check=True,
            )

            events = gpg1.read_events()
            used_rc = any(ev.get("source") == "role:reset_code" for ev in events)
            if not used_rc:
                raise RuntimeError(
                    f"Reset Code プロンプトが使われませんでした。events={events}"
                )

            gpg1.reset_card_session()
            st = gpg1.card_status()
            retries = parse_pgp_pin_retries(st)
            if retries != (3, 3, 3):
                raise RuntimeError(
                    f"Reset Code 解除後の PIN retry counter が (3, 3, 3) ではありません: {retries}"
                )

            # Crucial check: decrypt with the new PIN to verify DEK was re-encrypted properly!
            dec_rc = gpg_work / "sample_after_rc.txt"
            notifier.prompt_touch(
                "Reset Code 解除後の新 PIN で復号テスト", log_fn=logger.info
            )
            run_cmd(
                ["gpg", "--yes", "--decrypt", "-o", str(dec_rc), str(enc_file)],
                logger,
                env=gpg1.env,
                timeout=40.0,
                check=True,
            )
            if dec_rc.read_bytes() != sample_file.read_bytes():
                raise RuntimeError("Reset Code 解除後の復号内容が一致しません！")
            return "3回誤入力でロック (0/3/3) → Reset Code で解除 (3/3/3) → 復号 OK"

        tracker.run_test(
            "gpg",
            "User PIN ロック → Reset Code で復旧＆復号確認",
            test_pgp_lock_and_unblock_reset_code,
        )

        # 3-9B. Lock User PIN -> Recover with Admin PIN -> Verify sign still works!
        def test_pgp_lock_and_unblock_admin_pin() -> str:
            lock_user_pin(gpg1)

            # Unblock using Admin PIN (admin -> passwd -> 2 sends SCD PASSWD --reset 1)
            gpg1.reset_card_session()
            gpg1.clear_events()
            gpg1.set_pins(
                user_pin=PGP_USER_PIN_1,
                admin_pin=PGP_ADMIN_PIN,
                reset_code=PGP_RESET_CODE,
                new_pin=PGP_USER_PIN_1,
            )
            gpg1.card_edit(["admin", "passwd", "2", "q", "quit"])

            events = gpg1.read_events()
            used_admin = any(ev.get("source") == "role:admin_pin" for ev in events)
            if not used_admin:
                raise RuntimeError(
                    f"Admin PIN プロンプトが使われませんでした。events={events}"
                )

            gpg1.reset_card_session()
            st = gpg1.card_status()
            retries = parse_pgp_pin_retries(st)
            if retries[0] != 3:
                raise RuntimeError(
                    f"Admin PIN 解除後の User PIN retry counter が 3 ではありません: {retries}"
                )

            # Verify signing works with restored PIN
            sig2 = gpg_work / "sample_after_admin.asc"
            notifier.prompt_touch(
                "Admin PIN 解除後の新 PIN で署名テスト", log_fn=logger.info
            )
            run_cmd(
                [
                    "gpg",
                    "--yes",
                    "--detach-sign",
                    "--armor",
                    "-o",
                    str(sig2),
                    str(sample_file),
                ],
                logger,
                env=gpg1.env,
                timeout=40.0,
                check=True,
            )
            run_cmd(
                ["gpg", "--verify", str(sig2), str(sample_file)],
                logger,
                env=gpg1.env,
                check=True,
            )
            return "3回誤入力でロック (0/3/3) → Admin PIN で解除 (3/3/3) → 署名検証 OK"

        tracker.run_test(
            "gpg",
            "User PIN ロック → Admin PIN で復旧＆署名確認",
            test_pgp_lock_and_unblock_admin_pin,
        )

        # 3-10. Regression test: HID traffic during OpenPGP touch wait must not corrupt apdu.rdata
        if shutil.which("fido2-token"):
            def test_race_hid_during_ccid_touch() -> str:
                dev = ctx.get("fido_dev") or detect_fido2_device(
                    logger, retries=5, retry_delay=0.3
                )
                ctx["fido_dev"] = dev
                race_sig = gpg_work / "sample_race_hid.asc"
                hid_probe_results: list[int] = []

                def hid_hammer() -> None:
                    for delay in (0.8, 0.5):
                        time.sleep(delay)
                        r = run_cmd(
                            ["fido2-token", "-I", dev],
                            logger,
                            env=C_LOCALE_ENV,
                            timeout=4.0,
                            check=False,
                        )
                        hid_probe_results.append(r.returncode)

                gpg1.reset_card_session()
                notifier.prompt_touch(
                    "回帰テスト: OpenPGP 署名 (裏で HID 並行アクセス中)",
                    log_fn=logger.info,
                )
                t = threading.Thread(target=hid_hammer, daemon=True)
                t.start()
                try:
                    run_cmd(
                        [
                            "gpg",
                            "--yes",
                            "--detach-sign",
                            "--armor",
                            "-o",
                            str(race_sig),
                            str(sample_file),
                        ],
                        logger,
                        env=gpg1.env,
                        timeout=40.0,
                        check=True,
                    )
                finally:
                    t.join(timeout=10.0)

                run_cmd(
                    ["gpg", "--verify", str(race_sig), str(sample_file)],
                    logger,
                    env=gpg1.env,
                    check=True,
                )
                # Confirm HID still works cleanly right after CCID finishes
                run_cmd(
                    ["fido2-token", "-I", dev],
                    logger,
                    env=C_LOCALE_ENV,
                    timeout=10.0,
                    check=True,
                )
                return f"HID 並行プローブ {len(hid_probe_results)} 回中も署名検証＆HID 復帰 OK"

            tracker.run_test(
                "gpg",
                "回帰: OpenPGP タッチ待ち中の HID 並行アクセス (apdu.rdata 保護)",
                test_race_hid_during_ccid_touch,
            )

    finally:
        gpg1.kill_daemons()
        gpg2.kill_daemons()


# ---------------------------------------------------------------------------
# CLI Entry Point
# ---------------------------------------------------------------------------

def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="pico-fido2 セキュリティトークン 半自動テストスイート"
    )
    parser.add_argument(
        "--only",
        nargs="+",
        choices=["fido2", "ssh", "gpg"],
        default=["fido2", "ssh", "gpg"],
        help="実行するテストスイートを指定 (デフォルト: fido2 ssh gpg すべて)",
    )
    parser.add_argument(
        "--device",
        default=None,
        help="FIDO2 デバイスパスを明示指定 (例: /dev/hidraw3)",
    )
    parser.add_argument(
        "--skip-reset",
        action="store_true",
        help="FIDO2 / OpenPGP のファクトリーリセットをスキップする",
    )
    parser.add_argument(
        "--no-sound",
        action="store_true",
        help="通知音を無効にする",
    )
    parser.add_argument(
        "--test-sound",
        action="store_true",
        help="通知音 (touch / action / pass / fail) の再生テストだけ行って終了する",
    )
    parser.add_argument(
        "--yes",
        "-y",
        action="store_true",
        help="開始前の初期化確認プロンプトをスキップする",
    )
    parser.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="各コマンドの標準出力・標準エラーをリアルタイムに画面へも表示する",
    )
    parser.add_argument(
        "--keep-temp",
        action="store_true",
        help="デバッグ用に一時ディレクトリ (GNUPGHOME / SSH テスト鍵等) を残す",
    )
    parser.add_argument(
        "--stop-on-fail",
        action="store_true",
        help="テストが 1 件失敗した時点で即座に中断する",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    notifier = Notifier(enabled=not args.no_sound)

    if args.test_sound:
        print(f"Sound backend: {notifier.backend_description}")
        for kind, label in [
            ("touch", "BOOT ボタン押下 (touch)"),
            ("action", "USB 抜き差し等の案内 (action)"),
            ("pass", "テスト成功 (pass)"),
            ("fail", "テスト失敗 (fail)"),
        ]:
            print(f"Playing: {label}")
            notifier.play(kind, blocking=True)
            time.sleep(0.35)
        return 0

    log_dir = SCRIPT_DIR / "logs"
    logger = TeeLogger(log_dir=log_dir, verbose=args.verbose)
    suites = set(args.only)

    try:
        logger.section("pico-fido2 トークン総合テスト")
        logger.info(f"実行環境     : {platform.platform()} / Python {platform.python_version()}")
        logger.info(f"対象スイート : {', '.join(args.only)}")
        logger.info(f"通知音       : {notifier.backend_description}")
        logger.info(f"ログファイル : {logger.log_path}")

        if not args.skip_reset and not args.yes:
            notifier.prompt_action(
                "警告: トークン内のデータを初期化します",
                [
                    "このテストは接続中のトークンの FIDO2 / OpenPGP データを",
                    "初期化 (Factory Reset) してから一通りの機能テストを行います。",
                    "(PC 側の ~/.ssh や ~/.gnupg は一切変更しません)",
                ],
                log_fn=logger.info,
            )
            ans = input("続行しますか？ [y/N] > ").strip().lower()
            if ans not in ("y", "yes"):
                logger.info("ユーザーによりキャンセルされました。")
                return 1

        tracker = TestTracker(logger, stop_on_fail=args.stop_on_fail)
        ctx = run_preflight(suites, logger, tracker, args.device)

        tmpdir = Path(tempfile.mkdtemp(prefix="pico-fido2-test-"))
        logger.info(f"一時作業ディレクトリ: {tmpdir}")

        try:
            if "fido2" in suites:
                run_fido2_suite(
                    ctx,
                    tmpdir,
                    logger,
                    notifier,
                    tracker,
                    skip_reset=args.skip_reset,
                    explicit_dev=args.device,
                )

            if "ssh" in suites:
                run_ssh_suite(ctx, tmpdir, logger, notifier, tracker)

            if "gpg" in suites:
                run_gpg_suite(
                    ctx,
                    tmpdir,
                    logger,
                    notifier,
                    tracker,
                    skip_reset=args.skip_reset,
                )
        finally:
            if args.keep_temp:
                logger.info(f"--keep-temp 指定のため一時ディレクトリを保持します: {tmpdir}")
            else:
                shutil.rmtree(tmpdir, ignore_errors=True)

        tracker.print_summary()
        if tracker.failed_count == 0:
            notifier.play("pass", blocking=True)
            return 0
        else:
            notifier.play("fail", blocking=True)
            return 1

    except KeyboardInterrupt:
        logger.info(f"\n{YELLOW}中断されました (Ctrl+C)。ログ: {logger.log_path}{RESET}")
        return 130
    except Exception as exc:
        logger.info(f"\n{BOLD}{RED}致命的エラー: {exc}{RESET}")
        logger.info(f"詳細ログ: {logger.log_path}")
        notifier.play("fail", blocking=True)
        return 1
    finally:
        logger.close()


if __name__ == "__main__":
    raise SystemExit(main())
