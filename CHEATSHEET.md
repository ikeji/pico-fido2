# 自作 RP2350 セキュリティトークン（pico-fido2）運用チートシート

AliExpress の汎用 USB-A 直挿し RP2350 基板に、カスタムした `ikeji/pico-fido2` を焼いた自作セキュリティトークン（FIDO2 パスキー / SSH `ed25519-sk` / OpenPGP スマートカード）の運用メモ。

---

## 0. ハードウェア＆ビルド前提

- **基板**：AliExpress 汎用 USB-A 直挿し RP2350 基板
  - BOOT ボタン：QSPI `CSn`（部品面＝白コネクタと同じ面。`PICO_BOARD=pico2` のままで UP ボタンとして動作）
  - WS2812 RGB LED：**GPIO 22**（基板上 LED 横にシルク `22` あり。※本家 Waveshare RP2350-One は GPIO 16）
- **ファームウェア**：`ikeji/pico-fido2`（FIDO2 + OpenPGP 最小構成：Rescue / OATH / OTP / PIV / Management / Vendor CBOR 無効化済み）
  - ベース：`librekeys/pico-fido2`（`bb03bd97`）
  - カスタム済みサブモジュール：`ikeji/pico-keys-sdk`（`1523a5f`）、`ikeji/pico-openpgp`（`57d7bd4`）
- **SDK**：`pico-sdk` 2.3.1（`079c6f39`）
- **ビルド手順**：
  ```bash
  git clone --recursive https://github.com/ikeji/pico-fido2.git
  cd pico-fido2

  # ローカル設定ファイル .env（.gitignore 済み）を作成
  cat <<'EOF' > .env
  PICO_SDK_PATH=/path/to/pico-sdk
  # Secure Boot 署名ビルドを使う場合のみ指定（未指定なら未署名ビルド）
  SECURE_BOOT_PKEY=/path/to/ec_private_key.pem
  EOF

  ./build_pico_fido2.sh
  ```
  - `build_pico_fido2.sh` はデフォルトで `PICO_BOARD=pico2`・`ENABLE_EDDSA=1`（SSH `ed25519-sk`・OpenPGP Ed25519/Cv25519 に必須）・`CMAKE_BUILD_TYPE=MinSizeRel`（RP2350 の `copy_to_ram` で起動時 OOM を防ぐため必須）を指定して `build/pico_fido2.uf2` を生成し、`picotool info` でハッシュ・署名検証結果を表示します。

---

## 1. Linux ホスト側の準備（新しい PC）

カスタムビルド（VID:PID `1050:0407`）では **`pcscd`・`libccid_Info.plist`・独自 udev ルール・`scdaemon.conf` すべて不要**。挿すだけで動く。

- **FIDO2 パスキー / SSH (`ed25519-sk`)**：`/dev/hidraw*` 直結でそのまま動作。
- **OpenPGP (`gpg`)**：`pcscd` なしでも `scdaemon` 内蔵 CCID ドライバが `1050:0407` を直接認識する。
  - ※ `pcscd` が動いている環境で競合する場合のみ、`~/.gnupg/scdaemon.conf` に `disable-ccid` と `pcsc-shared` を書いて `gpgconf --kill scdaemon` する（逆に `pcscd` を消した環境では `disable-ccid` を消す）。

---

## 2. FIDO2 / パスキー

Chrome などのブラウザから普通に使える（認証時は **PIN 入力 → LED 黄色点滅 → BOOT ボタンを押して離す**）。

---

## 3. SSH（`ed25519-sk`）

### 3-1. 鍵の作成
**必ず `-O resident -O verify-required` を付けて作る。**

```bash
ssh-keygen -t ed25519-sk -O resident -O application=ssh:main -O verify-required
```

- **`-O verify-required`（必須）**：トークンが `alwaysUv` 固定のため、これ無しだと OpenSSH が UV なしで署名要求を送り `FIDO_ERR_RX_NOT_CBOR` で失敗する。
- **`-O resident`（必須級推奨）**：非 resident 型は PC 側のハンドルを消すと再取得できず鍵が失われる。resident 型なら `ssh-keygen -K` で何度でも取り出せる。
- **PC 側のファイルは秘密鍵ではなく「キーハンドル」**：署名鍵はトークンの外に出ない。トークン本体なしでは使えない。
- **保存時のパスフレーズは意味がない**：resident 型ではトークン本体＋PIN さえあれば `ssh-keygen -K` で無保護のハンドルを再取得できるため、ハンドル暗号化に実質的な意味はない（空のまま Enter）。
- 生成された `.pub` を接続先サーバーの `~/.ssh/authorized_keys` に追記する。

### 3-2. 別 PC でトークンから鍵ハンドルを取り出す
```bash
cd ~/.ssh
ssh-keygen -K
# 例：id_ed25519_sk_rk_main と id_ed25519_sk_rk_main.pub が生成される
```

### 3-3. `ssh` に鍵ハンドルを使わせる方法
`id_ed25519_sk_rk_main` のような非デフォルト名は `ssh` が自動では読まない。次のいずれかで指定する：

1. **デフォルト名へリネーム**（PC ごとにトークン 1 本なら最もシンプル）
   ```bash
   mv ~/.ssh/id_ed25519_sk_rk_main     ~/.ssh/id_ed25519_sk
   mv ~/.ssh/id_ed25519_sk_rk_main.pub ~/.ssh/id_ed25519_sk.pub
   ```
2. **`ssh-agent` に追加**
   ```bash
   ssh-add ~/.ssh/id_ed25519_sk_rk_main
   ```
   - 複数ハンドルが載っていても、実際に署名・PIN 要求が走るのは**今差さっているトークンの 1 本だけ**。
   - ただし鍵が多いとサーバーの `MaxAuthTries`（デフォルト 6）に当たりやすい。
3. **`~/.ssh/config` で明示**（複数トークン・複数ホスト運用の推奨）
   ```sshconfig
   Host myserver
       IdentityFile ~/.ssh/id_ed25519_sk_rk_main
       IdentitiesOnly yes
   ```

---

## 4. OpenPGP スマートカード（GnuPG）

### 4-1. 初期設定と鍵生成
```bash
gpg --card-status
```
- **初期 PIN**：User PIN `123456` / Admin PIN `12345678`

`gpg --card-edit` で PIN 変更・鍵方式変更・タッチ確認（UIF）・トークン内鍵生成をまとめて行う：
```text
$ gpg --card-edit
gpg/card> admin

# 1. PIN 変更（Admin PIN → User PIN の順が安全）
gpg/card> passwd
  # 3: Admin PIN 変更（8文字以上）
  # 1: User PIN 変更（6文字以上）
  # q: 戻る

# 2. 鍵方式を Ed25519 / Cv25519 に変更（デフォルトは RSA 2048）
gpg/card> key-attr
  # Signature / Encryption / Authentication それぞれ:
  #   (2) ECC → (1) Curve 25519

# 3. タッチ確認（UIF）を有効化（BOOT ボタン＋LED 黄色点灯で承認）
gpg/card> uif 1 on    # Sign（署名）
gpg/card> uif 2 on    # Decrypt（復号）
gpg/card> uif 3 on    # Auth（認証）

# 4. 任意：所有者情報など
gpg/card> name

# 5. トークン内で直接鍵生成（※秘密鍵は外に出ない代わりにバックアップ不可）
gpg/card> generate
gpg/card> quit
```

### 4-2. 公開鍵の Gist 公開とトークンへの URL 登録
OpenPGP スマートカード内には `.asc` 形式の公開鍵一式（UID や自己署名など）は保存されない。鍵生成直後に公開鍵を Gist へ置き、その Raw URL をトークンへ書き込んでおくと、別 PC でもトークン単体から `fetch` で公開鍵を取り込める。

1. **公開鍵（`.asc`）を書き出す**
   ```bash
   gpg --list-keys
   gpg --armor --export <KEYID> > my-public-key.asc
   ```
   - 先頭が `-----BEGIN PGP PUBLIC KEY BLOCK-----` であることを確認する（公開鍵のみなので Gist に置いて問題ない）。
2. **GitHub Gist にアップロードして Raw URL を用意する**
   - `my-public-key.asc` を Gist（Public / Secret どちらでも可）に作成し、**Raw** ボタンの URL から途中のコミットハッシュを取り除いた URL を使う：
     ```text
     https://gist.githubusercontent.com/<USER>/<GIST_ID>/raw/my-public-key.asc
     ```
   - コミットハッシュを省くことで、URL が短く収まる（GnuPG の URL 上限 254 文字対策）うえ、後日 Gist を更新（有効期限延長など）しても常に最新版を取得できる。
3. **トークンに URL を書き込む**
   ```text
   $ gpg --card-edit
   gpg/card> admin
   gpg/card> url
     # 上記の Raw URL を貼り付け（Admin PIN 入力）
   gpg/card> quit
   ```

### 4-3. 別 PC で使うとき
```text
$ gpg --card-edit
gpg/card> fetch    # トークンに記録された Gist の Raw URL から公開鍵を自動取得＆インポート
gpg/card> quit
```
```bash
gpg --card-status  # 秘密鍵スタブを自動生成
```
- 別 PC で暗号化（`gpg --encrypt`）も警告なしで使う場合は、鍵の信頼度を最大に設定しておく：
  ```text
  $ gpg --edit-key <KEYID>
  gpg> trust
    # 5（I trust ultimately） → y
  gpg> quit
  ```
- ※オフライン環境や URL 未登録の場合は、`gpg --import my-public-key.asc` → `gpg --card-status` でも取り込める。

### 4-4. 日常の使い方
- **ファイル署名・検証**
  ```bash
  gpg --detach-sign --armor file.txt     # User PIN + BOOT ボタン
  gpg --verify file.txt.asc file.txt
  ```
- **暗号化・復号**
  ```bash
  gpg --encrypt -r <KEYID> file.txt
  gpg --decrypt file.txt.gpg > file.txt  # User PIN + BOOT ボタン
  ```
- **Git コミット署名**
  ```bash
  git config --global user.signingkey <KEYID>
  git config --global commit.gpgsign true
  git config --global tag.gpgsign true
  ```

### 4-5. SSH との棲み分け
OpenPGP の Auth スロットでも SSH は可能だが、`gpg-agent` 依存が増える。**SSH は FIDO2 の `ed25519-sk`（§3）、OpenPGP は Git 署名・ファイル暗号化**と分けるのがシンプルで安定する。

---

## 5. カスタムファームの仕様・変更点

- **新品基板に UF2 を焼くだけで即完了**（VID/PID `1050:0407`、UP 15 秒、WS2812 GPIO 22・輝度 5/15、タッチ要求時の黄色点滅以外は消灯、Chrome WebUSB 通知抑止、GnuPG `scdaemon` 直結対応）。
- **ファーム仕様上の注意**：
  - `alwaysUv` は実質固定（PIN 設定後は常に UV 必須、`fido2-token -D -u` は未実装 `0x2b`）。
  - `fido2-token -I` の `options` に `up` は表示されないが仕様通り（CTAP2 では省略＝`true`）。

| カスタム内容 | 変更箇所 | 内容 |
|---|---|---|
| USB VID:PID を `1050:0407` に変更 | `CMakeLists.txt` | `USB_VID=0x1050`、`USB_PID=0x0407`（YubiKey 5 互換・私用のみ） |
| WS2812 / GPIO 22 をデフォルト化 | `CMakeLists.txt` | `add_definitions(-DPICO_DEFAULT_WS2812_PIN=22)` を追加 |
| デフォルト LED 輝度を調整 | `pico-keys-sdk/src/led/led_ws2812.c` | 未設定時のフォールバックを `MAX_BTNESS`(15) → `5` へ変更 |
| デフォルト UP タイムアウトを有効化 | `pico-keys-sdk/src/main.c` | `wait_button()` の `button_timeout = 0;` → `15000;`（15 秒）へ変更 |
| タッチ待ち以外を完全消灯 | `pico-keys-sdk/src/led/led.h` / `led.c` | `MODE_BUTTON` 以外を `LED_COLOR_OFF`（輝度 0）にし、モード切替時に即点灯・即消灯するよう修正 |
| Chrome の WebUSB 通知を抑止 | `pico-keys-sdk/src/usb/usb_descriptors.c` | `TUD_BOS_WEBUSB_DESCRIPTOR(VENDOR_REQUEST_WEBUSB, 1)` の `1` → `0` に変更 |
| `pcscd` なし GnuPG CCID 修正 | `pico-keys-sdk/src/usb/ccid/ccid.c` | `ccid_control_xfer_cb()` で `return false;` を返し、TinyUSB 標準の `SET_INTERFACE` 応答を通す |
| HID/CCID `apdu.rdata` 競合修正 | `pico-keys-sdk/src/usb/hid/hid.c` / `ccid/ccid.c` / `usb.c` | Core 1 実行中・タッチ待ち中の `is_busy()` ガードと `apdu.rdata` 退避・復元を追加し、並行 HID/CCID アクセスでの署名破損を防止 |
| OpenPGP Reset Code 修正 | `pico-openpgp/src/openpgp/cmd_put_data.c` / `openpgp.c` / `cmd_reset_retry.c` | Reset Code 設定時のリトライカウンタ復帰（`pin_reset_retries`）と `load_dek()` の `has_rc` 復号を追加 |

- **動作確認テスト**：`./test/test_token.py` で FIDO2 / SSH / OpenPGP（＋PIN ロック復旧・HID/CCID 並行アクセス回帰テスト）を一通り検証可能（詳細は `test/README.md`）。

---

## 6. トラブルシューティング早見表

| 症状 | 原因 | 対処 |
|---|---|---|
| `gpg --card-status` で `No such device` | `pcscd` なし環境で `~/.gnupg/scdaemon.conf` に `disable-ccid` が残っている（または逆に `pcscd` と競合している） | `pcscd` なしなら `disable-ccid` を消して `gpgconf --kill scdaemon`（`pcscd` ありなら `disable-ccid`＋`pcsc-shared`） |
| SSH がパスワード認証に落ち、`ssh -v` に `FIDO_ERR_RX_NOT_CBOR` が出る | `-O verify-required` 無しの鍵＋トークンの `alwaysUv` 固定が衝突 | `-O resident -O verify-required` で鍵を作り直す（§3-1） |
| SSH で `signing failed ...: invalid format` が出る | タッチ待ちタイムアウト（15 秒超過）や PIN 打ち間違い | PIN と 15 秒以内の BOOT ボタン押下をやり直す |
| `ssh-keygen -K` で取り出した鍵が `ssh` で使われない | ファイル名が `id_ed25519_sk_rk_*` でデフォルト名でない | リネーム／`ssh-add`／`~/.ssh/config` の `IdentityFile` 指定（§3-3） |
