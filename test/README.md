# pico-fido2 トークン半自動テストスイート

`CHEATSHEET.md` に記載された FIDO2 / SSH (`ed25519-sk`) / OpenPGP (GnuPG) の一連の操作を、トークン初期化から通して検証するための半自動テストプログラムです。

- **ボタン押下が必要な場面**では、目立つ画面バナーと合成チャイム音（`pw-play` / `paplay` / `aplay` / `ffplay` / 端末ベル）で通知します。
- **実行ログ**はコンソール表示に加え、`test/logs/test_YYYYMMDD_HHMMSS.log`（および最新へのシンボリックリンク `test/logs/latest.log`）にタイムスタンプ・全コマンド出力付きで保存されます。
- **PC 側の設定は汚しません**：SSH 鍵・GnuPG (`GNUPGHOME`)・テストファイル・Git リポジトリはすべて一時ディレクトリ内で実行・クリーンアップされます（`~/.gnupg/scdaemon.conf` がある場合のみ読み取り専用で一時 `GNUPGHOME` へコピーして `pcscd` 環境を引き継ぎます）。
- **注意**：テスト開始時にトークン内の FIDO2 / OpenPGP データを初期化（Factory Reset）します（`--skip-reset` でスキップ可能）。

## 前提ツール

```bash
sudo apt install fido2-tools gnupg openssh-client git
```

Python 3 標準ライブラリのみで動作します（追加の pip パッケージ不要）。

## 使い方

```bash
# 全テストを実行（FIDO2 → SSH → OpenPGP）
./test/test_token.py

# 特定のスイートだけ実行
./test/test_token.py --only fido2 ssh
./test/test_token.py --only gpg

# 通知音の動作確認だけ行う
./test/test_token.py --test-sound

# 各コマンドの詳細出力を画面にもリアルタイム表示する
./test/test_token.py -v

# デバッグ用に一時ディレクトリ (GNUPGHOME 等) を残す
./test/test_token.py --keep-temp
```

## 主なオプション

| オプション | 説明 |
|---|---|
| `--only fido2 ssh gpg` | 実行するスイートを絞る |
| `--device /dev/hidrawX` | FIDO2 デバイスパスを明示指定 |
| `--skip-reset` | FIDO2 / OpenPGP のファクトリーリセットをスキップ |
| `--no-sound` | 通知音を無効化 |
| `--test-sound` | 通知音（touch / action / pass / fail）を鳴らして終了 |
| `-y`, `--yes` | 開始前の初期化確認プロンプトをスキップ |
| `-v`, `--verbose` | コマンドの stdout/stderr をコンソールにも表示 |
| `--keep-temp` | 一時作業ディレクトリを終了後も削除しない |
| `--stop-on-fail` | 最初の失敗で即座に中断 |

## テスト内容

### 1. FIDO2 (`fido2`)
1. ファクトリーリセット（`fido2-token -R`、USB 抜き差し案内＋ボタン押下）
2. PIN 初期設定（`fido2-token -S`）
3. 誤 PIN 入力でリトライ減少（8→7）確認 → PIN 変更（`fido2-token -C`）で 8 復帰確認
4. `ES256` クレデンシャル作成・検証・認証署名検証（`fido2-cred` / `fido2-assert`）
5. `EdDSA`（Ed25519, resident key）クレデンシャル作成・検証・認証署名検証
6. Resident Key 一覧取得（`fido2-token -L -r` / `-L -k`）と削除（`fido2-token -D`）
7. 回帰テスト：FIDO2 タッチ待ち中のキャンセル（`SIGINT` → `CTAPHID_CANCEL`）後に即時復帰できること

### 2. SSH (`ssh`)
1. `ssh-keygen -t ed25519-sk -O resident -O application=ssh:pico-test -O verify-required` で鍵作成
2. 別ディレクトリで `ssh-keygen -K` による鍵ハンドル取り出し＆公開鍵一致確認
3. 取り出した鍵でデータ署名＆検証（`ssh-keygen -Y sign` / `ssh-keygen -Y verify`）
4. テスト用 SSH Resident Key の後片付け

### 3. OpenPGP / GnuPG (`gpg`)
1. カード初期化（`factory-reset`）とリトライカウンタ確認（`3 0 3`）
2. Admin PIN / User PIN 変更、Reset Code 設定とリトライカウンタ確認（`3 3 3`）
3. 所有者名設定・鍵方式変更（Ed25519 / Cv25519）・タッチ確認 UIF（Sign/Decrypt/Auth すべて on）
4. トークン内鍵生成（`generate`）と公開鍵エクスポート
5. 一時ファイルの署名・検証（`gpg --detach-sign` / `--verify`）＋改ざん検知（ネガティブテスト）
6. 一時ファイルの暗号化・復号ラウンドトリップ（`gpg --encrypt` / `--decrypt`）
7. 一時 Git リポジトリでのコミット署名・検証（`git commit -S` / `git verify-commit`）
8. 別 PC 想定（第 2 の新規 `GNUPGHOME` へ公開鍵のみインポート → `gpg --card-status` スタブ生成 → 復号）
9. User PIN を 3 回間違えてロック（`0 3 3`）→ **Reset Code** で解除（`3 3 3`）→ 新 PIN で復号成功を確認
10. User PIN を再度 3 回間違えてロック（`0 3 3`）→ **Admin PIN** で解除（`3 3 3`）→ 新 PIN で署名検証成功を確認
11. 回帰テスト：OpenPGP 署名のタッチ待ち中に裏スレッドから `fido2-token -I` を並行実行しても署名が壊れず、直後に HID も正常復帰すること
12. 回帰テスト：FIDO2 認証のタッチ待ち中に裏スレッドから `gpg --card-status` を並行実行しても FIDO2 検証が壊れず、直後に CCID も正常復帰すること
