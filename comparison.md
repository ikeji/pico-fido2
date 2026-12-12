# pico-fido2 と類似 OSS セキュリティトークンプロジェクトの比較

本ドキュメントは、現在利用している `pico-fido2`（`librekeys/pico-fido2` ベースのカスタム版：RP2350 上で **FIDO2 / パスキー + SSH `ed25519-sk` + OpenPGP / PIV スマートカード** を 1 本に統合し、OTP / Secure Boot / Secure Lock を活用する構成）を基準に、類似の OSS ファームウェア・トークンプロジェクトを比較したメモです。

---

## 1. 主要プロジェクト一覧比較

| プロジェクト | 主な対象ハード | 言語 / 基盤 | 対応プロトコル | 鍵のハード保護（DIY時） | ライセンス | 特徴・立ち位置 |
|---|---|---|---|---|---|---|
| **`librekeys/pico-fido2`**（現在） | RP2350 / RP2040 / ESP32-S2,S3 | C (`pico-sdk`, `mbedtls`) | FIDO2 / U2F / OpenPGP / PIV / OATH / OTP | **RP2350**: OTP + Secure Boot + Secure Lock<br>※RP2040 は保護なし | AGPLv3 | 本家の2025年12月コミュニティ版フォーク。FIDO2 + OpenPGP + PIV が 1 本に統合（PIV は `pico-openpgp` 経由で内蔵）、完全 FOSS |
| **`polhenarejos/pico-fido`**（本家 PicoKeys） | RP2350 / RP2040 / ESP32-S2,S3 | C (`pico-sdk`, `mbedtls`) | FIDO2 / U2F / OATH / OTP（※OpenPGP / PIV は基本別ファーム） | **RP2350**: OTP + Secure Boot + Secure Lock | AGPLv3（+ 商用 Enterprise） | 元祖。近年は商用・Enterprise 機能や独自 PicoKey App 連携にシフト |
| **`TheMaxMur/RS-Key`** | **RP2350** | **Rust** (`no_std`, `embassy`) | FIDO2 / U2F / OpenPGP / PIV / OATH | **RP2350**: OTP + Secure Boot | AGPLv3 | **RP2350 での直接のライバル**。Rust 製・`rsk` CLI 付きだが実験的ステータス |
| **`danielinux/fidelio`** | RP2040 | C (`wolfSSL`, `wolfCOSE`) | FIDO2 / U2F（+ **ML-DSA** 耐量子） | SRAM PUF（起動時 SRAM から鍵復元） | GPLv3+ | OpenPGP / PIV なし。耐量子暗号や SRAM PUF など実験色が強い |
| **`Gnuk`**（FSIJ / FST-01） | STM32F103（FST-01 / Blue Pill / ST-LINK クローン等） | C (`Chopstx`) | **OpenPGP のみ**（GPG / SSH 認証・署名・復号） | STM32 Flash RDP + PIN 由来暗号化 + KDF-DO | GPLv3+ | **OpenPGP トークンの元祖・定番**。FIDO2/U2F 非対応だが極めて枯れていて完全自由ソフトウェア。Nitrokey Start のベース |
| **`CanoKey`** (`canokey-core`) | STM32L432 / nRF52840（実験的） / 専用 SE 版 | C | FIDO2 / U2F / OpenPGP / PIV / OATH | STM32/nRF は MCU 保護、製品版はセキュアエレメント | Apache-2.0 | プロトコル網羅性が高い。**RP2350 / ESP32 は非対応** |
| **`Google OpenSK`** | nRF52840 / OpenTitan | **Rust** + Tock OS | FIDO2 / U2F のみ | 基板依存（nRF52840 は限定） | Apache-2.0 | Google 製リファレンス実装（PoC 扱い）。OpenPGP なし、nRF52840 は **Ed25519 非対応** |
| **`SoloKeys Solo 1`** | STM32L432（NUCLEO-L432KC / Solo 1 基板） | C | FIDO2 / U2F のみ | STM32 Flash RDP | Apache-2.0 / MIT | 元祖 OSS FIDO2 キー。現在は後継の Solo 2 へ移行（レガシー寄り） |
| **`Nitrokey 3`** / **`Solo 2`** | NXP LPC55S69 / nRF52840（+ SE050） | **Rust** (`Trussed`) | NK3: FIDO2 / OpenPGP / PIV / TOTP<br>Solo 2: FIDO2 / U2F | TrustZone + Secure Boot（NK3 一部は SE 搭載） | Apache-2.0 / MIT | 専用ハード前提の本格 OSS キー。認証や長期保守の安心感が高い |
| **`FIDO2Applet`**（JavaCard） | JavaCard 3.0.4+（スマートカード / NFC） | JavaCard | FIDO2（SmartPGP 併用で OpenPGP 可） | **専用セキュアエレメント**（高耐タンパ） | GPLv3 | 汎用 MCU より物理攻撃耐性が圧倒的に高い。ただしカードリーダ / NFC 前提 |
| **`Tillitis TKey`** | Lattice FPGA (iCE40) 上の RISC-V | C / Go 等（アプリ毎） | アプリ差し替え（SSH / OpenPGP / FIDO2 移植版等） | FPGA + UDS + RAM 実行（ステートレス） | GPLv2 / BSD 等 | 接続のたびにアプリを RAM ロードして鍵を導出する独自設計の完全 OSS トークン |

---

## 2. カテゴリ別の詳細比較

### ① 今の RP2350 基板にそのまま焼ける直接の類似プロジェクト

#### `TheMaxMur/RS-Key`（最有力ライバル）
* **強み**:
  * `no_std` Rust（`embassy`）で書かれており、C 実装の `pico-fido2` に比べてメモリ安全性が高い。
  * FIDO2 / WebAuthn / SSH & Git 署名 / OpenPGP / PIV / OATH に対応しており、プロトコル網羅性は `pico-fido2` と同等。
  * 専用ホスト CLI（`rsk`）が用意されており、ウォレット風のシードバックアップや RP2350 の Secure Boot プロビジョニングが整理されている。
* **弱み・注意点**:
  * リポジトリ自身が **experimental（実験的）・外部セキュリティ監査なし** と明記している新しいプロジェクト。
  * 汎用基板ごとのピンカスタマイズ（WS2812 LED の GPIO 変更など）や、各種 OS / ブラウザ / `gpg` との実戦互換性は `pico-fido2` ほど枯れていない。

#### `polhenarejos/pico-fido`（本家 PicoKeys）
* **関係性**: `pico-fido2` の源流。
* **違い**:
  * 2025年12月のリポジトリ再編前後から、商用 Enterprise 機能や独自管理アプリ（PicoKey App）との結びつきが強まっている。
  * その直前のコミュニティ版から完全 FOSS（AGPLv3）と自由なビルド環境を維持するために分岐したのが `librekeys/pico-fido2`。
  * 本家では基本的に `pico-fido`（FIDO2 + OATH）と `pico-openpgp`（OpenPGP + PIV）が別ファームに分かれており、1 本統合版を自由にビルド・カスタムできる点が `librekeys/pico-fido2` 側の利点。

#### `danielinux/fidelio`
* **特徴**: RP2040 向け、C + `wolfSSL` / `wolfCOSE` による FIDO2 / U2F 実装。
* **違い**:
  * OpenPGP 非対応で、現行用途の完全な置き換えにはならない。
  * 一方で、RP2040 に OTP がない弱点を **SRAM PUF（電源投入時の SRAM パターンからマスター鍵を復元）** で補う方式や、耐量子署名アルゴリズム **ML-DSA（Dilithium）** 対応など、技術的アプローチがユニーク。

---

### ② 別マイコン基板で自作する OSS プロジェクト

#### `Gnuk`（FSIJ / FST-01）
* **概要**: 新部裕氏（FSIJ）が開発・保守する、完全自由ソフトウェアの USB 暗号トークン実装。**Nitrokey Start** のベースにもなっている。
* **対応ハード・基盤**:
  * **STM32F103**（ARM Cortex-M3）向け。公式ハードは **FST-01 / FST-01G / FST-01SZ** だが供給が限られるため、DIY では安価な **Blue Pill（STM32F103C8T6）** や ST-LINK クローン基板に SWD 書き込みして使われることも多い。
  * 独自の超軽量スレッドライブラリ **Chopstx** 上で動作し、コードベースが小さく監査性・信頼性が非常に高い。
* **機能面の違い（`pico-fido2` との決定的な差）**:
  * **OpenPGP カード（v2 / v3、RSA および Ed25519 / Curve25519 / secp256k1 等の ECC）に特化**しており、GnuPG や `gpg-agent` 経由の SSH 認証で圧倒的な実績がある。
  * 一方で **FIDO2 / WebAuthn / U2F（パスキーや `ssh-keygen -t ed25519-sk`）には非対応**。Web パスキー用途には別途トークンが必要になる。
* **セキュリティ設計**:
  * STM32F103 の Flash Read-Out Protection（RDP）に加え、秘密鍵を PIN 由来鍵で暗号化保存し、**KDF-DO**（ホスト側での反復ハッシュ導出）にも対応することで、万一のフラッシュダンプ時にもオフライン総当たり耐性を高めている。
  * ただし物理ボタンによるタッチ確認（User Presence）は基本構成では持たない（FST-01 等のハード制約による）。

#### `CanoKey`（`canokey-core` / `canokey-stm32` / `canokey-nrf52`）
* **特徴**: DIY 系 OSS トークンの中で `pico-fido` と並ぶ定番。FIDO2 + OpenPGP v3.4 + PIV + OATH を 1 本でこなす。
* **違い**:
  * 公式 DIY 対応は **STM32L432KC**（NUCLEO-L432KC 等）、実験的ポートとして **nRF52840 ドングル**（PCA10059 / Ebyte E104-BT5040U 等）があるが、**RP2350 / RP2040 / ESP32 には非対応**。
  * 商用製品版（CanoKey Pigeon / Canary）はセキュアエレメント搭載で、ML-DSA 等の新機能展開も早い。

#### `Google OpenSK`
* **特徴**: Google 製の Rust + **Tock OS** による FIDO2 / U2F リファレンス実装（主に Nordic **nRF52840** Dongle / MDK 向け）。
* **違い**:
  * マイクロカーネル分離と Rust による設計の美しさが強みだが、公式に研究・PoC 位置づけ。
  * **OpenPGP 非対応**、かつ nRF52840 ターゲットでは **Ed25519 非対応**のため、`ed25519-sk` や GPG を使う現在の構成の代替にはなりにくい。

#### `SoloKeys Solo 1`
* **特徴**: STM32L432 ベースの元祖 OSS FIDO2 キー。NUCLEO-L432KC 等に DIY フラッシュ可能。
* **違い**: FIDO2 / U2F 専用（OpenPGP なし）。現在は後継の Solo 2（Rust / Trussed）に移行しておりレガシー扱い。

---

### ③ 市販専用ハードウェア前提の OSS プロジェクト

#### `Nitrokey 3` / `Solo 2`（`Trussed` フレームワーク）
* **特徴**: Rust の共通暗号ファームウェア基盤 **Trussed** 上で動作。
  * **Solo 2**（NXP LPC55S69）: FIDO2 / U2F 特化。
  * **Nitrokey 3**（LPC55S69 または nRF52840 + 一部モデルで NXP SE050 セキュアエレメント）: FIDO2 + OpenPGP + PIV + パスワードセーフ + TOTP に対応し、FIDO L1 認証取得モデルもある。
* **違い**: 安価な汎用マイコン基板に焼く DIY 用途ではなく市販製品前提だが、筐体・物理耐性・認証・長期サポートの安心感では DIY 基板より一段上。

#### `FIDO2Applet`（JavaCard）
* **特徴**: `BryanJacobs/FIDO2Applet` 等のアプレットを JavaCard 3.0.4+ 対応スマートカード／NFC トークンに導入。`SmartPGP` と同居させれば FIDO2 + OpenPGP も可能。
* **違い**: 汎用 MCU（RP2350 や STM32）ではなく**専用セキュアエレメント**上で動くため、サイドチャネル攻撃や物理抽出への耐性が最も高い。反面、USB-A 直挿しの手軽さはなくリーダや NFC が前提。

#### `Tillitis TKey`
* **特徴**: Lattice FPGA（iCE40 UP5K）上の RISC-V ソフトコアで動くステートレス設計の OSS トークン。挿すたびにホストからアプリを RAM ロードし、UDS（Unique Device Secret）とアプリのハッシュから鍵を導出する。
* **違い**: 常駐型マルチプロトコルキーとは設計思想が大きく異なる（SSH / OpenPGP 用アプリのほか、FIDO2 移植版も存在）。

---

## 3. 目的別の選び分け

* **今の RP2350 基板のまま別ファームを試したい**:
  * **`RS-Key`** が最有力（Rust 製 + `rsk` CLI）。ただし実験的ステータスなのでサブ基板での検証推奨。
* **安価な RP2350 基板 1 枚で「FIDO2 + `ed25519-sk` + OpenPGP + PIV + OTP 保護」を実用したい**:
  * 現状の **`librekeys/pico-fido2`（カスタム版）** が最もバランスが良い。
* **FIDO2 は不要で、最も枯れた・監査性の高い完全自由ソフトウェアの OpenPGP 専用トークンがほしい**:
  * **`Gnuk`**（STM32F103 / FST-01 / Blue Pill）が鉄板。
* **物理攻撃耐性（専用セキュアエレメント）や NFC・市販品品質へステップアップしたい**:
  * **Nitrokey 3**、**CanoKey（製品版）**、または **JavaCard（`FIDO2Applet` + `SmartPGP`）** が次の選択肢。
