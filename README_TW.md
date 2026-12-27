# bloodkey-rp2350

[English](README.md) | [繁體中文](README_TW.md)

以官方 stock [Blood](https://github.com/anomalyco/blood) `v0.0.24` 實作、運行於 Raspberry Pi RP2350 Hazard3（RISC-V `RV32IMAC`）的實驗性 FIDO2 / CTAP2（`FIDO_2_0`、`ES256`）USB 安全金鑰韌體。實測平台為 Waveshare RP2350-Zero。

> [!CAUTION]
> 本專案基於 pre-alpha 階段的 Blood，僅供實驗與拋棄式測試帳號使用。
> 所有韌體與憑證僅存放於外部 QSPI Flash，不寫入 OTP、eFuse 或 Secure Boot 鎖定狀態。

## 範圍與限制

- **已支援**：`FIDO_2_0`、`ES256`（P-256）、`ClientPIN` Protocol 1（`getRetries`、`getKeyAgreement`、`setPIN`、`changePIN`、`getPinToken`、連錯 3 次 `PIN_AUTH_BLOCKED` / 累計 8 次 `PIN_BLOCKED`、先寫 Flash 扣次再比對）、Discoverable Passkey（`rk: true`，A/B QSPI Flash 最多存 8 筆並支援 `BKY1 -> BKY2` 自動遷移）、`packed` self-attestation（`fmt="packed"`）、`GetInfo`、`MakeCredential`、`GetAssertion`、`GetNextAssertion`（30 秒游標＋CID 綁定）、`Reset`（上電 10 秒內有效）、`CTAPHID`（`INIT`、`PING`、`CBOR`、`CANCEL`、`KEEPALIVE`、`ERROR`）。
- **未實作**：CTAP 2.1 擴充（`credProtect`、`credentialManagement`、`largeBlobs`）、ClientPIN Protocol 2、`U2F`、斷電撕裂實機測試。
- **分工邊界**：密碼學原語由 C 端 `mbedTLS`（ECDSA P-256、ECDH P-256、AES-256-CBC、零 heap RFC 2104 HMAC-SHA-256、SHA-256、硬體播種 `CTR_DRBG`）負責；Blood 負責 CTAP2 canonical CBOR、`ClientPIN` 與 Passkey 狀態機，以及編譯期 `linear UserPresenceToken` / `UserVerificationToken`。

## 架構

```text
+-----------------------------------------------------------------------+
|                       RP2350 (Hazard3 RV32IMAC)                       |
|                                                                       |
|  C / pico-sdk 2.3.1 外殼             Blood 0.0.24 (libblood_ctap.a)   |
|  - TinyUSB 4 介面複合裝置            - CTAP2 canonical CBOR 編解碼    |
|    ITF 0/1: CDC ACM                  - FIDO_2_0 狀態機                |
|    ITF 2:   pico_usb_reset           - linear UserPresenceToken       |
|    ITF 3:   FIDO2 HID (0xF1D0/0x01)  - @budget(max_heap_allocs: 0)    |
|  - mbedTLS P-256 / SHA-256 / DRBG    - wasm32 IR -> LLVM 23 RV32IMAC  |
|    + ECDH / AES-256-CBC / HMAC       - ClientPIN v1 + Passkeys (rk)   |
|  - QSPI Flash A/B [0x3FE000,0x400000)  (不連 host runtime)            |
|  - SRAM BOOTSEL 偵測 + PIO WS2812                                     |
+-----------------------------------------------------------------------+
```

## 實測數據（RP2350-Zero，`waveshare_rp2350_zero`）

| 項目 | 結果 |
| :--- | :--- |
| Blood CTAP2 靜態函式庫（`libblood_ctap.a`） | `51,206 B` `.text`、`0 B` `.data`、`0 B` `.bss` |
| 完整韌體 ELF（`bloodkey_fido.elf`） | `153.3 KB` `.text`、`15.0 KB` `.bss`、`0` 個 OTP 寫入/鎖定符號、`3,934 KiB` Flash 剩餘空間 |
| 主機端 Blood 單元測試（`blood test`） | `13/13` 通過（含 `@budget(max_heap_allocs: 0)` 與 `BKY1 -> BKY2` 遷移） |
| Blood `pkg/verify` 狀態機模型驗證 | `Spec.explore` + `Spec.liveness`：`Proof.Proved`（`278` 狀態、`1,456` 轉換邊、深度 `15`）；`Spec.conform` 直測實作程式碼：`Proof.Proved`（`98` 狀態、`363` 邊） |
| 實機 FIDO2 / Passkey 測試套件（`verify_fido_hw.py`） | `14/14` 通過（含 `ClientPIN` v1、連錯 3 次鎖定＋重開解鎖、2 筆 Passkey、`GetNextAssertion`、UV=0 隱私過濾、ES256 DER 驗簽與 Reset 抹除舊槽） |
| 瀏覽器實測（`webauthn.io`） | 實體按壓 `BOOT` 鍵註冊與登入通過 |
| OpenSSH 硬體金鑰（`ecdsa-sk`） | `ssh-keygen -t ecdsa-sk` 註冊、`-Y sign`/`verify`（`git` namespace）、`git commit -S`（GitHub `Verified`）與實機 `BKY1 -> BKY2` 遷移通過 |

## 建置環境（macOS Apple Silicon）

1. 系統常用工具：
   ```sh
   brew install cmake ninja llvm lld picotool
   ```
2. 專案隔離工具（已列入 `.gitignore`）：
   - 官方 `blood v0.0.24`（`blood-0.0.24-macos-arm64.tar.gz`）解壓至 `.tools/blood/`
   - Raspberry Pi 官方 `riscv-toolchain-16-mac.zip`（`raspberrypi/pico-sdk-tools`）解壓至 `.tools/riscv-toolchain/`
   - `raspberrypi/pico-sdk`（`2.3.1`，含 `lib/tinyusb` 與 `lib/mbedtls` submodule）clone 至 `third_party/pico-sdk/`

若非 Homebrew 路徑，可用 `LLVM_BIN=/path/to/llvm/bin` 覆寫 LLVM 位置。

## 建置與刷機

```sh
# 建置乾淨的實體按鍵版韌體（SIM_TOUCH=OFF）
./tools/build_fido.sh

# 首次刷入（按住 BOOT 鍵插上 USB 進 BOOTSEL）
picotool load -v -x build/fw_fido_blood/bloodkey_fido.uf2

# 後續免按鍵更新（透過 ITF 2 pico_usb_reset）
picotool load -f -v -x build/fw_fido_blood/bloodkey_fido.uf2
```

> 若板子原先殘留 RP2350 Flash 分區表（例如曾刷過 `RS-Key`），請先用 `tools/clear_pt/` 的 SRAM-only 工具清除 Flash sector 0，再刷入 `rp2350-riscv` UF2。

## 驗證方式

### 1. 實體 `BOOT` 鍵 + LED + 重開機持久化測試

```sh
uv run --with fido2 --with cryptography python3 tools/test_physical_touch.py
```

### 2. 瀏覽器 Passkey 實測（`https://webauthn.io`）

維持預設設定即可（原生支援 Discoverable Passkey 與 `ClientPIN` Protocol 1）。點擊 **Register** → 選擇 **Security Key**，照 macOS / 瀏覽器提示設定或輸入 PIN，看到板子閃藍燈時輕按一下 `BOOT` 鍵；接著點擊 **Authenticate** 即可用剛存入的 Passkey 登入。

### 3. OpenSSH `ecdsa-sk` 與 Git Commit 簽章

macOS 內建 OpenSSH 未編入 FIDO2 支援，需先安裝 Homebrew 版（`brew install openssh`，實測版本 `OpenSSH 10.6p2` + `libfido2 1.17.0_2`）：

```sh
/opt/homebrew/bin/ssh-keygen -t ecdsa-sk -f ~/.ssh/id_ecdsa_sk_bloodkey -N ""
git config gpg.format ssh
git config gpg.ssh.program /opt/homebrew/bin/ssh-keygen
git config user.signingkey ~/.ssh/id_ecdsa_sk_bloodkey.pub
git commit -S -m "signed by Blood on RP2350"
```

### 4. 全自動實驗室測試（隔離的 `SIM_TOUCH=ON` 映像）

```sh
BLOODKEY_CDC_SIM_TOUCH=ON ./tools/build_fido.sh
picotool load -f -v -x build/fw_fido_blood_lab/bloodkey_fido.uf2
uv run --with fido2 --with cryptography python3 tools/verify_fido_hw.py

# 測試完成後請刷回乾淨的實體按鍵版
picotool load -f -v -x build/fw_fido_blood/bloodkey_fido.uf2
```

## 狀態燈號（GPIO 16，Waveshare RGB 順序）

| 燈號 | 狀態 |
| :--- | :--- |
| 微亮青綠呼吸 | 待機就緒 |
| 藍燈快閃 | 等待按壓實體 `BOOT` 鍵 |
| 暖黃 | 加密 / 寫入 Flash 處理中 |
| 亮綠閃一下（450 ms） | 操作成功 |
| 紅橘閃一下（450 ms） | 取消 / 逾時 / 錯誤 |
| 純紅慢閃 | Blood fatal trap（仍維持 USB reset 可重刷） |

若板子改版採用 GRB 順序，建置時加上 `-DBLOODKEY_LED_ORDER_RGB=0`。

## 目錄結構

- `blood_core_ctap/` — 純 Blood `FIDO_2_0` canonical CBOR 編解碼、CTAP2 核心與主機測試。
- `blood_core/` — Phase 1 smoke 與 C/Blood 雙向 ABI 探針。
- `toolchain/` — `retarget_rv32.py`（`wasm32` IR 轉 `RV32IMAC` 靜態函式庫）與嵌入式 Blood runtime shim（`blood_rt_rp2350.c`）。
- `firmware_fido/` — 4 介面 TinyUSB FIDO2 外殼、`mbedTLS` P-256、QSPI Flash A/B、SRAM BOOTSEL 採樣與 PIO WS2812 驅動。
- `firmware/` — 最小化 Phase 1 CDC + `pico_usb_reset` 驗證韌體。
- `tools/` — 建置腳本（`build_fido.sh`、`build_phase1.sh`）、SRAM 分區表清除工具（`clear_pt/`）與實機測試腳本（`verify_fido_hw.py`、`test_physical_touch.py`、`verify_phase1_hw.py`）。
- `PLAN.md`、`docs/architecture.md` — 設計合約、FFI ABI 與驗證關卡。

## 授權

[MIT](LICENSE)
