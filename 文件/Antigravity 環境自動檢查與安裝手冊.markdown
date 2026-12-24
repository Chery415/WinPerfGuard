# WinPerfGuard v1.2 — 開發環境自動檢查與安裝手冊 (`ENV_SETUP.md`)

> **給 Google Antigravity Agent 的執行指令**：
> 請依序讀取並執行本文件中的檢查步驟。目標是確認本台 **Windows 10/11 (64-bit) 開發機** 是否已具備開發與打包 `WinPerfGuard v1.2` 所需的全部工具與 Python 套件。
>
> **執行原則**：
> 1. **先檢查，再安裝**：已符合版本要求的工具請直接跳過，不要重複安裝。
> 2. **權限與安全**：優先使用免系統管理員權限的使用者級安裝方式（例如 `winget` 或 `--scope user`）。若需要跳出 UAC 或修改系統環境變數，請先向使用者說明再執行。
> 3. **禁止安裝禁用套件**：嚴禁安裝 `pandas`、`numpy`、`matplotlib`、`scipy`、`PyQt5`、`PyQt6`、`PySide6`、`wmi`、`weasyprint`。
> 4. **完整回報**：全部執行完畢後，請依據文末「最終驗收清單」逐項回報檢查結果與實際版本號。

---

## 步驟一：檢查作業系統與終端機環境

請在 PowerShell 中確認目前為 Windows 64-bit 環境，並檢查 `winget`（Windows 套件管理員）是否可用：

```powershell
# 確認 OS 與架構
[System.Environment]::OSVersion.VersionString
[System.Environment]::Is64BitOperatingSystem

# 確認 winget 是否可用
winget --version
```

- **若為非 Windows 環境**：請立即停止並提醒使用者，PyInstaller 無法在非 Windows 環境交叉編譯出 Windows `.exe` 執行檔。
- **若 `winget` 不可用**：後續安裝 Python 與 Git 時，請改用官方直連下載安裝檔方式，並提示使用者手動完成安裝精靈。

---

## 步驟二：檢查並自動安裝 Python（64-bit）

目標版本：**Python 3.12 ~ 3.15（64-bit）**（建議 3.14 或 3.15，若已安裝 3.12.10 以上亦可）。

### 1. 檢查指令
```powershell
python --version
python -c "import struct; print(struct.calcsize('P') * 8)"
```
- **通過條件**：版本介於 `3.12.x` 至 `3.15.x`，且位元數輸出為 `64`。
- **若未安裝或找不到 `python`**：請執行下方自動安裝指令。

### 2. 自動安裝指令（未通過時執行）
```powershell
# 使用 winget 安裝 Python 3.14（使用者層級、自動加入 PATH）
winget install -e --id Python.Python.3.14 --scope user --accept-package-agreements --accept-source-agreements
```
> **備援方案**：若 `winget` 失敗，請引導使用者前往官方下載頁手動安裝（務必勾選 **Add python.exe to PATH**）：
> - Python 3.14：https://www.python.org/downloads/latest/python3.14/
> - Python 3.15：https://www.python.org/downloads/latest/python3.15/
> - Python 3.12.10：https://www.python.org/downloads/release/python-31210/

安裝完成後，請重新載入 PATH 或開啟新 PowerShell 視窗再次確認 `python --version` 與 `pip --version`。

---

## 步驟三：檢查並自動安裝 Git for Windows（x64）

### 1. 檢查指令
```powershell
git --version
```
- **通過條件**：可正常輸出 `git version 2.x.x`。
- **若未安裝或找不到 `git`**：請執行下方自動安裝指令。

### 2. 自動安裝指令（未通過時執行）
```powershell
winget install -e --id Git.Git --accept-package-agreements --accept-source-agreements
```
> **備援方案**：若 `winget` 失敗，請引導使用者前往官方下載頁安裝：https://git-scm.com/install/windows

---

## 步驟四：建立專案獨立虛擬環境（`.venv`）

在 `WinPerfGuard` 專案根目錄下執行，確保不污染系統全域 Python 環境，也不會把無關套件打包進執行檔：

```powershell
# 若 .venv 資料夾尚未存在，則建立之
if (-Not (Test-Path ".\.venv\Scripts\python.exe")) {
    python -m venv .venv
}

# 驗證虛擬環境中的 Python
.\.venv\Scripts\python.exe --version
```

> **提示**：後續所有 `pip` 與 `pytest` 指令建議直接呼叫 `.\.venv\Scripts\python.exe -m pip ...` 或先執行 `.\.venv\Scripts\Activate.ps1`，避免受到 PowerShell 執行原則（ExecutionPolicy）限制。

---

## 步驟五：檢查並安裝必要 Python 套件

請確認 `.venv` 中是否已安裝以下 **7 個必要套件**，若缺漏請自動安裝：

| 套件名稱 | 最低/參考版本 | 用途 |
| :--- | :--- | :--- |
| `psutil` | `>= 6.0` | 採集 12 核 CPU、行程全欄位、IOPS 次數、電源狀態與 DPC/ISR |
| `pystray` | `>= 0.19.5` | Windows 11 右下角系統匣常駐圖示與右鍵選單 |
| `Pillow` | `>= 10.0` | 動態繪製 16x16 系統匣綠/黃狀態圖示 |
| `python-docx` | `>= 1.1` | 匯出 Word (`.docx`) 正式診斷報告 |
| `fpdf2` | `>= 2.8` | 匯出輕量繁體中文 PDF 報告 |
| `pyinstaller` | `>= 6.10` | 打包為免安裝 `--onedir` 綠色資料夾 |
| `pytest` | `>= 8.0` | 開發期單元測試與驗證（不打包進公司端） |

### 1. 檢查指令
```powershell
.\.venv\Scripts\python.exe -m pip list
```

### 2. 自動安裝與更新指令
```powershell
# 更新 pip
.\.venv\Scripts\python.exe -m pip install --upgrade pip

# 安裝 WinPerfGuard 所需極簡套件清單
.\.venv\Scripts\python.exe -m pip install psutil pystray pillow python-docx fpdf2 pyinstaller pytest
```

### 3. 驗證 Python 內建模組與 Windows 原生字型
請執行以下單行指令，確認所有套件皆可正常 `import`，並檢查 Windows 11 內建微軟正黑體（`msjh.ttc`）是否存在：

```powershell
.\.venv\Scripts\python.exe -c "import psutil, pystray, PIL, docx, fpdf, PyInstaller, pytest, sqlite3, ctypes, tkinter, winreg; print('All imports OK')"

Test-Path "C:\Windows\Fonts\msjh.ttc"
```
- **若 `msjh.ttc` 為 `False`**：請於報告中提醒使用者，後續 Phase 3 需備援下載獨立繁中 `.ttf` 字型（如 Google Fonts `Noto Sans TC`：https://fonts.google.com/specimen/Noto+Sans+TC ）。

---

## 步驟六：最終驗收清單（請 Antigravity 逐項填寫回報）

完成上述所有步驟後，請在對話中輸出以下表格的實際檢查結果：

| 檢查項目 | 狀態（通過 / 已安裝 / 失敗） | 實際版本或路徑 | 備註 |
| :--- | :--- | :--- | :--- |
| Windows 64-bit 環境 | | | |
| Python (64-bit) | | | |
| Git for Windows | | | |
| 專案 `.venv` 虛擬環境 | | | |
| 7 個必要 Python 套件 | | | |
| 內建模組 import 測試 | | | |
| 繁中字型 `msjh.ttc` | | | |

若以上 7 項全數通過，請向使用者回報：**「WinPerfGuard v1.2 開發與打包環境已全部就緒，可以開始執行 Phase 1 開發！」**