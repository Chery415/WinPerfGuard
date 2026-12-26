# AGENTS.md — WinPerfGuard v1.2 開發硬性守則

1. 目標環境：Windows 11 (64-bit, 12-core CPU)、Standard User（無系統管理員權限）、被監控端未安裝 Python。
2. 效能紅線：常駐程序 (`--daemon`) 平均 CPU 必須 `< 1.0%`，Working Set RAM 必須 `< 50 MB`，且不可發生 PDH Handle 或記憶體洩漏。
3. 禁用清單：不可引入 `pandas`、`numpy`、`matplotlib`、`scipy`、`PyQt`、`Electron`、`WeasyPrint`、`WMI`（`win32com`/`wmi`）、PowerShell 或定期呼叫 `typeperf.exe`。
4. 原生盲區採集規範 (`pdh.dll`)：
   - 一律以 `ctypes` 呼叫 `pdh.dll` 之 `PdhAddEnglishCounterW`（繁中／英文 Windows 通用）並建立基線暖機採樣。
   - `% Processor Performance` 與 `% Disk Time` 必須使用 `PDH_FMT_DOUBLE | PDH_FMT_NOCAP100`。
   - `Avg. Disk sec/Read` 與 `Write` 必須 `× 1000` 轉為毫秒；磁碟佇列採用 `Avg. Disk Queue Length`。
   - 選配 GPU 階段 2 展開必須使用 `PdhGetFormattedCounterArrayW` 雙次取樣並於讀完立即關閉暫時 Query Handle。
5. 雙程序隔離：常駐主程序 (`--daemon`) 不可匯入 `python-docx` / `fpdf2` / `tkinter`；所有 GUI 與報告匯出必須由 `subprocess` 啟動獨立子程序 (`--export-ui` / `--export-worker`) 執行，結束即退出釋放記憶體。
6. 資料庫與關機保護：SQLite 啟用 `WAL`、`synchronous=NORMAL`、`cache_size=-4000`、`foreign_keys=ON`、`auto_vacuum=INCREMENTAL`；採 `process_catalog` 靜態去重與依外鍵順序之 14 天清理；另建 `HWND_MESSAGE` 隱藏視窗攔截 `WM_ENDSESSION` 執行 WAL checkpoint。
7. 容錯與免 Admin 自啟：逐欄位捕捉 `AccessDenied` / `NoSuchProcess`；Delta 採 `max(0, curr - prev)`；`sensors_battery()` 為 `None` 時視為 AC 供電；自啟採 `HKCU Run` → `Startup` 捷徑 → 個人工作排程三層降級。
8. 網路安全與字型確認：預設純本機離線運作；外部 AI API 與 GPU 選配預設皆關閉；Phase 3 須先驗證 `fpdf2` 載入 `msjh.ttc`（`.ttc` 字型集合）是否正常。

---

## 開發進度追蹤（WPG-ARCH-001 v1.2）

- [x] **Phase 1：骨架與資料庫層** — 目錄結構、`AGENTS.md`、`pyproject.toml`、`requirements.txt`、`config.py`、`storage/db.py`、`storage/retention.py`、`tests/test_storage_retention.py`
- [x] **Phase 2：雙軌採集與七大規則** — `sampler.py`、`process_filter.py`、`pdh_collector.py`、`gpu_collector.py`、`anomaly_engine.py`、`os_integration.py`
- [x] **Phase 3：全方位分析與五類匯出** — `offline_analyzer.py`、`ai_provider.py`、HTML/Word/PDF/MD 與 AI JSON v1.2 / CSV 匯出器
- [x] **Phase 4：雙程序 UI 與綠色打包** — `tray_app.py`、`export_dialog.py`、`main.py`、`build/WinPerfGuard.spec`、`build/build_release.ps1`
- [x] **GitHub 公開發布（`v1.2.0`）** — `README.md`、`文件/WinPerfGuard_v1.2_報告解讀說明書.md`、`Chery415/WinPerfGuard` 與 Release 資產（`WinPerfGuard_v1.2_Win64.zip` + `.sha256`）

---

## 待辦事項（Next Steps）

- [ ] 於實際公司 Windows 11（Standard User、無 Python）環境解壓 `dist/WinPerfGuard_v1.2_Win64.zip` 進行端對端驗收（AC-01～AC-10、1 小時／24 小時耐力壓測與三層自啟測試）。
- [ ] （選配）視需要將 `文件/WinPerfGuard_v1.2_安裝說明書.md` 與 `文件/WinPerfGuard_v1.2_使用者操作手冊.md` 轉出 `.docx` 或 `.pdf` 版本。
- [ ] （選配）若公司有 AppLocker／WDAC 政策，提供 `.sha256` 雜湊值向 IT 申請白名單放行。

---

## 工作日誌（Session Log）

### 2026-12-24
- **環境建置**：安裝 Python `3.14.11`（64-bit）、建立 `.venv`、安裝 7 個極簡套件（`psutil 7.2.2`、`pystray 0.19.5`、`Pillow 13.0.0`、`python-docx 1.2.0`、`fpdf2 2.9.0`、`pyinstaller 6.22.3`、`pytest 9.2.0`），驗證 `msjh.ttc` 繁中字型可用。
- **Phase 1–4 全面完成**：
  - Phase 1：`AGENTS.md`、`.gitignore`、`pyproject.toml`、`requirements.txt`、`config.py`、`storage/db.py`（SQLite WAL + v1.2 DDL + FK）、`storage/retention.py`（14 天外鍵順序清理）。
  - Phase 2：`pdh_collector.py`、`gpu_collector.py`、`process_filter.py`、`sampler.py`、`anomaly_engine.py`（規則 A–G）、`os_integration.py`（Mutex、三層免 Admin 自啟、`ShutdownWatcher`）。**重要技術決策**：實機壓測發現逐行程呼叫 `psutil` 在 Windows 11（350+ 行程）耗時 ~11 秒／輪，改用單次原生 `ntdll.NtQuerySystemInformation(5)` 快照後降至 **30 ms／輪（加速 368×）**。
  - Phase 3：`offline_analyzer.py`、`ai_provider.py`、HTML / Word / PDF（驗證 `fpdf2` 直接載入 `msjh.ttc` / `msjhbd.ttc`）/ MD / AI JSON v1.2 + 3 CSV 匯出器。
  - Phase 4：`tray_app.py`、`export_dialog.py`、`main.py`、`build/WinPerfGuard.spec`、`build/build_release.ps1`，完成綠色打包 `dist/WinPerfGuard_v1.2_Win64.zip`（`29.04 MB`，SHA256 `87EADE022A5132FCC8D75BA3577873E955CBC8F94694CC205B82509279EE14CB`）。
- **測試與驗證**：`pytest` 全套 **39 passed**；常駐端匯入隔離檢查通過；獨立 `WinPerfGuard.exe` 端對端驗證通過（`peak_rss = 47.02 MB < 50 MB`，成功產出全部 8 個匯出檔案）。
- **文件交付**：產出 `文件/WinPerfGuard_v1.2_安裝說明書.md` 與 `文件/WinPerfGuard_v1.2_使用者操作手冊.md`。

### 2026-12-26
- **GitHub 發布**：
  - 新增根目錄 `README.md`，並將 `文件/WinPerfGuard_v1.2_報告解讀說明書.md` 納入版本控制。
  - 將主分支切換為 `main`，建立公開儲存庫 [`Chery415/WinPerfGuard`](https://github.com/Chery415/WinPerfGuard) 並完成推送（註：Windows 環境 `schannel` 出現 CRL 撤銷檢查錯誤，使用 `-c http.sslBackend=openssl` 順利推送）。
  - 建立 Release [`v1.2.0`](https://github.com/Chery415/WinPerfGuard/releases/tag/v1.2.0)，上傳免安裝版 `WinPerfGuard_v1.2_Win64.zip`（29.04 MB）與 `WinPerfGuard_v1.2_Win64.zip.sha256`。
