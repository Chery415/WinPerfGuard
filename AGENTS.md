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
- [x] **v1.3.0 修訂與發布（BUG-01～BUG-15）** — Schema v1.3 升級、SQLite `boot_time` 自動遷移、`RULE_C_MEM_LEAK` 6 大門檻、JSON/CSV 全量預設脫敏、`APP_START` 暖機對齊、44 項測試通過、`文件/WinPerfGuard_v1.3_系統修訂與Bug修復說明書.md` 與 Release `v1.3.0`

---

## 待辦事項（Next Steps）

- [ ] 於實際公司 Windows 11（Standard User、無 Python）環境解壓 `dist/WinPerfGuard_v1.3_Win64.zip` 進行端對端驗收（含跨重開機、`session_summaries`、`reboot_count`、`RULE_C_MEM_LEAK` 零誤報、1 小時／24 小時耐力壓測與三層自啟測試）。
- [ ] （選配）視需要將 `文件/WinPerfGuard_v1.3_安裝說明書.md` 與 `文件/WinPerfGuard_v1.3_使用者操作手冊.md` 轉出 `.docx` 或 `.pdf` 版本。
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

### 2026-12-27
- **v1.3.0 系統修訂與 Bug 修復（BUG-01～BUG-15）**：
  - **BUG-01 實碼稽核發現**：驗證 `process_filter.py` 與實機 `NtQuerySystemInformation(5)` 確認 `process_metrics.io_*` 寫入 DB 前已為 per-tick 非負增量（delta），避免重複 `.diff()` 破壞數據；改為安全加總、正名 `total_io_ops` / `avg_iops` / `avg_bytes_per_op`、新增 `top_10_by_io_bytes` 與 `schema_notes`。
  - **BUG-02 / BUG-06 / BUG-13**：`system_metrics` 新增 `boot_time`（`MetricsDatabase.initialize()` 支援既有 v1.2 DB 自動 `ALTER TABLE` 遷移），彙總唯一鍵改為 `(boot_session_id, pid, create_time)`；新增時間斷層／重開機偵測（`gaps`、`reboot_count`）、`min_sys_drive_free_pct`、`avg_mem_pct`、`peak_mem_pct` 與 `session_summaries`。
  - **BUG-03**：採集端與分析端雙重驗證同 `boot_session_id` 與 `parent.create_time <= child.create_time`，不符截斷為 `EXITED_PARENT(ppid)` 並防止迴圈。
  - **BUG-04**：重寫 `RULE_C_MEM_LEAK` 6 大門檻（排除 `Memory Compression`、持續 ≥30m、基準 ≥100MB、增量 ≥250MB 且 ≥50%、純 Python OLS 斜率 >0、尾段 15m 平均 ≥峰值 85%、關閉時重置基線防重疊）。
  - **BUG-05 / BUG-08 / BUG-09 / BUG-14 / BUG-15**：事件改為嚴重度優先排序並從尾端截斷低嚴重度事件（新增 `anomaly_summary`）；事件窗內實算前 3 名 `top_offenders_by_iops`；補齊結構化 `target_process`（歷史紀錄自動反查 `process_catalog`）；新增 `started_before_window` 並移除 `evidence` 內重複鍵。
  - **BUG-07**：強化共用 `mask_sensitive_text()`（支援單／雙反斜線與正斜線路徑）與 `mask_username_value()`；JSON 與 3 份 CSV（含 `evidence_json`）預設統一脫敏，CLI 新增 `--no-redact`。
  - **BUG-10 / BUG-11 / BUG-12**：`whole_machine_pct_avg` 統一以 `window_total_samples` 為分母、另立 `active_equiv_cores_avg` 與 `cpu_single_core_pct` / `cpu_whole_machine_pct`；新增 `SystemSampler.warmup_baselines()` 於首輪前執行可中斷 0.5s 暖機，實測 `APP_START` tick `cpu=7.65%`、`proc_count=81` 完全對齊。
- **測試、打包與文件**：
  - 新增 `tests/test_v13_bugfixes.py`，`build/build_release.ps1` 全套 **`44 passed in 12.59s`**。
  - 產出 `dist/WinPerfGuard_v1.3_Win64.zip`（**29.05 MB**，SHA256 `679ED16AB4B6D74A0C4DA40F27BE64BAFAFC4DCB7F76A4BB577E162CAC4519FF`）與獨立執行檔端對端驗證通過（零使用者路徑外洩）。
  - 新增 `文件/WinPerfGuard_v1.3_系統修訂與Bug修復說明書.md`，更新 `README.md` 與 `AGENTS.md`，並發布 GitHub Release [`v1.3.0`](https://github.com/Chery415/WinPerfGuard/releases/tag/v1.3.0)（嚴格排除 2 份未追蹤之實機 `.docx` 報告未納版控）。
  - **文件資料夾全面對齊 `v1.3`**：將安裝說明書、使用者操作手冊與報告解讀說明書升級改名為 `WinPerfGuard_v1.3_*.md`，並同步更新 `Antigravity 環境自動檢查與安裝手冊.markdown`（版本、`32x32` 圖示、SHA256、Schema v1.3、規則 C1 6 門檻、`EXITED_PARENT`、I/O 口徑正名、`--no-redact` 與預設全量脫敏）及 `README.md` 連結。
  - **系統架構規劃與建置說明書升級為 `v1.3`**：以 `python-docx` 原地修訂並改名為 `文件/Windows11_背景常駐效能監控與自動分析應用程式_系統架構規劃與建置說明書_v1.3.docx`（完整保留原排版與 2 張嵌入架構圖，同步更新 `NtQuerySystemInformation(5)`、`boot_time` DDL 自動遷移、`RULE_C` 6 門檻、Schema v1.3、JSON+3 CSV 預設脫敏、`32x32` 圖示、版本履歷與 Phase 5 驗收列），並更新 `README.md` 連結。
