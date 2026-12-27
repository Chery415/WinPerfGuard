# WinPerfGuard 系統修訂與 Bug 修復說明書（v1.3.0 正式版）

> **文件版本說明：**
> 本文件改編自原提交之《WinPerfGuard 系統修訂與 Bug 修復規格書 (v1.2 → v1.3)》，完整記錄 **WinPerfGuard v1.3.0（Schema `1.3`）** 的實碼稽核發現、BUG-01～BUG-15 逐項修訂內容、資料契約變更、自動化測試與實機成品驗證結果。

- **發布版本：** `WinPerfGuard 1.3.0`（Windows `VERSIONINFO`: `1.3.0.0`）
- **輸出 Schema 版本：** `"1.3"`
- **修訂日期：** `2026-12-27`
- **發布產物：**
  - `dist/WinPerfGuard/WinPerfGuard.exe`（`--onedir` 綠色免安裝版）
  - `dist/WinPerfGuard_v1.3_Win64.zip`（**29.05 MB**）
  - `dist/WinPerfGuard_v1.3_Win64.zip.sha256`
  - **SHA256：** `679ED16AB4B6D74A0C4DA40F27BE64BAFAFC4DCB7F76A4BB577E162CAC4519FF`

---

## 一、問題修訂總覽與完成狀態矩陣

| 優先級 | 編號 | 問題模組 | 狀態 | 修訂摘要 | 對應修改檔案 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **P0** | BUG-01 | JSON 彙總 (I/O) | 已修訂（實碼稽核調整） | 經實測確認採集端 `io_*` 已為 per-tick delta；避免重複 `.diff()` 破壞數據，正名為 `total_io_ops` / `avg_iops` / `avg_bytes_per_op`，並新增 `top_10_by_io_bytes` 與 `schema_notes` 說明口徑 | `offline_analyzer.py`, `base.py`, `ai_bundle_exporter.py` |
| **P0** | BUG-02 | JSON 彙總 (重開機) | 已修復 | 新增 `system_metrics.boot_time`（含 v1.2→v1.3 自動遷移）；彙總唯一鍵升級為 `(boot_session_id, pid, create_time)`，避免跨重開機同 PID 覆蓋 | `db.py`, `sampler.py`, `offline_analyzer.py` |
| **P0** | BUG-03 | JSON 彙總 (行程樹) | 已修復 | 採集端與分析端同步強制驗證同 `boot_session_id` 且 `parent.create_time <= child.create_time`；查無標記 `EXITED_PARENT(ppid)` 並以 `visited_pids` 防迴圈 | `process_filter.py`, `offline_analyzer.py` |
| **P0** | BUG-04 | 異常偵測 (`RULE_C`) | 已修復 | 全面重寫 `RULE_C_MEM_LEAK` 6 大門檻（基準 ≥100MB、增量 ≥250MB 且 ≥50%、持續 ≥30m、OLS 斜率 >0、尾段 15m 平均 ≥峰值 85%、排除 `Memory Compression`），關閉時重置基線杜絕重疊 | `anomaly_engine.py` |
| **P1** | BUG-05 | JSON 彙總 (事件) | 已修復 | 改為嚴重度優先排序（`CRITICAL > WARNING > INFO`、同級倒序）；超字元預算改從尾端剔除低嚴重度事件，並新增 `anomaly_summary` 截斷中繼資料 | `ai_bundle_exporter.py` |
| **P1** | BUG-06 | JSON 彙總 (斷層) | 已修復 | 偵測相鄰時間差 `> 3 * sampling_interval_sec`、`SYSTEM_WAKE` 與 `boot_time` 變化（含舊 DB `APP_START` fallback），輸出 `reboot_count` 與 `gaps` 陣列 | `offline_analyzer.py`, `base.py` |
| **P1** | BUG-07 | 隱私脫敏 (CSV) | 已修復 | 強化共用 `mask_sensitive_text()`（支援單／雙反斜線與正斜線路徑）與 `mask_username_value()`；JSON 與 3 份 CSV 預設統一脫敏，並新增 `--no-redact` 旗標 | `base.py`, `ai_provider.py`, `ai_bundle_exporter.py`, `main.py` |
| **P1** | BUG-08 | JSON 彙總 (事件欄位) | 已修復 | `OfflineAnalyzer` 針對各事件時間窗 `[start, end]` 與所屬 `boot_session_id` 實算前 3 名 `top_offenders_by_iops`；`RULE_A` 採集端同步附帶 IOPS offenders | `anomaly_engine.py`, `offline_analyzer.py` |
| **P1** | BUG-09 | JSON 彙總 (事件欄位) | 已修復 | 為 `RULE_C` / `RULE_B` 等單行程事件補上結構化 `target_process`（含 `pid`, `name`, `exe_path`, `cmdline`, `access_status`），歷史紀錄自動由 `process_catalog` 反查補齊 | `anomaly_engine.py`, `offline_analyzer.py`, `ai_bundle_exporter.py` |
| **P2** | BUG-10 | JSON 彙總 (CPU口徑) | 已修復 | `whole_machine_pct_avg` 明確以 `window_total_samples` 為分母；另立 `active_equiv_cores_avg` 表示存活期間平均等效核數，並補齊 `samples_seen`、`exe_path`、`boot_session_id` | `offline_analyzer.py`, `base.py`, `ai_bundle_exporter.py` |
| **P2** | BUG-11 | Schema 規範 | 已修復 | 明確區分 `cpu_single_core_pct`（0–100% × cores）與 `cpu_whole_machine_pct`（0–100%），並更新所有報告表格標頭與 `schema_notes` | `anomaly_engine.py`, `offline_analyzer.py`, `exporter/*.py` |
| **P2** | BUG-12 | 採樣對齊 | 已修復 | 新增 `SystemSampler.warmup_baselines()` 於 `DaemonController.run_loop()` 首輪前進行可中斷 0.5 秒暖機，消除 `APP_START` 筆數落差與 `0.0%` 假低點 | `sampler.py`, `tray_app.py` |
| **P2** | BUG-13 | JSON 彙總 (KPI) | 已修復 | `executive_kpis` 補齊 `avg_mem_pct`、`peak_mem_pct`、`min_sys_drive_free_pct`（取視窗最小值）；跨重開機或 `MIXED` 供電模式時輸出 `session_summaries` 分段摘要 | `offline_analyzer.py`, `base.py`, `ai_bundle_exporter.py` |
| **P2** | BUG-14 | 異常偵測 (時間窗) | 已修復 | 若 `start_time < analysis_window.start_ts`，事件明確標記 `started_before_window: true` | `offline_analyzer.py`, `base.py`, `ai_bundle_exporter.py` |
| **P2** | BUG-15 | JSON 結構冗餘 | 已修復 | 輸出 JSON 時自 `incident.evidence` 移除重複的 `top_offenders`、`top_offenders_by_iops` 與 `target_process`，統一由外層結構化欄位承載 | `ai_bundle_exporter.py` |

---

## 二、詳細修訂說明（P0 → P1 → P2）

### 【P0】關鍵資料正確性與高誤報邏輯

#### BUG-01：I/O 統計口徑稽核、正名與雙榜單
* **實碼稽核發現與關鍵決策：**
  經檢查 `src/winperfguard/collector/process_filter.py` 與本機 Windows 11 實測驗證，資料庫及 `raw_process_metrics.csv` 中的 `io_read_count`、`io_write_count`、`io_read_bytes`、`io_write_bytes` 在採集端**已透過 `non_negative_delta(curr, prev)` 轉換為「每 15 秒 tick 非負增量（delta）」**，而非行程生命週期累計值：
  - 靜止行程 `os.getpid()` 的累計讀取為 `185` 次，而 `ProcessCollector` 連續輸出 delta 皆為 `0, 0`。
  - 實機 `msedgewebview2.exe` 每秒實際產生約 130 次、每次 112 bytes 的 Named Pipe IPC 讀寫，206 筆採樣加總約 46 萬次 / 49.8 MB 為真實發生總數。
  - 若在彙總層對已 diff 過的 delta 欄位再做一次 `.diff()`，反而會將穩定高負載 I/O 行程歸零。
* **v1.3 實際修訂內容：**
  1. 維持對 per-tick delta 的安全加總（`max(0, int(val or 0))` 防止異常負值），不重複做 `.diff()`。
  2. 欄位正名為 `total_io_ops`、`total_read_ops`、`total_write_ops`，並新增 `avg_iops = total_io_ops / active_duration_sec` 與 `avg_bytes_per_op`。
  3. **新增 `top_10_by_io_bytes`**（依總讀寫流量 MB 降冪排序），避免高頻極小封包 IPC 行程遮蔽真正的高吞吐量掃描行程（如 `MsMpEng.exe`）。
  4. 於 JSON 根層級新增 `schema_notes.process_io_columns`，明確告知二次分析者 CSV 的 `io_*` 為 per-tick delta。

#### BUG-02：跨重開機行程唯一鍵隔離
* **修訂內容：**
  1. `system_metrics` 新增欄位 `boot_time INTEGER`，由 `SystemSampler` 透過 `psutil.boot_time()` 寫入。
  2. `MetricsDatabase.initialize()` 內建向下相容自動遷移：開啟既有 v1.2 資料庫時若偵測缺少 `boot_time` 欄位，自動執行 `ALTER TABLE system_metrics ADD COLUMN boot_time INTEGER;`。
  3. `OfflineAnalyzer` 依 `boot_time` 跳變（差異 `> 5` 秒；舊資料無 `boot_time` 時 fallback 比對時間斷層與 `APP_START` 後行程 `create_time`）切分 `boot_session_id`（`1, 2, ...`）。
  4. 行程彙總唯一鍵改為 `(boot_session_id, pid, create_time)`，並於 `top_10_by_cpu` / `top_10_by_iops` / `top_10_by_io_bytes` 明確標註 `boot_session_id`。
* **驗證結果：** 測試情境包含兩次開機且皆有 PID 4 `System`，`top_10_by_cpu` 完整保留兩段實例（`boot_session_id` 分別為 `1` 與 `2`），互不覆蓋。

#### BUG-03：`parent_chain` 時間序驗證與防迴圈
* **修訂內容：**
  1. **採集端防護（`process_filter.py`）：** 填入 `parent_name` 前驗證 `parent.create_time <= child.create_time`（或任一為 `0.0`），否則留空。
  2. **分析端追溯（`offline_analyzer.py`）：** 依 `boot_session_id` 建立候選父行程表 `session_pid_candidates`；追溯 `ppid` 時僅接受同一開機階段且 `parent.create_time <= child.create_time` 的最接近候選者。
  3. 不符或查無存活父行程時立即終止並標記 `EXITED_PARENT(<ppid>)`；搭配 `visited_pids` 集合杜絕迴圈。
* **驗證結果：** `wininit.exe (1228)` 啟動時間早於同 PID 重用的 `TiWorker.exe (860)` 時，`parent_chain` 正確截斷為 `["EXITED_PARENT(860)", "wininit.exe(1228)"]`。

#### BUG-04：重寫 `RULE_C_MEM_LEAK` 記憶體洩漏規則
* **修訂內容：** 改採多關卡嚴格過濾，須**同時滿足**以下所有條件才觸發 `RULE_C_MEM_LEAK`：
  1. **排除系統壓縮行程：** 略過 `Memory Compression`（不分大小寫）。
  2. **最小持續時間：** `duration_sec >= 1800`（至少 30 分鐘）。
  3. **最小基準值：** `rss_min_mb >= 100.0`。
  4. **實質增量與比例：** `rss_delta_mb >= 250.0` 且 `growth_pct >= 50.0`。
  5. **正向趨勢與未回落驗證：** 純 Python 最小平方法線性回歸斜率 `slope_mb_per_hr > 0.0`，且最後 15 分鐘平均 RSS `>= 峰值 85%`（活躍事件持續條件放寬至 `80%` 以防臨界抖動）。
  6. **PID 去重與防重疊：** 同一 `(pid, create_time)` 活躍期間僅更新原事件；事件關閉時立即重置該行程 `_rss_history` 為當前單點，避免重疊開立多筆事件。
* **驗證結果：** 5 大誤報情境（低基準、負斜率、尾段回落、短命 `<30m`、`Memory Compression`）全數不觸發；真實緩慢持續洩漏（150 MB → 590 MB、45 分鐘）僅產生 **1 筆**事件並附完整統計證據。

---

### 【P1】資料完整性、斷層偵測與隱私安全

#### BUG-05：事件嚴重度優先排序與截斷標記
* 排序鍵改為 `(severity_rank DESC, start_ts DESC, event_id DESC)`（`CRITICAL=3, WARNING=2, INFO=1`），預設上限 `20` 筆。
* 超出 `MAX_SUMMARY_CHARS`（30,000 字元）時，先壓縮長字串與次要 offenders，仍超限時改從**尾端**（最低嚴重度、最舊）逐筆 `.pop()`，並即時同步更新：
  - `anomaly_summary.total_incidents_count`
  - `anomaly_summary.included_incidents_count`
  - `anomaly_summary.incidents_truncated`
  - `anomaly_summary.by_severity`

#### BUG-06：時間斷層與重開機偵測
* 掃描相鄰 `system_metrics`：凡時間差 `> 3 * sampling_interval_sec`、標記為 `SYSTEM_WAKE` 或 `boot_time` 變化（`> 5s`），一律記錄至 `analysis_window.gaps`（含 `start_iso`, `end_iso`, `duration_sec`, `is_reboot`, `reason`）。
* 同步輸出 `analysis_window.wake_gaps`（斷層總次數）與 `analysis_window.reboot_count`（偵測重開機次數）。

#### BUG-07：JSON 與 3 份 CSV 統一隱私脫敏
* 強化 `mask_sensitive_text()`（支援 `C:\Users\<user>\`、`C:\\Users\\<user>\\` 與 `C:/Users/<user>/`）並新增 `mask_username_value()`（保留 `NT AUTHORITY\...`、`BUILTIN\...` 與 `[ACCESS_DENIED]`）。
* `export_ai_bundle()` 預設開啟脫敏（`mask_sensitive=True`），寫入 `raw_process_metrics.csv` 與 `raw_anomaly_events.csv`（含解析後遞迴脫敏的 `evidence_json`）前統一套用。
* CLI 新增 `--no-redact` 旗標，供純本機除錯時明確關閉脫敏。

#### BUG-08 & BUG-09：事件窗內實算 IOPS offenders 與結構化 `target_process`
* `OfflineAnalyzer` 針對每個異常事件 `[start_ts, end_ts]`（同開機段、視窗交集內）彙總 `proc_rows`，填入前 3 名 `top_offenders_by_iops`（含 `pid`, `name`, `exe_path`, `total_io_ops`, `total_read_ops`, `total_write_ops`, `total_io_mb`, `access_status`）。
* `RULE_C_MEM_LEAK` 與 `RULE_B_SINGLE_PROC` 採集端直接寫入結構化 `target_process`；分析端針對歷史紀錄自動由 `agg_map` 或 `process_catalog` 反查補齊。

---

### 【P2】統計口徑、Schema 清晰度與邊界對齊

- **BUG-10（CPU 分母與欄位補齊）：** `top_10_by_cpu` 的 `whole_machine_pct_avg` 明確改以 `window_total_samples`（排除 `SYSTEM_WAKE` 後之視窗有效總樣本數）為分母，另立 `active_equiv_cores_avg`（存活期間平均等效核數），並補上 `samples_seen`、`window_total_samples`、`exe_path`、`boot_session_id`。
- **BUG-11（CPU 單位命名）：** 明確區分 `cpu_single_core_pct` / `peak_single_core_pct` 與 `cpu_whole_machine_pct` / `peak_whole_machine_pct`，並同步更新 HTML / Word / PDF / Markdown 報表表格標題。
- **BUG-12（`APP_START` 啟動暖機對齊）：** `DaemonController.run_loop()` 在首輪採樣前先呼叫 `self.sampler.warmup_baselines()` 並可中斷等待 0.5 秒，讓首筆 `APP_START` tick 同步取得真實 CPU% 與同時間戳行程紀錄（實機成品驗證：`cpu=7.65%`、`proc_count=81`）。
- **BUG-13（KPI 完整度與分段摘要）：** `executive_kpis` 補齊 `avg_mem_pct`、`peak_mem_pct`、`min_sys_drive_free_pct`（取視窗最小值）；當 `reboot_count > 0` 或 `power_source == "MIXED"` 時自動產出 `session_summaries`。
- **BUG-14（跨窗邊界標記）：** 事件若 `start_time < analysis_window.start_ts`，標記 `started_before_window: true`。
- **BUG-15（JSON 結構去重）：** 自 `incident.evidence` 移除與外層重複之 `top_offenders`、`top_offenders_by_iops`、`target_process` 鍵，降低 JSON 體積並維持單一權威來源。

---

## 三、Schema v1.3 欄位升級摘要

### 3.1 `ai_context_summary.json` 新增／調整重點
- `schema_version`: `"1.3"`
- `schema_notes`: 新增 I/O delta 與 CPU 單位口徑說明物件
- `analysis_window`: 新增 `reboot_count`、`gaps: [{start_iso, end_iso, duration_sec, is_reboot, reason}]`
- `executive_kpis`: 新增 `avg_mem_pct`、`peak_mem_pct`、`min_sys_drive_free_pct`
- `session_summaries`: 依連續 `(boot_session_id, power_source)` 分段摘要陣列
- `anomaly_summary`: 新增 `total_incidents_count`、`included_incidents_count`、`incidents_truncated`、`by_severity`
- `anomaly_incidents[]`: 新增 `end`、`started_before_window`、`target_process`；移除 `evidence` 內重複鍵；保留前 5 名 CPU（`cpu_single_core_pct` / `cpu_whole_machine_pct`）與前 3 名實算 IOPS
- `top_10_by_cpu[]`: 新增 `boot_session_id`、`exe_path`、`samples_seen`、`window_total_samples`、`active_equiv_cores_avg`、`peak_single_core_pct`、`peak_whole_machine_pct`
- `top_10_by_iops[]`: 新增 `boot_session_id`、`exe_path`、`samples_seen`、`total_io_ops`、`total_read_ops`、`total_write_ops`、`avg_iops`、`total_io_mb`、`avg_bytes_per_op`
- `top_10_by_io_bytes[]`: **新增**（依總讀寫流量 MB 排行前 10）

### 3.2 SQLite 資料庫相容性
- `system_metrics` 由 26 欄升級為 27 欄（新增 `boot_time INTEGER`）。
- 既有 v1.2 資料庫無需重建或手動轉換，啟動 v1.3 時自動完成 `ALTER TABLE` 遷移；對舊紀錄（`boot_time IS NULL`）分析器仍可正常讀取並啟用斷層／行程建立時間 fallback 偵測。

---

## 四、測試與成品端對端驗收結果

### 4.1 自動化測試（`pytest`）
- 執行指令：`build/build_release.ps1`（內部執行 `.venv\Scripts\python.exe -m pytest -q tests/`）
- 測試結果：**`44 passed in 12.59s`（0 failed）**
- 新增回歸驗收測試檔：`tests/test_v13_bugfixes.py`，涵蓋：
  - `test_bug01_io_delta_no_inflation_and_io_bytes_ranking`
  - `test_bug02_bug06_bug13_cross_reboot_sessions_gaps_and_kpis`
  - `test_bug03_parent_chain_pid_reuse_and_cycle_guard`
  - `test_bug04_rule_c_false_positive_filters_and_positive_detection`
  - `test_bug05_bug07_bug08_bug09_bug14_bug15_bundle_and_migration`
- 既有 `test_daemon_import_isolation` 與 `test_dual_process_concurrent_daemon_and_export_cli` 皆通過（`--daemon` 嚴格保持無 `tkinter`/`docx`/`fpdf`/分析與匯出模組匯入）。

### 4.2 獨立執行檔（`dist/WinPerfGuard/WinPerfGuard.exe`）實機驗證
| 驗證項目 | 實測結果 |
| :--- | :--- |
| `--version` | `WinPerfGuard 1.3.0` |
| `APP_START` 首筆 tick | `boot_time=1797952812`、`cpu_total_pct=7.65%`、`proc_count=81`（時間戳完全對齊，無 0.0% 假低點） |
| 第 2 筆 tick | `boot_time=1797952812`、`cpu_total_pct=6.17%`、`proc_count=94` |
| `--export-cli` 匯出檔數 | `8` 個（HTML / DOCX / PDF / MD / JSON / 3 CSV） |
| `ai_context_summary.json` Schema | `1.3`（含 `anomaly_summary`、`top_10_by_io_bytes` 等全部新欄位） |
| 隱私路徑洩漏掃描 | `ai_context_summary.json: False`、`raw_process_metrics.csv: False`、`raw_anomaly_events.csv: False` |

### 4.3 已知邊界與建議後續驗證
- 請於實際公司 Windows 11 端點（Standard User、無 Python 環境）解壓 `WinPerfGuard_v1.3_Win64.zip` 並核對 `.sha256` 後，執行含重開機與 DC/AC 切換的實機驗收，確認 `session_summaries`、`reboot_count` 與 `RULE_C_MEM_LEAK` 零誤報表現。
