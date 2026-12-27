# WinPerfGuard v1.3 — 安裝說明書

> **適用對象**：公司 Windows 11 使用者（標準使用者權限、無系統管理員權限）、IT 協助人員  
> **對應交付檔**：`WinPerfGuard_v1.3_Win64.zip`（綠色免安裝版，29.05 MB）  
> **SHA256 校驗碼**：`679ED16AB4B6D74A0C4DA40F27BE64BAFAFC4DCB7F76A4BB577E162CAC4519FF`

---

## 一、系統需求與環境說明

| 項目 | 被監控端（公司電腦）要求 |
| :--- | :--- |
| 作業系統 | Windows 11（64-bit，亦相容 Windows 10 64-bit） |
| CPU 核心數 | 針對 12 核心設計，亦自動相容其他核心數 |
| Python 環境 | **不需要安裝**（綠色包已內建精簡執行環境） |
| 系統管理員權限 | **不需要**（Standard User 可直接執行與登入自啟） |
| 額外軟體／Office | **不需要**（免安裝 Office、瀏覽器核心或 GTK） |
| 網路需求 | 預設 **100% 純本機離線運作**（外部 AI API 預設關閉） |
| 磁碟空間 | 程式本身約 70–80 MB；14 天監控資料預估約 250–450 MB |

---

## 二、快速安裝步驟（免安裝綠色部署）

### 步驟 1：取得並驗證部署包（選做，建議）
將 `WinPerfGuard_v1.3_Win64.zip` 與 `WinPerfGuard_v1.3_Win64.zip.sha256` 複製到目標電腦後，可開啟 PowerShell 執行雜湊核對：

```powershell
Get-FileHash -Path ".\WinPerfGuard_v1.3_Win64.zip" -Algorithm SHA256
```

確認輸出的雜湊值與以下字串一致：
```
679ED16AB4B6D74A0C4DA40F27BE64BAFAFC4DCB7F76A4BB577E162CAC4519FF
```

### 步驟 2：解壓縮至使用者可寫入目錄
對 `WinPerfGuard_v1.3_Win64.zip` 按右鍵 →「解壓縮全部...」，建議放置在**目前使用者具有寫入權限**且不易誤刪的位置，例如：
- `D:\Tools\WinPerfGuard\`
- `C:\Users\<您的帳號>\Tools\WinPerfGuard\`

> ⚠️ **請勿**放在 `C:\Program Files\`（標準使用者沒有寫入權限）。  
> ⚠️ **請勿**只複製單獨的 `WinPerfGuard.exe`，必須保留同層的 `_internal\` 資料夾。

### 步驟 3：選擇資料儲存模式（預設／可攜二選一）

| 模式 | 設定方式 | 資料儲存位置 | 適用情境 |
| :--- | :--- | :--- | :--- |
| **預設模式** | 不需額外操作 | `%LOCALAPPDATA%\WinPerfGuard\` | 固定在同一台公司電腦長期使用 |
| **可攜模式** | 在 `WinPerfGuard.exe` 同層建立一個**空白檔案**，命名為 `portable.flag` | `<程式資料夾>\data\` | 希望所有資料跟著程式資料夾走，方便整體搬移或刪除 |

資料目錄內包含：
- `winperfguard.db`（SQLite WAL 效能資料庫）
- `config.json`（使用者設定檔）
- `logs\`（執行日誌）
- `exports\`（預設報告輸出資料夾）

### 步驟 4：首次啟動
1. 進入解壓後的 `WinPerfGuard\` 資料夾。
2. 雙擊執行 **`WinPerfGuard.exe`**。
3. 啟動後**不會跳出黑色命令列視窗或主視窗**，程式會靜默常駐於 Windows 11 右下角系統匣（若被隱藏，請點選右下角 `^` 展開圖示區即可看到綠色圓點圖示）。

> 💡 **首次啟動說明**：未經數位簽署的新 `.exe` 首次執行時，Windows Defender 可能會花費數十秒進行即時掃描，屬正常現象，後續啟動即會恢復快速（通常約 1 秒內）。

### 步驟 5：啟用開機登入自動啟動
1. 在右下角系統匣的 WinPerfGuard 圖示上按 **右鍵**。
2. 點選 **「開機自動啟動（未啟用）」**，即會自動完成免管理員權限註冊，並切換為勾選狀態。

程式內建**三層自動降級機制**（會自動採用公司政策允許的最高順位）：
1. **第一順位（`HKCU_RUN`）**：個人登錄檔 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
2. **第二順位（`STARTUP_LNK`）**：個人啟動資料夾 `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\WinPerfGuard.lnk`
3. **第三順位（`TASK_SCHEDULER`）**：個人工作排程器（僅在使用者登入時執行、有限權限）

> ℹ️ 無管理員權限環境下達成的是「**開機並登入 Windows 帳號後**自動啟動（At Logon）」，不包含登入輸入密碼前的系統服務模式。

---

## 三、常見安裝問題排查

| 狀況 | 可能原因與處理方式 |
| :--- | :--- |
| 雙擊後沒有反應或被攔截 | 公司若啟用 AppLocker／WDAC 禁止執行未簽署的 `.exe`，請將 `WinPerfGuard_v1.3_Win64.zip.sha256` 交由 IT 申請雜湊值或資料夾白名單放行。 |
| 系統匣找不到圖示 | 點選 Windows 11 右下角 `^` 展開隱藏圖示；也可在「工作列設定 → 其他系統匣圖示」將 `WinPerfGuard` 設為「開啟」。 |
| 重複雙擊會開好幾個嗎？ | 不會。程式內建單實例鎖（Mutex），同一登入工作階段只會保留一個背景常駐程序。 |
| 開機自啟無法勾選／顯示 `未啟用` | 代表公司 GPO 同時封鎖了個人登錄檔、啟動資料夾與個人工作排程器；此時仍可手動雙擊 `WinPerfGuard.exe` 啟動使用。 |
| 啟動時出現 Defender 延遲 | 新建置的未簽署執行檔首次執行時由防毒進行掃描所致，屬正常現象，等待完成即可。 |

---

## 四、更新版本與完全移除

### 版本更新
1. 系統匣圖示按右鍵 → **「結束程式」**（確保資料庫完成存檔收尾）。
2. 將新版本解壓覆蓋原程式資料夾（預設模式下資料位於 `%LOCALAPPDATA%\WinPerfGuard\`，歷史紀錄會自動保留；若為可攜模式，請保留原本的 `data\` 資料夾與 `portable.flag`）。
3. 重新雙擊 `WinPerfGuard.exe` 啟動。

> ℹ️ **v1.2 → v1.3 資料庫相容性**：既有的 `winperfguard.db` 無需刪除或重建；`v1.3` 啟動時會自動執行向下相容遷移（補齊 `system_metrics.boot_time` 欄位），完整保留歷史紀錄。

### 完全移除（不留殘餘服務）
1. 系統匣圖示按右鍵 → 取消勾選 **「開機自動啟動」**。
2. 系統匣圖示按右鍵 → 點選 **「結束程式」**。
3. 刪除程式資料夾（例如 `D:\Tools\WinPerfGuard\`）。
4. 刪除資料目錄：
   - 預設模式：刪除 `%LOCALAPPDATA%\WinPerfGuard\`
   - 可攜模式：已包含於步驟 3 的程式資料夾中，不需另外刪除。

---

## 五、進階：開發機自行重新打包說明（僅開發者）

若日後修改原始碼需重新產出 `WinPerfGuard_v1.3_Win64.zip`，請在已安裝 `.venv` 的 Windows 開發機專案根目錄執行：

```powershell
powershell -ExecutionPolicy Bypass -File build\build_release.ps1
```

腳本會依序執行：
1. `pytest` 全套單元與整合測試（若失敗則中止打包）
2. PyInstaller `--onedir --windowed` 打包（輸出至 `dist\WinPerfGuard\`）
3. 自動寫入 `README_DEPLOY.txt`
4. 壓縮產出 `dist\WinPerfGuard_v1.3_Win64.zip` 與 `.sha256` 校驗檔
