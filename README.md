# WinPerfGuard v1.3

針對 **Windows 11（64-bit）Standard User（免系統管理員權限、無 Python 環境）** 設計的輕量級背景常駐效能監控、異常偵測與自動分析報告工具。

## 下載免安裝版（Portable）

請前往 [Releases v1.3.0](https://github.com/Chery415/WinPerfGuard/releases/tag/v1.3.0) 下載免安裝壓縮檔：

- **主程式壓縮包**：`WinPerfGuard_v1.3_Win64.zip`（29.05 MB）
- **SHA-256 校驗檔**：`WinPerfGuard_v1.3_Win64.zip.sha256`
- **SHA-256**：`679ED16AB4B6D74A0C4DA40F27BE64BAFAFC4DCB7F76A4BB577E162CAC4519FF`

解壓縮後直接執行 `WinPerfGuard.exe` 即可使用（詳細說明請參考安裝說明書）。

## 核心特色

- **極致輕量常駐**：採單次原生 `ntdll.NtQuerySystemInformation(5)` 行程快照與 `ctypes` 直呼 `pdh.dll`（繁中／英文 Windows 通用），常駐端平均 CPU `< 1.0%`、Working Set RAM `< 50 MB`。
- **免 Admin 權限與三層自啟**：無需系統管理員權限，支援 `HKCU Run` → `Startup` 捷徑 → 個人工作排程三層降級自動啟動。
- **雙程序隔離**：常駐監控 (`--daemon`) 與 GUI／報告匯出子程序 (`--export-ui` / `--export-worker`) 完全分離，結束即釋放記憶體。
- **純本機離線分析**：預設純本機離線運作，SQLite 採 `WAL` 模式與 14 天自動清理，支援 `WM_ENDSESSION` 關機保護 checkpoint。
- **多格式報告匯出**：支援 HTML、Word (`.docx`)、PDF（內建繁中 `msjh.ttc`）、Markdown 與 AI JSON v1.3 / CSV 預設脫敏匯出（可用 `--no-redact` 關閉）。

## 相關文件

所有文件位於 [`文件/`](./文件/) 目錄：

- [v1.3 系統修訂與 Bug 修復說明書 (`WinPerfGuard_v1.3_系統修訂與Bug修復說明書.md`)](./文件/WinPerfGuard_v1.3_系統修訂與Bug修復說明書.md)
- [安裝說明書 (`WinPerfGuard_v1.3_安裝說明書.md`)](./文件/WinPerfGuard_v1.3_安裝說明書.md)
- [使用者操作手冊 (`WinPerfGuard_v1.3_使用者操作手冊.md`)](./文件/WinPerfGuard_v1.3_使用者操作手冊.md)
- [報告解讀說明書 (`WinPerfGuard_v1.3_報告解讀說明書.md`)](./文件/WinPerfGuard_v1.3_報告解讀說明書.md)
- [系統架構規劃與建置說明書 v1.2 (`.docx`)](./文件/Windows11_背景常駐效能監控與自動分析應用程式_系統架構規劃與建置說明書_v1.2.docx)
- [需求分析書 v2.0 (`.docx`)](./文件/WinPerfGuard_Windows11_背景常駐效能監控與遲緩診斷系統_需求分析書_v2.0.docx)

## 開發與測試

```powershell
# 執行單元測試
pytest

# 重新打包免安裝發行版
.\build\build_release.ps1
```
