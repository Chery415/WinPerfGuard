# WinPerfGuard v1.2 - One-click release build, ZIP packaging, and SHA256 digest
$ErrorActionPreference = "Stop"

$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

$PythonExe = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
if (-Not (Test-Path $PythonExe)) {
    throw "Virtual environment Python not found: $PythonExe"
}

Write-Host "[1/4] Running unit tests (pytest)..." -ForegroundColor Cyan
& $PythonExe -m pytest -q tests/
if ($LASTEXITCODE -ne 0) {
    throw "pytest failed with exit code $LASTEXITCODE"
}

Write-Host "[2/4] Building PyInstaller --onedir bundle..." -ForegroundColor Cyan
$SpecFile = Join-Path $ProjectRoot "build\WinPerfGuard.spec"
& $PythonExe -m PyInstaller --noconfirm --clean $SpecFile
if ($LASTEXITCODE -ne 0) {
    throw "PyInstaller failed with exit code $LASTEXITCODE"
}

$DistDir = Join-Path $ProjectRoot "dist\WinPerfGuard"
$ExePath = Join-Path $DistDir "WinPerfGuard.exe"
if (-Not (Test-Path $ExePath)) {
    throw "Expected executable missing: $ExePath"
}

Write-Host "[3/4] Writing README_DEPLOY.txt..." -ForegroundColor Cyan
$ReadmeText = @"
WinPerfGuard v1.2 - Windows 11 綠色免安裝部署說明
================================================
1. 本資料夾內含完整執行環境，被監控電腦無需安裝 Python，亦無需系統管理員權限。
2. 啟動方式：將整個資料夾解壓至任意具寫入權限目錄，雙擊 WinPerfGuard.exe 即背景常駐於系統匣。
3. 資料路徑：預設存於 %LOCALAPPDATA%\WinPerfGuard\。
   若欲改用可攜模式（資料跟隨程式資料夾），請於 WinPerfGuard.exe 同層建立空白檔案 portable.flag。
4. 匯出報告與設定：於系統匣圖示按右鍵，可開啟「即時狀態檢視」、「匯出分析報告...」、「匯出 AI 資料包...」或「設定...」。
5. 安全移除：關閉「開機自動啟動」→ 系統匣點選「結束程式」→ 直接刪除程式資料夾與資料目錄即可，無殘餘系統服務。
"@
[System.IO.File]::WriteAllText((Join-Path $DistDir "README_DEPLOY.txt"), $ReadmeText, [System.Text.Encoding]::UTF8)

Write-Host "[4/4] Creating release ZIP and SHA256 checksum..." -ForegroundColor Cyan
$ZipPath = Join-Path $ProjectRoot "dist\WinPerfGuard_v1.2_Win64.zip"
$ShaPath = "$ZipPath.sha256"
if (Test-Path $ZipPath) {
    Remove-Item -Force $ZipPath
}
Compress-Archive -Path $DistDir -DestinationPath $ZipPath -Force

$Hash = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash
"$Hash  WinPerfGuard_v1.2_Win64.zip" | Set-Content -Path $ShaPath -Encoding ASCII

$SizeMb = [Math]::Round((Get-Item $ZipPath).Length / 1MB, 2)
Write-Host ""
Write-Host "Build completed successfully!" -ForegroundColor Green
Write-Host "  Folder : $DistDir"
Write-Host "  ZIP    : $ZipPath ($SizeMb MB)"
Write-Host "  SHA256 : $Hash"
Write-Host "  Hash   : $ShaPath"
