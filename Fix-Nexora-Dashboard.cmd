@echo off
setlocal EnableExtensions
rem Nexora browser navigation fix. Does not read/print/edit .env or API keys.
rem Fetches the fixed gateway from one pinned GitHub commit, restarts only the local gateway.
set "PROJECT=%USERPROFILE%\Downloads\Nexora-feature-unified-fastapi-real-engines\Nexora-feature-unified-fastapi-real-engines"
set "COMMIT=3313c82ece763e151f2e6b3d436839a3c1a98c40"
echo.
echo   NEXORA - ONE-CLICK LOCAL DASHBOARD FIX
echo   =======================================
echo.
if not exist "%PROJECT%\local_dashboard.py" (
  echo Project folder was not found at:
  echo %PROJECT%
  echo No files were changed.
  pause
  exit /b 1
)
if not exist "%PROJECT%\Start-Nexora.cmd" (
  echo Nexora launcher not found. No files were changed.
  pause
  exit /b 1
)
echo Checking port 5500 and stopping only the previous Nexora gateway...
powershell.exe -NoProfile -Command "$ErrorActionPreference='Stop'; $listeners=@(Get-NetTCPConnection -LocalPort 5500 -State Listen -ErrorAction SilentlyContinue); foreach($item in $listeners){$proc=Get-CimInstance Win32_Process -Filter ('ProcessId = ' + $item.OwningProcess); if($proc.CommandLine -match 'local_dashboard[.]py'){ Stop-Process -Id $item.OwningProcess -Force -ErrorAction Stop; Write-Host 'Previous Nexora gateway stopped.' } else { Write-Error 'Port 5500 is occupied by a different program. Close that program and try again.'; exit 3 }}"
if errorlevel 1 (
  echo Could not safely release port 5500; nothing has been downloaded.
  pause
  exit /b 1
)
echo Downloading the reviewed Chrome-navigation fix...
powershell.exe -NoProfile -Command "$ErrorActionPreference='Stop'; $target=Join-Path '%PROJECT%' 'local_dashboard.py'; $temp=$target+'.verified-download'; $uri='https://raw.githubusercontent.com/muhammadd-ahmad/Nexora/%COMMIT%/local_dashboard.py'; try { Invoke-WebRequest -Uri $uri -OutFile $temp -ErrorAction Stop; $content=Get-Content -LiteralPath $temp -Raw; if($content.Length -lt 7500 -or -not $content.Contains('public_asset=path in PUBLIC_FILES') -or -not $content.Contains('if not public_asset and fetch_site')){ throw 'Downloaded file does not contain the verified navigation fix.' }; Copy-Item -LiteralPath $target -Destination ($target+'.before-navigation-fix.bak') -Force; Move-Item -LiteralPath $temp -Destination $target -Force; Write-Host 'Dashboard gateway patch installed successfully.' } catch { Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue; Write-Error $_; exit 4 }"
if errorlevel 1 (
  echo Patch failed. Your .env and Docker configuration were not changed.
  pause
  exit /b 1
)
echo Starting Nexora with the existing Docker image...
start "Nexora Local Dashboard" /D "%PROJECT%" "%PROJECT%\Start-Nexora.cmd"
timeout /t 3 /nobreak >nul
start "" "http://127.0.0.1:5500/dashboard.html"
echo.
echo Done. The updated dashboard should now open in your browser.
echo No keys were regenerated. No Docker rebuild was performed.
echo Keep the Nexora launcher window open while using the website.
echo.
pause
