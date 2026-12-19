@echo off
setlocal
cd /d "%~dp0"
echo.
echo =========================================
echo   NEXORA - PRIVATE LOCAL DASHBOARD
echo =========================================
echo.
echo Starting existing Docker scanner image (no rebuild, no key rotation)...
docker compose -f docker-compose.engines.yml up -d --no-build
if errorlevel 1 (
  echo.
  echo Docker failed. Open Docker Desktop and verify your existing image.
  pause
  exit /b 1
)
echo.
echo Private dashboard URL: http://127.0.0.1:5500/dashboard.html
echo Your API key stays in the local .env file.
echo Do not start a separate python -m http.server on port 5500.
echo.
where py >nul 2>nul
if not errorlevel 1 (
  py -3 local_dashboard.py
) else (
  python local_dashboard.py
)
if errorlevel 1 (
  echo.
  echo Dashboard failed to launch. Review the message above.
  pause
)
endlocal
