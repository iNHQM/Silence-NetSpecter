@echo off
setlocal
cd /d "%~dp0"
if not exist "target\release\NetSpecter.exe" (
  echo Build first using build.cmd
  exit /b 1
)
"target\release\NetSpecter.exe" %*
exit /b %errorlevel%
