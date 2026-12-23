@echo off
chcp 65001 >nul
setlocal
"%~dp0app\runtime\node\node.exe" "%~dp0launcher\campus.js" start %*
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" pause
exit /b %RC%
