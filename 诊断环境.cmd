@echo off
chcp 65001 >nul
setlocal
"%~dp0app\runtime\node\node.exe" "%~dp0launcher\campus.js" check %*
set "RC=%ERRORLEVEL%"
pause
exit /b %RC%
