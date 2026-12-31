@echo off
rem Wrapper so Wazuh (which runs .cmd/.exe on Windows) can start the PowerShell script with stdin attached.
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0aegis-response.ps1"
exit /b %ERRORLEVEL%
