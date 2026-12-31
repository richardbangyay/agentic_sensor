<#
Ends the isolation of this laptop by hand, for when the console can't reach it. The normal way is the Undo button.
Run it in PowerShell opened with "Run as administrator". The installer puts a copy on the laptop:

  powershell -ExecutionPolicy Bypass -File C:\ProgramData\AegisLab\local-release.ps1
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$response = Join-Path ${env:ProgramFiles(x86)} 'ossec-agent\active-response\bin\aegis-response.ps1'
if (-not (Test-Path $response)) { throw 'AegisIQ Sensor is not installed here, so there is nothing to release.' }
Write-Host "This puts $env:COMPUTERNAME back on the network, with the firewall settings it had before it was isolated."
if ((Read-Host 'Type YES to release it') -cne 'YES') { throw 'Cancelled. Nothing was changed.' }
& $response -Local release
Restart-Service WazuhSvc -Force   # reconnect to the lab now, not at the next retry
Write-Host 'Released. In the console, also undo the isolation on its case, so that the record matches.'
