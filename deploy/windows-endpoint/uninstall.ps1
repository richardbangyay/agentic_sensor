<#
Removes everything install.ps1 put on this laptop, and puts the firewall and Windows' own settings back.
Run it in PowerShell opened with "Run as administrator":

  powershell -ExecutionPolicy Bypass -File deploy\windows-endpoint\uninstall.ps1

If a step fails, the others still run; run it again to finish. The server keeps its entry for this
laptop, shown as offline, until it is removed there or the laptop is added again.
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')

$state = Read-State
if (-not $state) { Write-Host "Nothing to remove: $SensorName is not installed here."; exit 0 }
Write-Host "This removes $SensorName (the Wazuh agent, Sysmon and the response scripts) from $env:COMPUTERNAME, ends any isolation, and puts the firewall back as it was on $($state.InstalledAt)."
if ((Read-Host 'Type YES to remove them') -cne 'YES') { throw 'Cancelled. Nothing was changed.' }

$script:failed = @()
function Step([string]$Name, [scriptblock]$Do) {
  try { & $Do; Write-Host "  done: $Name" }
  catch { $script:failed += $Name; Write-Warning "$Name did not work: $_" }
}

# The agent goes first, so that no response action can arrive while the firewall is being put back.
Step 'Wazuh agent and response scripts' {
  if (Get-Service WazuhSvc -ErrorAction SilentlyContinue) { Stop-Service WazuhSvc -Force }
  $agent = Get-InstalledAgent
  if ($agent) {
    $run = Start-Process msiexec.exe -Wait -PassThru -ArgumentList "/x $($agent.PSChildName) /qn /norestart"
    if (@(0, 1605, 3010) -notcontains $run.ExitCode) { throw "the Wazuh uninstaller failed with code $($run.ExitCode)" }
  }
  if (Test-Path $AgentDir) { Remove-Item $AgentDir -Recurse -Force }   # keys, logs and settings it leaves behind
}
Step 'leftovers of the test attack' { & (Join-Path $PSScriptRoot 'attack.ps1') -Cleanup }
Step 'firewall' {
  Get-NetFirewallRule -DisplayName 'AEGIS-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  Restore-FirewallSettings $state.Firewall
}
Step 'Sysmon' {
  if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) { Invoke-Tool $SysmonExe @('-u', 'force') }
  if (Test-Path $SysmonExe) { Remove-Item $SysmonExe -Force }
}
Step 'sign-in and scheduled task records' {
  foreach ($setting in $state.Audit.PSObject.Properties) { Set-Audit $setting.Name $setting.Value }
  Set-TaskLogEnabled $state.TaskLogEnabled
}
if ($script:failed) {
  Write-Warning "Not finished: $($script:failed -join ', '). Restart the laptop and run this again."
  exit 1
}
Remove-Item $DataDir -Recurse -Force
Write-Host "Everything is removed. The server still lists $env:COMPUTERNAME as offline until someone removes it there."
