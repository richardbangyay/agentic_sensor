# Shared by install.ps1 and uninstall.ps1. Works in Windows PowerShell 5.1, which comes with Windows 11.
$SensorName   = 'AegisIQ Sensor'  # what the owner is told; for a rebrand, change it here and in local-release.ps1
$AgentVersion = '4.14.11'      # the same as the lab's Wazuh server; do not move to 5.x
$AgentGroup   = 'windows-poc'  # deploy/wazuh/windows-group.sh
$AgentDir     = Join-Path ${env:ProgramFiles(x86)} 'ossec-agent'
$DataDir      = Join-Path $env:ProgramData 'AegisLab'
$StateFile    = Join-Path $DataDir 'install-state.json'   # what this computer looked like before the install
$DemoMarker   = Join-Path $DataDir 'demo-laptop.txt'      # the test attack only runs where this file exists
$SysmonExe    = Join-Path $env:windir 'Sysmon64.exe'
$TaskLog      = 'Microsoft-Windows-TaskScheduler/Operational'
# What Windows records in its Security log, by ids that are the same in every language. The installer sets these.
$AuditWanted  = [ordered]@{
  '{0CCE9215-69AE-11D9-BED3-505054503030}' = 3   # Logon: successful (1) and failed (2) sign-ins
  '{0CCE9227-69AE-11D9-BED3-505054503030}' = 1   # Other Object Access Events: new and changed scheduled tasks
}

function Invoke-Tool([string]$Path, [string[]]$Arguments, [int[]]$Allowed = @(0)) {
  & $Path @Arguments | Out-Null
  if ($Allowed -notcontains $LASTEXITCODE) { throw "$(Split-Path $Path -Leaf) failed with code $LASTEXITCODE" }
}

# Only administrators and Windows itself may read or change this file or folder.
function Protect-Path([string]$Path) {
  $rights = '(F)'
  if (Test-Path $Path -PathType Container) { $rights = '(OI)(CI)(F)' }
  Invoke-Tool 'icacls.exe' @($Path, '/setowner', '*S-1-5-32-544', '/Q')
  Invoke-Tool 'icacls.exe' @($Path, '/inheritance:r', '/grant:r', "*S-1-5-32-544:$rights", "*S-1-5-18:$rights", '/Q')
}

function Save-State($State) { $State | ConvertTo-Json -Depth 5 | Set-Content -Path $StateFile -Encoding UTF8 }
function Read-State {
  if (Test-Path $StateFile) { Get-Content $StateFile -Raw -Encoding UTF8 | ConvertFrom-Json }
}

function Get-FirewallSettings {
  @(Get-NetFirewallProfile | ForEach-Object {
    @{ Name = $_.Name; Enabled = "$($_.Enabled)"; AllowInboundRules = "$($_.AllowInboundRules)"
       DefaultInboundAction = "$($_.DefaultInboundAction)"; DefaultOutboundAction = "$($_.DefaultOutboundAction)" }
  })
}
function Restore-FirewallSettings($Profiles) {
  foreach ($p in $Profiles) {
    Set-NetFirewallProfile -Name $p.Name -Enabled $p.Enabled -AllowInboundRules $p.AllowInboundRules `
      -DefaultInboundAction $p.DefaultInboundAction -DefaultOutboundAction $p.DefaultOutboundAction
  }
}

# The settings above as they are now: id -> 0 nothing, 1 successful, 2 failed, 3 both.
function Get-AuditSettings {
  $csv = Join-Path $DataDir 'audit.csv'
  $now = [ordered]@{}
  foreach ($id in $AuditWanted.Keys) { $now[$id] = 0 }
  try {
    Invoke-Tool 'auditpol.exe' @('/backup', "/file:$csv")
    foreach ($line in Get-Content $csv) {
      $column = $line.Split(',')
      if ($column.Count -ge 7 -and $now.Contains($column[3])) { $now[$column[3]] = [int]$column[6] }
    }
    return $now
  } finally { Remove-Item $csv -Force -ErrorAction SilentlyContinue }
}
function Set-Audit([string]$Id, [int]$Value) {
  $success = 'disable'; if ($Value -band 1) { $success = 'enable' }
  $failure = 'disable'; if ($Value -band 2) { $failure = 'enable' }
  Invoke-Tool 'auditpol.exe' @('/set', "/subcategory:$Id", "/success:$success", "/failure:$failure")
}

function Get-TaskLogEnabled { [bool](Get-WinEvent -ListLog $TaskLog).IsEnabled }
function Set-TaskLogEnabled([bool]$On) {
  Invoke-Tool 'wevtutil.exe' @('set-log', $TaskLog, "/enabled:$("$On".ToLower())", '/quiet:true')
}

function Get-InstalledAgent {  # the Wazuh agent's entry in the list of installed programs, if any
  Get-ItemProperty 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
    Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -eq 'Wazuh Agent' } | Select-Object -First 1
}
