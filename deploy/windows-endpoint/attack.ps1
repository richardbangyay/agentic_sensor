<#
A safe, scripted attack on the demo laptop, to show what the console makes of it. It imitates password guessing, a
hidden administrator, a scheduled task, a hidden command and a virus. It never turns off antivirus, downloads anything
or contacts another computer. Run it by hand in PowerShell opened with "Run as administrator":

  powershell -ExecutionPolicy Bypass -File deploy\windows-endpoint\attack.ps1
  powershell -ExecutionPolicy Bypass -File deploy\windows-endpoint\attack.ps1 -Cleanup   # removes every trace of it

It only runs where install.ps1 marked the computer as a demo laptop. Each run uses about US$2 to 3 of Claude credit.
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param([switch]$Cleanup)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')

$Mark = 'Laptop test attack'       # on the accounts and the task, so cleanup removes only what this script made
$User = 'j.carter'                 # the account whose password is "guessed"
$Admin = 'helpdesk2'               # the "hidden" administrator
$Task = 'SystemUpdateCheck'
$Folder = Join-Path $DataDir 'attack-test'

function Get-Account([string]$Name) { Get-LocalUser | Where-Object { $_.Name -eq $Name } }
function Get-DemoTask { Get-ScheduledTask | Where-Object { $_.TaskName -eq $Task -and $_.TaskPath -eq '\' } }

function Clear-Attack {
  Get-DemoTask | Where-Object { $_.Description -eq $Mark } | Unregister-ScheduledTask -Confirm:$false
  foreach ($name in $User, $Admin) {
    Get-Account $name | Where-Object { $_.Description -eq $Mark } | Remove-LocalUser
  }
  if (Test-Path $Folder) { Get-ChildItem $Folder -Force | Remove-Item -Recurse -Force }
}

if ($Cleanup) {
  Clear-Attack
  Write-Host 'The test attack is cleaned up: its accounts, scheduled task and files are gone.'
  exit 0
}

if (-not (Test-Path $DemoMarker) -or (Get-Content $DemoMarker -TotalCount 1) -notlike "$env:COMPUTERNAME *") {
  throw 'This computer is not marked as a demo laptop. The test attack only runs where install.ps1 was used.'
}
Write-Host "This runs a safe, simulated attack on $env:COMPUTERNAME. Nothing is damaged, and -Cleanup removes it again."
if ((Read-Host "Type the name of this computer ($env:COMPUTERNAME) to start") -ne $env:COMPUTERNAME) {
  throw 'Cancelled. Nothing was changed.'
}
Clear-Attack   # leftovers of an earlier run
if ((Get-Account $User) -or (Get-Account $Admin) -or (Get-DemoTask)) {
  throw "This computer already has an account or task called $User, $Admin or $Task that this script did not make. Nothing was changed."
}

# A new random password each time. Nobody sees it, so nobody can use these accounts.
function Get-RandomText {
  $bytes = New-Object byte[] 24
  $random = [Security.Cryptography.RandomNumberGenerator]::Create()
  $random.GetBytes($bytes)
  $random.Dispose()
  return 'Aa1!' + [Convert]::ToBase64String($bytes)
}
function New-Account([string]$Name, [string]$Secret) {
  $secure = New-Object Security.SecureString
  foreach ($c in $Secret.ToCharArray()) { $secure.AppendChar($c) }
  New-LocalUser -Name $Name -Password $secure -Description $Mark -AccountNeverExpires | Out-Null
}
Add-Type -Namespace AegisLab -Name SignIn -MemberDefinition @'
[DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
static extern bool LogonUser(string user, string domain, string secret, int type, int provider, out IntPtr token);
[DllImport("kernel32.dll")]
static extern bool CloseHandle(IntPtr handle);
public static bool Try(string user, string secret) {
  IntPtr token;
  if (!LogonUser(user, ".", secret, 3, 0, out token)) return false;
  CloseHandle(token);
  return true;
}
'@

Write-Host '[1/5] Password guessing: five wrong passwords, then the right one (T1110)'
$secret = Get-RandomText
New-Account $User $secret
foreach ($guess in 'Password1', 'Welcome1', 'Winter2026', 'Summer2026', 'Company123') {
  [AegisLab.SignIn]::Try($User, $guess) | Out-Null
  Start-Sleep -Milliseconds 500
}
if (-not [AegisLab.SignIn]::Try($User, $secret)) { Write-Warning 'The last sign-in was refused by a policy on this computer.' }

Write-Host '[2/5] A hidden administrator account (T1136.001)'
New-Account $Admin (Get-RandomText)
Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $Admin

Write-Host '[3/5] A scheduled task that comes back at every sign-in (T1053.005)'
$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument "/c echo The test task ran>> `"$(Join-Path $Folder 'task.txt')`""
Register-ScheduledTask -TaskName $Task -Description $Mark -Action $action -User 'SYSTEM' `
  -Trigger (New-ScheduledTaskTrigger -AtLogOn) | Out-Null
Start-ScheduledTask -TaskName $Task

Write-Host '[4/5] A PowerShell command hidden by encoding (T1059.001)'
$hidden = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output 'This is a harmless test command.'"))
& powershell.exe -NoProfile -EncodedCommand $hidden

Write-Host '[5/5] The standard harmless antivirus test file, EICAR (T1105)'
$parts = 'X5O!P%@AP[4\PZX54(P^)7CC)7}', '$EICAR-STANDARD-', 'ANTIVIRUS-TEST-FILE!$H+H*'   # in parts, or antivirus blocks this script
try { [IO.File]::WriteAllText((Join-Path $Folder 'invoice.com'), ($parts -join '')) }
catch { Write-Host "Antivirus stopped the file straight away, which is what it should do: $($_.Exception.InnerException.Message)" }

Write-Host "`nDone. The case appears in the console within a few minutes. Afterwards, run this again with -Cleanup."
