# Installs, reinstalls and removes the laptop kit on a clean, throwaway Windows machine, with the real Wazuh agent and
# Sysmon downloads. It changes the machine it runs on, so it only runs at GitHub (.github/workflows/windows.yml).
# It never isolates the machine: that would cut GitHub off.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'This test installs software and changes the firewall. It only runs on a GitHub machine.' }

$root = Resolve-Path (Join-Path $PSScriptRoot '..\..')
$kit = Join-Path $root 'deploy\windows-endpoint'
. (Join-Path $kit 'common.ps1')
$secret = 'ci-Enroll-4f9c2b7d'
$work = Join-Path $env:RUNNER_TEMP 'laptop-kit'
New-Item -ItemType Directory $work -Force | Out-Null

# Answers the scripts' questions: a function wins over the built-in Read-Host.
$global:Consent = 'YES'
$global:TypedPassword = $secret
function global:Read-Host([string]$Prompt, [switch]$AsSecureString) {
  Write-Host "$Prompt <answered by the test>"
  if ($Prompt -like 'Type the name of this computer*') { return $global:ComputerTyped }
  if ($AsSecureString) { return ConvertTo-SecureString $global:TypedPassword -AsPlainText -Force }
  return $global:Consent
}
$script:failures = @()
function Check([string]$What, $Result) {
  if ($Result) { Write-Host "ok: $What" -ForegroundColor Green; return }
  $script:failures += $What   # carry on, so that one run shows everything that is wrong
  Write-Host "FAILED: $What" -ForegroundColor Red
}
function Get-Failure([scriptblock]$Do) { try { & $Do | Out-Host; return '' } catch { return "$_" } }
function Get-Settings {
  @{ Firewall = @(Get-FirewallSettings | Sort-Object { $_.Name } | ForEach-Object {
       "$($_.Name) $($_.Enabled) $($_.AllowInboundRules) $($_.DefaultInboundAction) $($_.DefaultOutboundAction)" })
     TaskLog = Get-TaskLogEnabled; Audit = @($AuditWanted.Keys | ForEach-Object { (auditpol.exe /get "/subcategory:$_" /r | Out-String).Trim() }) } |
    ConvertTo-Json -Compress
}
function Test-AdminOnly([string]$Path) {
  $who = @((Get-Acl $Path).Access | ForEach-Object {
    $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } | Sort-Object -Unique)
  return ($who -join ',') -eq 'S-1-5-18,S-1-5-32-544'
}
$install = Join-Path $kit 'install.ps1'
$uninstall = Join-Path $kit 'uninstall.ps1'
$bin = Join-Path $AgentDir 'active-response\bin'
$pass = Join-Path $AgentDir 'authd.pass'

# Settings unlike Windows' own, to see that they come back exactly.
Set-NetFirewallProfile -Name Domain -DefaultOutboundAction Block
foreach ($id in $AuditWanted.Keys) { Set-Audit $id 0 }
Set-Audit '{0CCE9215-69AE-11D9-BED3-505054503030}' 1
Set-TaskLogEnabled $false
$before = Get-Settings
Write-Host "Before: $before"

Write-Host "`n### Saying no"
$global:Consent = 'no'
$failure = Get-Failure { & $install -SkipEnrollment }
Check 'without YES nothing is installed' ($failure -like 'Cancelled*' -and -not (Test-Path $DataDir) -and -not (Get-InstalledAgent))
$global:Consent = 'YES'

Write-Host "`n### Install without a lab"
& $install -SkipEnrollment
Check 'the installer finished' ($LASTEXITCODE -eq 0)
# What the owner of the laptop sees in Windows. The installer and the owner's agreement say the same.
$agent = Get-InstalledAgent
Write-Host "Installed apps: $($agent.DisplayName) | $($agent.Publisher) | $($agent.DisplayVersion)"
Get-Service WazuhSvc, Sysmon64 | ForEach-Object { Write-Host "Service: $($_.Name) | $($_.DisplayName)" }
Get-ChildItem "$env:ProgramData\Microsoft\Windows\Start Menu\Programs" -Recurse | Where-Object { $_.FullName -match 'wazuh|ossec|sysmon' } |
  ForEach-Object { Write-Host "Start menu: $($_.FullName)" }
Check 'the Wazuh agent has the right version' ((Get-InstalledAgent).DisplayVersion -eq $AgentVersion)
Check 'Sysmon is running' ((Get-Service Sysmon64).Status -eq 'Running')
foreach ($path in "$bin\aegis-response.cmd", "$bin\aegis-response.ps1", $DataDir, $DemoMarker, $StateFile) {
  Check "only administrators can change $path" (Test-AdminOnly $path)
}
Check 'sign-ins and scheduled tasks are recorded' (((Get-AuditSettings).Values -join ' ') -eq '3 1' -and (Get-TaskLogEnabled))
Check 'the downloads are gone' (-not (Test-Path (Join-Path $DataDir 'download')))

Write-Host "`n### What Sysmon records"
$mark = [guid]::NewGuid().ToString()
cmd.exe /c "echo $mark" | Out-Null
$probe = Join-Path $DataDir 'attack-test\probe.txt'
Set-Content $probe 'x'
$runKey = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
if (-not (Test-Path $runKey)) { New-Item $runKey -Force | Out-Null }
Set-ItemProperty $runKey 'AegisProbe' 'nothing'
Start-Sleep -Seconds 5
Remove-ItemProperty $runKey 'AegisProbe'
$events = @(Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 2000)
Check 'a program start with its command line' ($events | Where-Object { $_.Id -eq 1 -and $_.Message -like "*$mark*" })
Check 'a file in the attack test folder' ($events | Where-Object { $_.Id -eq 11 -and $_.Message -like '*attack-test\probe.txt*' })
Check 'a Run key change' ($events | Where-Object { $_.Id -eq 13 -and $_.Message -like '*Run\AegisProbe*' })
Check 'no website lookups' (-not ($events | Where-Object { $_.Id -eq 22 }))
Remove-Item $probe

Write-Host "`n### Test attack"
$attack = Join-Path $kit 'attack.ps1'
$names = 'j.carter', 'helpdesk2'
function Get-Leftovers {
  @(Get-LocalUser | Where-Object { $names -contains $_.Name }) + @(Get-ScheduledTask | Where-Object { $_.TaskName -eq 'SystemUpdateCheck' }) +
    @(Get-ChildItem (Join-Path $DataDir 'attack-test') -Force)
}
$global:ComputerTyped = 'SOME-OTHER-PC'
Check 'the attack needs the name of this computer' ((Get-Failure { & $attack }) -like 'Cancelled*' -and -not (Get-Leftovers))
$global:ComputerTyped = $env:COMPUTERNAME
Rename-Item $DemoMarker 'hidden.txt'
Check 'the attack needs a marked demo laptop' ((Get-Failure { & $attack }) -like '*not marked as a demo laptop*' -and -not (Get-Leftovers))
Move-Item (Join-Path $DataDir 'hidden.txt') $DemoMarker
New-LocalUser 'helpdesk2' -NoPassword -Description 'a real person' | Out-Null
Check 'the attack leaves an existing account alone' ((Get-Failure { & $attack }) -like '*did not make*' -and (Get-LocalUser 'helpdesk2'))
Remove-LocalUser 'helpdesk2'
Start-Sleep -Seconds 2   # so that the account just above is not counted as part of the attack
$start = Get-Date
& $attack
Start-Sleep -Seconds 5
Check 'the new administrator exists' (Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object { $_.Name -like '*\helpdesk2' })
Check 'the scheduled task ran and wrote its line' (Test-Path (Join-Path $DataDir 'attack-test\task.txt'))
# What the detection rules of agentic_soc and Wazuh's own rules need to see.
function Get-SecurityEvent([int]$Id, [string]$Text) {
  @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = $Id; StartTime = $start } -ErrorAction SilentlyContinue | ForEach-Object { $_.ToXml() } |
    Where-Object { $_ -like "*$Text*" })
}
$failed = Get-SecurityEvent 4625 'j.carter'
Check 'five failed sign-ins are recorded' ($failed.Count -eq 5)
Check 'and the successful one' ((Get-SecurityEvent 4624 "'TargetUserName'>j.carter<").Count -ge 1)
$made = @($names | ForEach-Object { Get-SecurityEvent 4720 $_ })
if ($made.Count -ne 2) { Write-Host "New accounts recorded since $($start.ToUniversalTime().ToString('o')): $($made -join "`n")" }
Check 'two new accounts are recorded' ($made.Count -eq 2)
Check 'the new administrator is recorded' ((Get-SecurityEvent 4732 'S-1-5-32-544').Count -ge 1)
$created = Get-SecurityEvent 4698 'SystemUpdateCheck'
Check 'the new task is recorded, with its command' ($created -like '*attack-test\task.txt*')
Check 'the encoded command is recorded' (Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; StartTime = $start } |
  Where-Object { $_.Message -match 'powershell.exe.? -NoProfile -EncodedCommand' })
Write-Host "A failed sign-in: $($failed | Select-Object -First 1)"
Write-Host "The new task: $created"
& $attack -Cleanup
Check 'cleanup leaves nothing behind' (-not (Get-Leftovers))
& $attack -Cleanup
Check 'cleanup is safe to run twice' ($LASTEXITCODE -eq 0 -and -not (Get-Leftovers))

Write-Host "`n### Enrollment"
$cert = Join-Path $work 'cert.pem'; $key = Join-Path $work 'key.pem'; $requests = Join-Path $work 'requests.log'
& 'C:\Program Files\Git\usr\bin\openssl.exe' req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=lab' -keyout $key -out $cert
Check 'the test server has a certificate' (Test-Path $cert)
$env:ENROLL_PASSWORD = $secret
$server = Start-Process python -PassThru -NoNewWindow -ArgumentList "`"$PSScriptRoot\enrollment_server.py`" `"$cert`" `"$key`" $AgentGroup `"$requests`""
$env:ENROLL_PASSWORD = $null
try {
  $global:TypedPassword = 'wrong-password'
  $failure = Get-Failure { & $install -Manager 127.0.0.1 -AgentName demo-laptop }
  Check 'a wrong password is refused with a clear message' ($failure -like 'The lab did not accept this laptop*')
  Check 'the test server saw the wrong password' ((Get-Content $requests) -match '^password=wrong')
  Check 'the wrong password was deleted' (-not (Test-Path $pass))

  $global:TypedPassword = $secret
  & $install -Manager localhost -AgentName demo-laptop
  Check 'enrolled; it warns that this test server is not a whole lab' ($LASTEXITCODE -eq 2)
  Check 'the right password, name and group arrived' ((Get-Content $requests) -contains "password=right name=demo-laptop group=$AgentGroup")
  Check 'the laptop has its key' ((Get-Content (Join-Path $AgentDir 'client.keys')) -like '001 demo-laptop *')
  Check 'the password was deleted' (-not (Test-Path $pass))
  $places = @(Get-ChildItem $AgentDir, $DataDir -Recurse -File)
  $leaks = @($places | Select-String -SimpleMatch $secret -List -ErrorAction SilentlyContinue | ForEach-Object { $_.Path })
  $leaks | ForEach-Object { Write-Host "holds the password: $_" }
  Check 'the password is in no file' (-not $leaks)
  Check 'the password is in no recorded command line' (-not (Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' |
    Where-Object { $_.Id -eq 1 -and $_.Message -like "*$secret*" }))

  $xml = [xml](Get-Content (Join-Path $AgentDir 'ossec.conf') -Raw)
  Check 'the settings are one XML document with the address as numbers' ($xml.ossec_config.client.server.address -eq '127.0.0.1')
  Check 'the settings scan is off from the first start' ($xml.ossec_config.sca.enabled -eq 'no')
  Check 'the agent started with these settings' ((Get-Service WazuhSvc).Status -eq 'Running')
  $errors = @(Select-String -Path (Join-Path $AgentDir 'ossec.log') -Pattern 'ERROR|CRITICAL' | ForEach-Object { $_.Line })
  $errors | Select-Object -Unique -First 20 | Out-Host
  Check 'the agent reports no mistakes in its settings' (-not ($errors -match 'onfiguration error|Invalid element|XML'))

  Write-Host "`n### Reinstall"
  $stateBefore = Get-Content $StateFile -Raw
  $global:TypedPassword = ''   # the installer stops on an empty password, so this shows whether it asks
  Set-Content "$bin\aegis-response.ps1" 'damaged'
  & $install
  Check 'a reinstall repairs the response script' ((Get-FileHash "$bin\aegis-response.ps1").Hash -eq
    (Get-FileHash (Join-Path $root 'deploy\wazuh\active-response\aegis-response.ps1')).Hash)
  Check 'a reinstall does not ask for the password again' ($LASTEXITCODE -eq 2)
  Check 'a reinstall keeps the record of the original settings' ((Get-Content $StateFile -Raw) -eq $stateBefore)
} finally { Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue }

Write-Host "`n### Response scripts"
# Real rules and settings, except that isolation is held back: its rules are created switched off, and its firewall
# settings are only written down. Really isolating this machine would cut GitHub off.
$global:Pretend = $false; $global:Applied = $true; $global:ProfileCalls = @()
function global:New-NetFirewallRule {
  if ($global:Pretend) { NetSecurity\New-NetFirewallRule @args -Enabled False } else { NetSecurity\New-NetFirewallRule @args }
}
function global:Set-NetFirewallProfile {
  if ($global:Pretend) { $global:ProfileCalls += ($args -join ' ') } else { NetSecurity\Set-NetFirewallProfile @args }
}
function global:Get-NetFirewallProfile {
  if ($args -notcontains 'ActiveStore') { return NetSecurity\Get-NetFirewallProfile @args }
  $out = 'Allow'; if ($global:Applied) { $out = 'Block' }
  return [pscustomobject]@{ Name = 'Public'; Enabled = 'True'; DefaultOutboundAction = $out; AllowInboundRules = 'False' }
}
$arLog = Join-Path $AgentDir 'active-response\active-responses.log'
$saved = Join-Path $AgentDir 'active-response\aegis-firewall.json'
function Get-Request([string[]]$Words) {
  $request = @{ version = 1; command = 'add'; parameters = @{ extra_args = $Words
    alert = @{ data = @{ aegis_case = 3; aegis_action = 12 } } } } | ConvertTo-Json -Compress -Depth 6
  return "$request`n{`"command`":`"continue`"}`n"
}
function Invoke-Response([string[]]$Words) {   # what Wazuh does, but inside this process, so the stand-ins above apply
  [Console]::SetIn((New-Object IO.StringReader (Get-Request $Words)))
  & "$bin\aegis-response.ps1" | Out-Null
  return (Get-Content $arLog | Select-Object -Last 1)
}
function Get-IsolationRules { @(Get-NetFirewallRule -DisplayName 'AEGIS-ISOLATE-*' -ErrorAction SilentlyContinue) }

(Get-Request 'block-ip', '203.0.113.45') | & "$bin\aegis-response.cmd" | Out-Host
Check 'the script works the way Wazuh starts it' ((Get-Content $arLog | Select-Object -Last 1) -like '* aegis-response: block-ip 203.0.113.45 ok (case 3, action 12)')
Check 'an address is blocked both ways' (@(Get-NetFirewallRule -DisplayName 'AEGIS-BLOCK-*-203.0.113.45').Count -eq 2)
Check 'unblock confirms' ((Invoke-Response 'unblock-ip', '203.0.113.45') -like '* unblock-ip 203.0.113.45 ok (*')
Check 'the address is unblocked' (-not (Get-NetFirewallRule -DisplayName 'AEGIS-BLOCK-*' -ErrorAction SilentlyContinue))
Check 'it refuses to block the lab' ((Invoke-Response 'block-ip', '127.0.0.1') -like '*block-ip failed: refusing*')

New-LocalUser 'aegis-ci' -NoPassword | Out-Null
Check 'an account is disabled' ((Invoke-Response 'disable-user', 'aegis-ci') -like '* ok (*' -and -not (Get-LocalUser 'aegis-ci').Enabled)
Check 'and enabled again' ((Invoke-Response 'enable-user', 'aegis-ci') -like '* ok (*' -and (Get-LocalUser 'aegis-ci').Enabled)
Remove-LocalUser 'aegis-ci'

$normal = Get-Settings
$global:Pretend = $true; $global:Applied = $false
Check 'isolation that Windows does not apply is reported' ((Invoke-Response 'isolate') -like '*isolate failed: Windows did not apply*')
Check 'and rolled back' (-not (Get-IsolationRules) -and -not (Test-Path $saved))
$global:Applied = $true; $global:ProfileCalls = @()
Check 'isolate confirms' ((Invoke-Response 'isolate') -like '* aegis-response: isolate  ok (case 3, action 12)')
Check 'it blocks everything by default, existing openings included' ($global:ProfileCalls -like '*-DefaultInboundAction* Block *-DefaultOutboundAction* Block *-AllowInboundRules* False*')
$rules = Get-IsolationRules
$rules | ForEach-Object { Write-Host "$($_.DisplayName) $($_.Direction) $($_.Action) $(($_ | Get-NetFirewallAddressFilter).RemoteAddress -join ' ') ports $(($_ | Get-NetFirewallPortFilter).RemotePort -join ' ')" }
Check 'four isolation rules' ($rules.Count -eq 4)
$blocked = ($rules | Where-Object { $_.DisplayName -eq 'AEGIS-ISOLATE-BLOCK-TCP' } | Get-NetFirewallAddressFilter).RemoteAddress
Check 'every address but the lab is blocked' ($blocked -contains '1.0.0.0-127.0.0.0' -and $blocked -contains '127.0.0.2-255.255.255.255')
$first = Get-Content $saved -Raw
Invoke-Response 'isolate' | Out-Null
Check 'isolating twice keeps the original settings and one set of rules' ((Get-Content $saved -Raw) -eq $first -and (Get-IsolationRules).Count -eq 4)
$global:Pretend = $false
# The settings an isolation leaves, on the one network profile this machine does not use.
Set-NetFirewallProfile -Name Domain -DefaultInboundAction Block -DefaultOutboundAction Allow -AllowInboundRules False
Check 'release confirms' ((Invoke-Response 'release') -like '* aegis-response: release  ok (case 3, action 12)')
Check 'the exact settings from before are back' ((Get-Settings) -eq $normal -and -not (Get-IsolationRules) -and -not (Test-Path $saved))
Check 'a second release changes nothing' ((Invoke-Response 'release') -like '* ok (*' -and (Get-Settings) -eq $normal)

$global:Pretend = $true; Invoke-Response 'isolate' | Out-Null; $global:Pretend = $false
& (Join-Path $DataDir 'local-release.ps1')
Check 'release by hand works' ((Get-Settings) -eq $normal -and -not (Get-IsolationRules) -and (Get-Service WazuhSvc).Status -eq 'Running')

Write-Host "`n### Uninstall"
& $attack   # the uninstaller has to clean this up too
# As if an isolation had been left behind, without cutting this machine off.
New-NetFirewallRule -DisplayName 'AEGIS-ISOLATE-ALLOW-MANAGER-OUT' -Direction Outbound -RemoteAddress 127.0.0.1 -Action Allow | Out-Null
Set-NetFirewallProfile -Name Domain -DefaultInboundAction Block -DefaultOutboundAction Allow
& $uninstall
Check 'the uninstaller finished' (-not (Test-Path $DataDir))
Check 'nothing of the test attack is left' (-not (Get-LocalUser | Where-Object { $names -contains $_.Name }) -and -not (Get-ScheduledTask | Where-Object { $_.TaskName -eq 'SystemUpdateCheck' }))
Check 'no agent is left' (-not (Get-InstalledAgent) -and -not (Get-Service WazuhSvc -ErrorAction SilentlyContinue) -and -not (Test-Path $AgentDir))
Check 'no Sysmon is left' (-not (Get-Service 'Sysmon*' -ErrorAction SilentlyContinue) -and -not (Test-Path $SysmonExe))
Check 'no AEGIS firewall rule is left' (-not (Get-NetFirewallRule -DisplayName 'AEGIS-*' -ErrorAction SilentlyContinue))
$after = Get-Settings
Write-Host "After:  $after"
Check 'firewall, sign-in and scheduled task settings are as before' ($after -eq $before)
& $uninstall
Check 'a second uninstall has nothing to do' ($LASTEXITCODE -eq 0)

Write-Host "`n### Install again after an uninstall"
& $install -SkipEnrollment
Check 'a clean install works again' ($LASTEXITCODE -eq 0 -and (Get-Service Sysmon64).Status -eq 'Running')
& $uninstall
Check 'and is removed again' (-not (Test-Path $DataDir) -and -not (Test-Path $AgentDir))

Write-Host "`n### The Add a device page"
# The real service with sample data instead of a Wazuh server, and the line a person pastes, run the way Windows runs it.
$site = 'http://127.0.0.1:8099'
$env:AEGIS_DEMO = '1'; $env:AEGIS_SENSOR_ADMINS = 'ci:ci-password'
$env:AEGIS_SENSOR_DB = Join-Path $work 'console.db'; $env:PYTHONUTF8 = '1'
$console = Start-Process aegis-sensor -PassThru -NoNewWindow -WorkingDirectory $root -ArgumentList '--host 127.0.0.1 --port 8099' `
  -RedirectStandardError (Join-Path $work 'console.log')
$login = @{ Authorization = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes('ci:ci-password')) }
function Get-Code {
  $page = (Invoke-WebRequest "$site/devices/add" -Method Post -Headers $login -UseBasicParsing).Content
  if ($page -notmatch '/add/([A-Z0-9-]{14})<') { throw 'the page shows no code' }
  return $Matches[1]
}
function Invoke-PastedLine([string]$Code, [string]$Answer = 'YES') {
  $in = Join-Path $work 'answer.txt'; $out = Join-Path $work 'pasted.txt'; $err = Join-Path $work 'pasted-errors.txt'
  Set-Content $in $Answer
  $run = Start-Process powershell.exe -Wait -PassThru -NoNewWindow -RedirectStandardInput $in -RedirectStandardOutput $out -RedirectStandardError $err `
    -ArgumentList '-NoProfile', '-Command', "`"irm $site/add/$Code/start | iex`""
  $text = (Get-Content $out -Raw) + (Get-Content $err -Raw)   # a refusal arrives as an error
  Write-Host $text
  return $text
}
$keys = Join-Path $AgentDir 'client.keys'
$kitOnDisk = Join-Path $env:SystemDrive 'aegis-laptop-kit'
try {
  $up = $false
  for ($i = 0; $i -lt 60 -and -not $up; $i++) { try { $up = (Invoke-RestMethod "$site/healthz").status -eq 'ok' } catch { Start-Sleep -Seconds 1 } }
  Check 'the console is up' $up
  Check 'a made-up code changes nothing' ((Invoke-PastedLine 'AAAA-AAAA-AAAA') -like '*already used or has expired*' -and -not (Test-Path $kitOnDisk))
  $code = Get-Code
  Check 'without YES the code is not used up' ((Invoke-PastedLine $code 'no') -like '*Cancelled*' -and (Invoke-RestMethod "$site/add/$code/status").state -eq 'waiting')
  $text = Invoke-PastedLine $code
  Check 'the pasted line installs without asking for an address or a password' ($text -like '*has its own key*' -and $text -notlike '*Enrollment password*')
  Check 'the laptop has its own key' ((Get-Content $keys -Raw) -match "^\d{3} $env:COMPUTERNAME any [0-9a-f]{64}\n$" -and (Test-AdminOnly $keys))
  $xml = [xml](Get-Content (Join-Path $AgentDir 'ossec.conf') -Raw)
  Check 'it reports to the console''s server and never joins by itself' ($xml.ossec_config.client.server.address -eq '127.0.0.1' -and $xml.ossec_config.client.enrollment.enabled -eq 'no')
  Check 'the agent is running' ((Get-Service WazuhSvc).Status -eq 'Running')
  Check 'the page shows that it joined' ((Invoke-RestMethod "$site/add/$code/status").state -eq 'joined')
  $writers = (Get-Acl $kitOnDisk).Access | Where-Object { "$($_.FileSystemRights)" -match 'Write|Modify|FullControl' } |
    ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } | Sort-Object -Unique
  Check 'only administrators can change the kit' (($writers -join ',') -eq 'S-1-5-18,S-1-5-32-544')
  $before2 = Get-Content $keys -Raw
  Check 'a used code changes nothing' ((Invoke-PastedLine $code) -like '*already used or has expired*' -and (Get-Content $keys -Raw) -eq $before2)
  $again = Get-Code
  $isolation = Join-Path $AgentDir 'active-response\aegis-firewall.json'   # what an isolated laptop has
  Set-Content $isolation '[]'
  Check 'an isolated laptop keeps its key, and the code' ((Invoke-PastedLine $again) -like '*is isolated*' -and
    (Get-Content $keys -Raw) -eq $before2 -and (Invoke-RestMethod "$site/add/$again/status").state -eq 'waiting')
  Remove-Item $isolation
  Check 'adding it again with a new code works' ((Invoke-PastedLine $again) -like '*has its own key*')
  Check 'the console lists it once' (([regex]::Matches((Invoke-WebRequest "$site/devices" -Headers $login -UseBasicParsing).Content, "<b>$env:COMPUTERNAME</b>")).Count -eq 1)
} finally { Stop-Process -Id $console.Id -Force -ErrorAction SilentlyContinue }
& (Join-Path $kitOnDisk 'deploy\windows-endpoint\uninstall.ps1')
Check 'the kit on the laptop removes it again' (-not (Test-Path $DataDir) -and -not (Test-Path $AgentDir))
if ($script:failures) { throw "$($script:failures.Count) checks failed: $($script:failures -join '; ')" }
Write-Host "`nAll checks passed." -ForegroundColor Green
