<#
Installs AegisIQ Sensor on a demo laptop and connects it to the laptop lab: the Wazuh agent, Sysmon and the response
scripts.
Run it in PowerShell opened with "Run as administrator", from the unzipped laptop kit:

  powershell -ExecutionPolicy Bypass -File deploy\windows-endpoint\install.ps1

It asks for the lab's address and enrollment password. Started from the console's "Add a device" page (start.ps1), it
asks for neither: the page's one-time code gets this laptop its own key. It is safe to run again: it then refreshes the settings and
scripts. -Reenroll joins the lab again from scratch (first remove its old entry on the server). uninstall.ps1 undoes it all.
Only for a laptop we own, with no personal or customer data on it.
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
  [string]$Manager,                        # the lab's address; asked for when left out
  [string]$AgentName = $env:COMPUTERNAME,  # the laptop's name in the lab
  [switch]$Reenroll,
  [switch]$SkipEnrollment                  # install everything but don't connect (used by the automated test)
)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # downloads are far slower with the progress bar
. (Join-Path $PSScriptRoot 'common.ps1')
$ResponseDir = Join-Path $PSScriptRoot '..\wazuh\active-response'

function Say([string]$Text) { Write-Host "`n== $Text" -ForegroundColor Cyan }

function Get-SignedFile([string]$Url, [string]$Path) {
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  Invoke-WebRequest -Uri $Url -OutFile $Path -UseBasicParsing
}
function Assert-Signature([string]$Path, [string]$Company) {
  $signature = Get-AuthenticodeSignature -FilePath $Path
  $signer = ''
  if ($signature.SignerCertificate) { $signer = $signature.SignerCertificate.Subject }
  if ($signature.Status -ne 'Valid' -or $signer -notmatch "(^|, )O=`"?$Company") {
    throw "$(Split-Path $Path -Leaf) is not correctly signed by its maker ($($signature.Status); $signer). Nothing from it was run."
  }
  Write-Host "Signature checked: $(Split-Path $Path -Leaf), signed by $signer"
}

# The agent's own settings: which server to report to, and how to join it. ossec.conf must stay one XML document,
# because aegis-response.ps1 reads the server's address from it before it isolates the laptop.
function Set-AgentConfig([string]$Address, [bool]$Enroll = $true) {
  $path = Join-Path $AgentDir 'ossec.conf'
  $xml = New-Object System.Xml.XmlDocument
  $xml.PreserveWhitespace = $true
  $xml.LoadXml([IO.File]::ReadAllText($path))
  function Set-Child($Parent, [string]$Name, [string]$Value) {
    $node = $Parent.SelectSingleNode($Name)
    if (-not $node) { $node = $Parent.AppendChild($xml.CreateElement($Name)) }
    if ($null -ne $Value) { $node.InnerText = $Value }
  }
  $client = $xml.SelectSingleNode('/ossec_config/client')
  $server = $client.SelectSingleNode('server')
  Set-Child $server 'address' $Address
  $enrollment = $client.SelectSingleNode('enrollment')
  if (-not $enrollment) { $enrollment = $client.AppendChild($xml.CreateElement('enrollment')) }
  $enabled = 'no'; if ($Enroll) { $enabled = 'yes' }   # with a key from the console the agent never enrolls by itself
  Set-Child $enrollment 'enabled' $enabled
  Set-Child $enrollment 'manager_address' $Address
  Set-Child $enrollment 'agent_name' $AgentName
  Set-Child $enrollment 'groups' $AgentGroup
  # The agent scans its settings as soon as it starts, before the lab's own settings (which turn this off) reach it.
  $scan = $xml.SelectSingleNode('/ossec_config/sca')
  if ($scan) { Set-Child $scan 'enabled' 'no' }
  if (-not $xml.SelectSingleNode("/ossec_config/localfile[location='Security']")) {
    throw "The Wazuh agent's ossec.conf does not collect the Security log."
  }
  [IO.File]::WriteAllText($path, $xml.OuterXml, (New-Object Text.UTF8Encoding $false))   # Wazuh can't read a BOM
}

function Resolve-Lab([string]$Name) {
  $Name = $Name.Trim() -replace '^https?://', '' -replace '/.*$', ''
  $ip = $null
  if ([Net.IPAddress]::TryParse($Name, [ref]$ip)) { return $ip.ToString() }
  try {
    $found = @([Net.Dns]::GetHostAddresses($Name) | Where-Object { $_.AddressFamily -eq 'InterNetwork' })
  } catch { $found = @() }
  if (-not $found) { throw "Could not find the lab at '$Name'. Check the address and this laptop's internet connection." }
  return $found[0].ToString()
}

function Wait-For([int]$Seconds, [scriptblock]$Test) {
  $end = (Get-Date).AddSeconds($Seconds)
  while ((Get-Date) -lt $end) { if (& $Test) { return $true }; Start-Sleep -Seconds 1 }
  return $false
}
function Test-Enrolled {
  $keys = Join-Path $AgentDir 'client.keys'
  (Test-Path $keys) -and (Get-Item $keys).Length -gt 0
}

function Join-Lab([Security.SecureString]$Password) {
  $file = Join-Path $AgentDir 'authd.pass'
  $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Password)
  try {
    [IO.File]::WriteAllText($file, '')
    Protect-Path $file                    # locked down before the password goes in
    [IO.File]::WriteAllText($file, [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer))
    Start-Service WazuhSvc
    if (-not (Wait-For 90 { Test-Enrolled })) {
      Stop-Service WazuhSvc -Force -ErrorAction SilentlyContinue
      throw ("The lab did not accept this laptop. Check, in this order: the password; that the server lets this " +
             "laptop's internet address in on port 1515; and that no computer named $AgentName is enrolled there. " +
             "Then run the installer again. Details: $(Join-Path $AgentDir 'ossec.log')")
    }
  } finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
    Remove-Item $file -Force -ErrorAction SilentlyContinue
  }
  if (Test-Path $file) { throw "Could not delete the enrollment password from this laptop. Delete $file by hand." }
  Write-Host 'Enrolled. The password has been deleted from this laptop.'
}

# Trades the one-time code for this laptop's own key and saves it. The old key, if any, stays until the new one is here.
function Join-WithCode {
  for ($try = 1; ; $try++) {
    try {
      $line = (Invoke-RestMethod "$AddSite/add/$AddCode/join" -Method Post -Body @{ name = $AgentName } -UseBasicParsing).key
      break
    } catch {
      $status = 0
      if ($_.Exception.PSObject.Properties['Response'] -and $_.Exception.Response) { $status = [int]$_.Exception.Response.StatusCode }
      $why = "$_"
      if ($_.ErrorDetails) { try { $why = ($_.ErrorDetails.Message | ConvertFrom-Json).detail } catch { $why = "$_" } }
      # 409: when this laptop was in the lab before, the lab needs a moment to notice that it went offline.
      if ($status -ne 409 -or $try -ge 6) {
        if (Test-Enrolled) { Start-Service WazuhSvc -ErrorAction SilentlyContinue }
        throw "The lab did not add this laptop. $why"
      }
      Start-Sleep -Seconds 5
    }
  }
  if ($line -notmatch "^\d{3,} $([regex]::Escape($AgentName)) \S+ [0-9a-f]{64}$") { throw 'The lab sent a key this installer does not know.' }
  $keys = Join-Path $AgentDir 'client.keys'
  [IO.File]::WriteAllText($keys, '')
  Protect-Path $keys                    # locked down before the key goes in
  [IO.File]::WriteAllText($keys, "$line`n")
  Start-Service WazuhSvc
  Write-Host 'This laptop has its own key. The one-time code is used up.'
}

# ---------------------------------------------------------------- checks before anything changes
if (-not [Environment]::Is64BitOperatingSystem -or $env:PROCESSOR_ARCHITECTURE -eq 'ARM64') {
  throw 'This needs a 64-bit Intel or AMD laptop.'
}
if ([Environment]::OSVersion.Version.Major -lt 10) { throw 'This needs Windows 10 or 11.' }
if ($AgentName -notmatch '^[A-Za-z0-9._-]{2,128}$') { throw "Not a usable computer name: $AgentName" }
foreach ($name in 'aegis-response.cmd', 'aegis-response.ps1') {
  if (-not (Test-Path (Join-Path $ResponseDir $name))) { throw "The kit is incomplete: $name is missing. Unzip it again." }
}
$state = Read-State
$agent = Get-InstalledAgent
if (-not $state) {
  if ($agent -or (Get-Service WazuhSvc -ErrorAction SilentlyContinue)) {
    throw 'This computer already has a Wazuh agent that this installer did not put there. Remove it first.'
  }
  $builtIn = Get-WindowsOptionalFeature -Online -FeatureName Sysmon -ErrorAction SilentlyContinue
  if ((Get-Service 'Sysmon*' -ErrorAction SilentlyContinue) -or ($builtIn -and "$($builtIn.State)" -eq 'Enabled')) {
    throw 'This computer already has Sysmon. Remove it (or turn off the Windows feature "Sysmon") first.'
  }
  if (Get-NetFirewallRule -DisplayName 'AEGIS-*' -ErrorAction SilentlyContinue) {
    throw 'This computer has leftover AEGIS firewall rules, so it may still be isolated. Remove them first.'
  }
}
if ($agent -and [version]$agent.DisplayVersion -gt [version]$AgentVersion) {
  throw "Wazuh agent $($agent.DisplayVersion) is newer than the lab's $AgentVersion. Run uninstall.ps1 first."
}

Write-Host @"

$SensorName installer
------------------------
$SensorName is made of the open-source Wazuh agent, Sysmon from Microsoft, and our response scripts. Windows lists
it as "Wazuh Agent" under Installed apps.

This laptop will send the lab's server a record of:
  - every program that starts, with its command line and user name
  - sign-ins, failed sign-ins and changes to user accounts
  - antivirus findings, suspicious PowerShell scripts, new and changed scheduled tasks
  - changes to programs that start with Windows, and to system files Wazuh watches
  - the list of installed programs, updates, running programs and open network ports
It does not collect documents, email, passwords, screens or the websites you visit. Command lines can hold
private information, so use this laptop only for demos. Details of suspicious events are sent to Claude, an AI
service made by Anthropic, which explains them.

After a person approves it in the console, the lab can block an address, disable a local account, or cut this
laptop off the network. uninstall.ps1 removes everything and puts the settings back.

Continue only if this is a demo laptop you own, with no personal, company or customer data on it.
"@
if ((Read-Host 'Type YES to agree and install') -cne 'YES') { throw 'Cancelled. Nothing was changed.' }

$AddSite = $env:AEGIS_ADD_SITE
$AddCode = $env:AEGIS_ADD_CODE
$withCode = [bool]($AddSite -and $AddCode) -and -not $SkipEnrollment
if ($withCode) {
  # A new key would cut an isolated laptop off from the undo that is waiting for it in the console.
  if ((Test-Path (Join-Path $AgentDir 'active-response\aegis-firewall.json')) -or
      (Get-NetFirewallRule -DisplayName 'AEGIS-ISOLATE-*' -ErrorAction SilentlyContinue)) {
    throw 'This laptop is isolated. Undo that in the console before adding it again. The code was not used.'
  }
  $Manager = ([Uri]$AddSite).Host
}
$join = -not $withCode -and -not $SkipEnrollment -and ($Reenroll -or -not (Test-Enrolled))
$address = $null
$password = $null
if ($join -or $Manager) {
  if (-not $Manager) { $Manager = Read-Host 'Address of the lab (its Wazuh server)' }
  # The address is saved as numbers: name lookups stop working while the laptop is isolated, and it must still be able
  # to reach the lab then, or nobody could release it. The lab's address never changes.
  $address = Resolve-Lab $Manager
}
if ($join) {
  $password = Read-Host 'Enrollment password of the Wazuh server (it will not show)' -AsSecureString
  if ($password.Length -eq 0) { throw 'No password was typed. Nothing was changed.' }
}

# ---------------------------------------------------------------- install
New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
Protect-Path $DataDir
if (-not $state) {
  # Written before the first change, so uninstall.ps1 can put things back even if this stops halfway.
  $state = [pscustomobject]@{
    InstalledAt = (Get-Date).ToString('s'); Firewall = Get-FirewallSettings
    Audit = Get-AuditSettings; TaskLogEnabled = Get-TaskLogEnabled
  }
  Save-State $state
}
$downloads = Join-Path $DataDir 'download'
Remove-Item $downloads -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path $downloads | Out-Null

try {
  if (-not $agent -or [version]$agent.DisplayVersion -lt [version]$AgentVersion) {
    Say "Wazuh agent $AgentVersion"
    $msi = Join-Path $downloads "wazuh-agent-$AgentVersion.msi"
    Get-SignedFile "https://packages.wazuh.com/4.x/windows/wazuh-agent-$AgentVersion-1.msi" $msi
    Assert-Signature $msi 'Wazuh'
    $log = Join-Path $DataDir 'wazuh-install.log'
    $run = Start-Process msiexec.exe -Wait -PassThru -ArgumentList "/i `"$msi`" /qn /norestart /l* `"$log`""
    if (@(0, 3010) -notcontains $run.ExitCode) { throw "The Wazuh installer failed with code $($run.ExitCode). See $log" }
  }
  Stop-Service WazuhSvc -Force -ErrorAction SilentlyContinue
  if ($Reenroll) { Remove-Item (Join-Path $AgentDir 'client.keys') -Force -ErrorAction SilentlyContinue }
  if ($address) { Set-AgentConfig $address (-not $withCode) }

  Say 'Response scripts (only administrators can change them)'
  $bin = Join-Path $AgentDir 'active-response\bin'
  foreach ($name in 'aegis-response.cmd', 'aegis-response.ps1') {
    Copy-Item (Join-Path $ResponseDir $name) $bin -Force
    Protect-Path (Join-Path $bin $name)
  }

  Copy-Item (Join-Path $PSScriptRoot 'local-release.ps1') $DataDir -Force   # at hand if the laptop gets stuck

  Say 'Sign-in and scheduled task records'
  foreach ($id in $AuditWanted.Keys) { Set-Audit $id $AuditWanted[$id] }
  Set-TaskLogEnabled $true

  Say 'Sysmon'
  $config = Join-Path $DataDir 'sysmon.xml'
  Copy-Item (Join-Path $PSScriptRoot 'sysmon.xml') $config -Force
  if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) {
    Invoke-Tool $SysmonExe @('-c', $config)
  } else {
    $zip = Join-Path $downloads 'Sysmon.zip'
    Get-SignedFile 'https://download.sysinternals.com/files/Sysmon.zip' $zip
    Expand-Archive $zip (Join-Path $downloads 'sysmon') -Force
    $sysmon = Join-Path $downloads 'sysmon\Sysmon64.exe'
    Assert-Signature $sysmon 'Microsoft Corporation'
    Invoke-Tool $sysmon @('-accepteula', '-i', $config)
  }
  New-Item -ItemType Directory -Path (Join-Path $DataDir 'attack-test') -Force | Out-Null
  "$env:COMPUTERNAME was marked as a demo laptop on $((Get-Date).ToString('s')) by $env:USERNAME." |
    Set-Content $DemoMarker -Encoding UTF8
} finally {
  Remove-Item $downloads -Recurse -Force -ErrorAction SilentlyContinue
}

if ($SkipEnrollment) { Say 'Installed, but not connected to a lab (-SkipEnrollment).'; exit 0 }
Say 'Connecting to the lab'
if ($withCode) { Join-WithCode } elseif ($join) { Join-Lab $password } else { Start-Service WazuhSvc }
$status = Join-Path $AgentDir 'wazuh-agent.state'
if (Wait-For 90 { (Test-Path $status) -and (Select-String -Path $status -Pattern "^status='connected'" -Quiet) }) {
  Say "Done. $SensorName is running, and $AgentName is connected to the lab."
} else {
  Write-Warning "$AgentName is enrolled but not connected yet. Check that the lab is switched on and lets this laptop's network in on port 1514. It keeps trying by itself."
  exit 2
}
