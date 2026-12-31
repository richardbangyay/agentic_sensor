# Ascend Aegis active response for Windows endpoints (Wazuh 4.x active-response protocol).
# Install both aegis-response.cmd and aegis-response.ps1 in
#   C:\Program Files (x86)\ossec-agent\active-response\bin\
# Actions: block-ip <ip> | unblock-ip <ip> | isolate | release | disable-user <u> | enable-user <u>
# -Local release ends an isolation by hand, at the computer (deploy/windows-endpoint/local-release.ps1).
param([ValidateSet("", "release")][string]$Local = "")
$ErrorActionPreference = "Stop"
$Log = "C:\Program Files (x86)\ossec-agent\active-response\active-responses.log"
$Conf = "C:\Program Files (x86)\ossec-agent\ossec.conf"
$Saved = "C:\Program Files (x86)\ossec-agent\active-response\aegis-firewall.json"  # the firewall before isolation

# The Wazuh agent keeps this file open to read it, which makes Add-Content fail. So open it in a way that shares it,
# and try again for a few seconds if it is still busy.
function Write-Log($m) {
  $text = "{0} aegis-response: {1}`r`n" -f (Get-Date -Format "yyyy/MM/dd HH:mm:ss"), $m
  $bytes = [System.Text.Encoding]::UTF8.GetBytes($text)
  for ($try = 1; ; $try++) {
    try {
      $file = [System.IO.File]::Open($Log, "Append", "Write", "ReadWrite, Delete")
      try { $file.Write($bytes, 0, $bytes.Length) } finally { $file.Dispose() }
      return
    } catch { if ($try -ge 20) { throw }; Start-Sleep -Milliseconds 250 }
  }
}

function Get-ManagerIPs {
  $xml = [xml](Get-Content $Conf -Raw)
  $ips = @()
  foreach ($a in $xml.ossec_config.client.server.address) {
    $parsed = $null
    if ([System.Net.IPAddress]::TryParse($a, [ref]$parsed)) { $ips += $a }
    else { $ips += ([System.Net.Dns]::GetHostAddresses($a) | Where-Object { $_.AddressFamily -eq "InterNetwork" } | ForEach-Object { $_.ToString() }) }
  }
  if (-not $ips) { throw "could not find the Wazuh manager address; refusing to isolate" }
  return $ips
}

# Every IPv4 address except the given ones, as ranges for a firewall rule.
function Get-AllAddressesBut([string[]]$Ips) {
  function ToNumber($ip) { $b = [System.Net.IPAddress]::Parse($ip).GetAddressBytes(); [array]::Reverse($b); [int64][BitConverter]::ToUInt32($b, 0) }
  function ToAddress([int64]$n) { "{0}.{1}.{2}.{3}" -f [math]::Floor($n / 16777216), ([math]::Floor($n / 65536) % 256), ([math]::Floor($n / 256) % 256), ($n % 256) }
  $from = [int64]16777216  # 1.0.0.0
  foreach ($n in ($Ips | ForEach-Object { ToNumber $_ } | Sort-Object -Unique)) {
    if ($n -gt $from) { "{0}-{1}" -f (ToAddress $from), (ToAddress ($n - 1)) }
    $from = $n + 1
  }
  if ($from -le 4294967295) { "{0}-255.255.255.255" -f (ToAddress $from) }
}

function Remove-IsolationRules { Get-NetFirewallRule -DisplayName "AEGIS-ISOLATE-*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule }

function Start-Isolation {
  $mgr = @(Get-ManagerIPs)
  if (-not (Test-Path $Saved)) {  # isolating twice must not save the isolated settings
    $profiles = @(Get-NetFirewallProfile | ForEach-Object {
      @{ Name = $_.Name; Enabled = "$($_.Enabled)"; AllowInboundRules = "$($_.AllowInboundRules)"
         DefaultInboundAction = "$($_.DefaultInboundAction)"; DefaultOutboundAction = "$($_.DefaultOutboundAction)" }
    })
    ConvertTo-Json $profiles | Set-Content -Path $Saved -Encoding UTF8
  }
  try {
    Remove-IsolationRules
    # Allowed: the manager, and DHCP, so the computer keeps its own address and can be reached to release it.
    New-NetFirewallRule -DisplayName "AEGIS-ISOLATE-ALLOW-MANAGER" -Direction Outbound -RemoteAddress $mgr -Action Allow | Out-Null
    New-NetFirewallRule -DisplayName "AEGIS-ISOLATE-ALLOW-DHCP" -Direction Outbound -Protocol UDP -LocalPort 68 -RemotePort 67 -Action Allow | Out-Null
    # Windows and its apps have their own "allow" rules for outgoing traffic. A "block" rule wins over those.
    $others = @(Get-AllAddressesBut $mgr) + @("::/1", "8000::/1")
    New-NetFirewallRule -DisplayName "AEGIS-ISOLATE-BLOCK-TCP" -Direction Outbound -Protocol TCP -RemoteAddress $others -Action Block | Out-Null
    New-NetFirewallRule -DisplayName "AEGIS-ISOLATE-BLOCK-UDP" -Direction Outbound -Protocol UDP -RemoteAddress $others -RemotePort @("1-66", "68-65535") -Action Block | Out-Null
    # Everything else is blocked by default, both ways. AllowInboundRules False also shuts existing openings such as
    # Remote Desktop, without changing their rules.
    Set-NetFirewallProfile -All -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Block -AllowInboundRules False
    # A company policy can override these settings, so check what Windows really applies.
    foreach ($p in Get-NetFirewallProfile -PolicyStore ActiveStore) {
      if ("$($p.Enabled)" -ne "True" -or "$($p.DefaultOutboundAction)" -ne "Block" -or "$($p.AllowInboundRules)" -ne "False") {
        throw "Windows did not apply the isolation to the $($p.Name) network profile (a group policy may control the firewall)"
      }
    }
  } catch {
    $reason = $_
    Stop-Isolation
    throw $reason
  }
  Write-Log "isolated; manager allowed: $($mgr -join ',')"
}

function Stop-Isolation {
  $rules = @(Get-NetFirewallRule -DisplayName "AEGIS-ISOLATE-*" -ErrorAction SilentlyContinue)
  if (Test-Path $Saved) {
    foreach ($p in (Get-Content $Saved -Raw -Encoding UTF8 | ConvertFrom-Json)) {
      Set-NetFirewallProfile -Name $p.Name -Enabled $p.Enabled -AllowInboundRules $p.AllowInboundRules `
        -DefaultInboundAction $p.DefaultInboundAction -DefaultOutboundAction $p.DefaultOutboundAction
    }
  } elseif ($rules) {  # isolated, but the saved settings are gone: back to what Windows comes with
    Set-NetFirewallProfile -All -AllowInboundRules True -DefaultInboundAction Block -DefaultOutboundAction Allow
  }
  Remove-IsolationRules
  Remove-Item $Saved -Force -ErrorAction SilentlyContinue
}

if ($Local) {
  Stop-Isolation
  Write-Log "released by hand at the computer"
  exit 0
}

$line = [Console]::In.ReadLine()
$msg = $line | ConvertFrom-Json
$args2 = @($msg.parameters.extra_args)
if ($args2.Count -lt 1) { Write-Log "no action given"; exit 1 }
$action = [string]$args2[0]

if ($msg.command -eq "add") {
  $keys = @($action) + @($args2 | Select-Object -Skip 1 -First 1)
  $check = @{version=1; origin=@{name="aegis-response"; module="active-response"}; command="check_keys"; parameters=@{keys=$keys}} | ConvertTo-Json -Compress -Depth 5
  [Console]::Out.WriteLine($check); [Console]::Out.Flush()
  $reply = [Console]::In.ReadLine()
  try { if (($reply | ConvertFrom-Json).command -eq "abort") { Write-Log "$action aborted (duplicate)"; exit 0 } } catch {}
} elseif ($msg.command -eq "delete") { exit 0 }

try {
  switch ($action) {
    "block-ip" {
      $ip = [System.Net.IPAddress]::Parse($args2[1]).ToString()
      if (@(Get-ManagerIPs) -contains $ip) { throw "refusing to block the Wazuh manager: nobody could undo it from the console" }
      foreach ($dir in "Inbound","Outbound") {
        if (-not (Get-NetFirewallRule -DisplayName "AEGIS-BLOCK-$dir-$ip" -ErrorAction SilentlyContinue)) {
          New-NetFirewallRule -DisplayName "AEGIS-BLOCK-$dir-$ip" -Direction $dir -RemoteAddress $ip -Action Block | Out-Null
        }
      }
    }
    "unblock-ip" {
      $ip = [System.Net.IPAddress]::Parse($args2[1]).ToString()
      Get-NetFirewallRule -DisplayName "AEGIS-BLOCK-*-$ip" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    }
    "isolate" { Start-Isolation }
    "release" { Stop-Isolation }
    "disable-user" {
      $u = [string]$args2[1]
      if ($u -in @("Administrator","SYSTEM","DefaultAccount","Guest")) { throw "refusing to change $u" }
      Disable-LocalUser -Name $u
    }
    "enable-user" { Enable-LocalUser -Name ([string]$args2[1]) }
    default { Write-Log "unknown action $action"; exit 1 }
  }
  # A detection rule in agentic_soc (100103) turns this line into the confirmation that its console looks for.
  Write-Log ("{0} {1} ok (case {2}, action {3})" -f $action, (($args2 | Select-Object -Skip 1) -join " "), $msg.parameters.alert.data.aegis_case, $msg.parameters.alert.data.aegis_action)
  exit 0
} catch {
  Write-Log "$action failed: $_"
  exit 1
}
