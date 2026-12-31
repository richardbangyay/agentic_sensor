# What the line on the "Add a device" page runs (aegis_sensor/onboarding.py fills in the address and the code). It asks for
# administrator rights, puts the installer in C:\aegis-laptop-kit and starts it. It runs from memory, never as a file.
& {
  $ErrorActionPreference = 'Stop'
  $ProgressPreference = 'SilentlyContinue'
  $site = '__SITE__'
  $code = '__CODE__'
  $kit = Join-Path $env:SystemDrive 'aegis-laptop-kit'
  try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    if ($site -notmatch '^https://' -and $site -notmatch '^http://(localhost|127\.0\.0\.1)(:|$)') { throw 'This page must be opened with https.' }
    $me = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
      Write-Host 'Windows now asks for permission. Choose Yes; the installer opens in a new window.'
      Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile', '-NoExit', '-Command', "`"irm $site/add/$code/start | iex`""
      return
    }
    if (Test-Path $kit) {
      if ((Get-Item $kit -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$kit is a link to another folder. Remove it, then try again." }
      if (-not (Test-Path (Join-Path $kit 'deploy\windows-endpoint\install.ps1'))) { throw "The folder $kit holds something else. Rename it, then try again." }
      Set-Location $env:SystemDrive\
      Remove-Item $kit -Recurse -Force
    }
    New-Item -ItemType Directory $kit | Out-Null
    # Everyone may read these scripts, but only administrators may change them, because they run as administrator.
    & icacls.exe $kit /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)(F)' '*S-1-5-18:(OI)(CI)(F)' '*S-1-5-32-545:(OI)(CI)(RX)' /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not protect the folder $kit." }
    $zip = Join-Path $kit 'kit.zip'
    Invoke-WebRequest "$site/add/$code/kit.zip" -OutFile $zip -UseBasicParsing
    Expand-Archive $zip $kit -Force
    Remove-Item $zip
    # Passed on out of sight: command lines are recorded.
    $env:AEGIS_ADD_SITE = $site
    $env:AEGIS_ADD_CODE = $code
    Set-Location $kit
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $kit 'deploy\windows-endpoint\install.ps1')
  } catch {
    Write-Warning "$_"
    Write-Host 'Nothing else was changed. You can paste the same line again.'
  } finally {
    Remove-Item Env:AEGIS_ADD_SITE, Env:AEGIS_ADD_CODE -ErrorAction SilentlyContinue
  }
}
