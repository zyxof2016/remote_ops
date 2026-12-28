#Requires -Version 5.1
#Requires -RunAsAdministrator
param([switch]$Migrate,[switch]$CheckOnly)
$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitOperatingSystem -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64') { throw 'Windows x86_64 is required.' }
$name = 'RemoteOpsAgent'
if (!$Migrate -and !$CheckOnly -and (Get-Service -Name $name -ErrorAction SilentlyContinue)) { throw 'Existing service found. Do not overwrite device identity.' }
$dir = Join-Path $env:ProgramData 'RemoteOpsAgent'
$bin = Join-Path $env:ProgramFiles 'RemoteOpsAgent'
$envFile = Join-Path $dir 'agent.env'
$marker = Join-Path $dir '.installing'
$hashes = @{'ops-agent.exe'='@AGENT@';'ops-enroll.exe'='@HELPER@'}
function Confirm-RemoteOpsFiles([string] $folder) {
    foreach ($file in $hashes.Keys) {
        $item = Get-Item -LiteralPath (Join-Path $folder $file)
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash -ne $hashes[$file]) { throw 'Installer integrity failure.' }
    }
}
Confirm-RemoteOpsFiles $PSScriptRoot
Push-Location -LiteralPath $PSScriptRoot
try {
    & (Join-Path $PSScriptRoot 'ops-enroll.exe') --verify
    if ($LASTEXITCODE) { throw 'Invalid installer signature.' }
} finally { Pop-Location }
function Enable-RemoteOpsUpdater {
    $pin = '@UPDATE_PIN@'
    if (!$pin) { throw 'Update trust pin missing.' }
    foreach ($path in @($bin,$dir,$envFile,(Join-Path $bin 'ops-agent.exe'))) {
        $item = Get-Item -LiteralPath $path
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $item.GetAccessControl().GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-32-544','S-1-5-18',[Security.Principal.WindowsIdentity]::GetCurrent().User.Value)) {throw 'Untrusted installation.'}
    }
    $svc = Get-CimInstance Win32_Service -Filter "Name='RemoteOpsAgent'"
    if ($svc.State -ne 'Running' -or $svc.PathName -ne ('"' + (Join-Path $bin 'ops-agent.exe') + '" --service')) {throw 'Unexpected service.'}
    $folder = Join-Path $bin 'update'
    if ((Test-Path $folder) -or (Get-ScheduledTask -TaskName 'RemoteOpsUpdate' -ErrorAction SilentlyContinue)) {throw 'Updater already configured.'}
    if ((Get-PSDrive -Name (Get-Item $bin).PSDrive.Name).Free -lt 256MB) {throw 'Insufficient free space.'}
    Get-FileHash -LiteralPath (Join-Path $bin 'ops-agent.exe')
    if ($CheckOnly) { return }
    New-Item -ItemType Directory -Path $folder | Out-Null
    $exe = Join-Path $folder 'ops-updater.exe'
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'ops-agent.exe') -Destination $exe
    if ((Get-FileHash -LiteralPath $exe).Hash -ne '@AGENT@') {throw 'Invalid updater.'}
    [IO.File]::WriteAllBytes((Join-Path $folder 'permit.der'),[Convert]::FromBase64String($pin))
    $cmd = @'
$ErrorActionPreference='Stop'
$envFile = Join-Path $env:ProgramData 'RemoteOpsAgent\agent.env'
foreach ($line in (Get-Content -LiteralPath $envFile -Encoding UTF8)) {
  if ($line -match '^(OPS_DEVICE_ID|OPS_IDENTITY_EPOCH|OPS_STATE_DIR|MQTT_HOST|MQTT_PORT|MQTT_CA|MQTT_KEY|MQTT_CERT)=(.+)$') {
    [Environment]::SetEnvironmentVariable($Matches[1],$Matches[2],'Process')
  }
}
& '.\update\ops-updater.exe' --update-once
exit $LASTEXITCODE
'@
    $script = Join-Path $folder 'check.ps1'
    Set-Content -Path $script -Value $cmd -Encoding UTF8
    $act = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument ('-NoProfile -NonInteractive -File "'+$script+'"') -WorkingDirectory $bin
    $trig = @((New-ScheduledTaskTrigger -AtStartup),(New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)))
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 34) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName RemoteOpsUpdate -Action $act -Trigger $trig -Settings $settings -User SYSTEM -RunLevel Highest | Out-Null
    Start-ScheduledTask -TaskName RemoteOpsUpdate
}
if ($Migrate -or $CheckOnly) {
    Enable-RemoteOpsUpdater
    return
}
if ((Test-Path $dir) -or (Test-Path $bin)) {
    if (-not (Test-Path $marker) -or (Get-Content $marker) -ne '@ORIGIN@') { throw 'Existing installation. Nothing changed.' }
    foreach ($path in @($dir,$bin)) {
        $item = Get-Item -LiteralPath $path
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $item.GetAccessControl().GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-32-544','S-1-5-18',[Security.Principal.WindowsIdentity]::GetCurrent().User.Value)) {throw 'Untrusted installation directory.'}
    }
} else {
    New-Item -ItemType Directory -Path $bin | Out-Null
    New-Item -ItemType Directory -Path $dir | Out-Null
    & icacls.exe $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE) { throw 'Unable to restrict directory.' }
    Set-Content -LiteralPath $marker -Value '@ORIGIN@' -Encoding ASCII
}
foreach ($file in $hashes.Keys) { Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination $bin -Force }
Confirm-RemoteOpsFiles $bin
$helper = Join-Path $bin 'ops-enroll.exe'
if (-not (Test-Path $envFile)) {
    $secureCode = Read-Host 'Activation code (Enter to resume)' -AsSecureString
    try {
        ([Net.NetworkCredential]::new('', $secureCode)).Password | & $helper '@ORIGIN@' $dir '@VERSION@'
        if ($LASTEXITCODE) { throw 'Enrollment failed. Check the message and retry this installer.' }
    } finally { $secureCode.Dispose() }
}
Remove-Item -LiteralPath $helper
$exe = Join-Path $bin 'ops-agent.exe'
$state = Join-Path $dir 'state'
New-Item -ItemType Directory -Path $state -Force | Out-Null
$serviceUser = New-Object System.Management.Automation.PSCredential ('NT AUTHORITY\LocalService', (New-Object System.Security.SecureString))
New-Service -Name $name -BinaryPathName ('"' + $exe + '" --service') -DisplayName 'Remote Ops read-only monitoring' -Credential $serviceUser -StartupType Automatic | Out-Null
& sc.exe sidtype $name unrestricted | Out-Null
if ($LASTEXITCODE) { throw 'Unable to configure service identity.' }
& icacls.exe $dir /grant:r "NT SERVICE\${name}:(OI)(CI)RX" | Out-Null
if ($LASTEXITCODE) { throw 'Unable to grant identity read access.' }
& icacls.exe $state /grant:r "NT SERVICE\${name}:(OI)(CI)M" | Out-Null
if ($LASTEXITCODE) { throw 'Unable to grant state access.' }
New-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$name" -Name Environment -PropertyType MultiString -Value ([string[]](Get-Content -Encoding UTF8 $envFile)) -Force | Out-Null
Start-Service -Name $name
Get-Service -Name $name
Remove-Item -LiteralPath $marker
Write-Host 'Check heartbeat and fresh metrics at @ORIGIN@/console'

if ('@UPDATE_PIN@') { Enable-RemoteOpsUpdater }
