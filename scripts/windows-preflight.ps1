#Requires -Version 5.1
# Read-only checks. This script never contacts a broker or installs software.
$ErrorActionPreference = "Stop"
if (-not [Environment]::Is64BitOperatingSystem -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64') {
    throw "Windows x86_64 is required."
}
$source = Join-Path $PSScriptRoot '..\deploy\enrollment\install.ps1'
$errors = $null
$tokens = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $source).Path, [ref]$tokens, [ref]$errors)
if ($errors.Count -or !$ast.ScriptRequirements.IsElevationRequired) {
    throw 'Invalid installer syntax or missing elevation requirement'
}
$commands = $ast.FindAll({param($n) $n -is [System.Management.Automation.Language.CommandAst]}, $true)
foreach ($name in @('Get-Service','New-Service','Start-Service','Register-ScheduledTask','Get-FileHash')) {
    Get-Command $name -ErrorAction Stop | Out-Null
    if (!($commands | Where-Object { $_.GetCommandName() -eq $name })) {
        throw "Missing installer step $name"
    }
}
$service = Get-Service -Name EventLog
if ($service.Status -ne 'Running') { throw 'Expected a queryable SCM service' }
Write-Output 'PASS Windows x64, installer parser, PowerShell commands and read-only SCM status'
