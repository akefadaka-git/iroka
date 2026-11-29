# Owner-local launcher for the IROKA G01 root provisioner.
# The executable is a build artifact; this script prepares a private NTFS directory.
[CmdletBinding()]
param(
    [string]$OutputDirectory = (Join-Path $env:USERPROFILE "G01-Root-Custody")
)

$ErrorActionPreference = "Stop"
$exePath = Join-Path $PSScriptRoot "g01-root-provision.exe"
if (-not (Test-Path -LiteralPath $exePath -PathType Leaf)) {
    throw "g01-root-provision.exe is missing. Keep it beside this script."
}

$profilePath = [IO.Path]::GetFullPath($env:USERPROFILE).TrimEnd('\')
$fullOutput = [IO.Path]::GetFullPath($OutputDirectory)
if (-not $fullOutput.StartsWith($profilePath + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw "For this DPAPI CurrentUser version, choose a new directory inside your Windows user profile."
}
if (-not (Test-Path -LiteralPath $fullOutput)) {
    New-Item -ItemType Directory -Path $fullOutput | Out-Null
}
if (-not (Test-Path -LiteralPath $fullOutput -PathType Container)) {
    throw "Output path is not a directory."
}
if (@(Get-ChildItem -LiteralPath $fullOutput -Force).Count -ne 0) {
    throw "Output directory must be empty. No files were changed."
}

$currentIdentity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
& icacls.exe $fullOutput /inheritance:r | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Could not remove inherited directory permissions." }
& icacls.exe $fullOutput /grant:r "$($currentIdentity):(OI)(CI)F" "NT AUTHORITY\SYSTEM:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Could not restrict directory permissions." }

Write-Host "Protected output directory: $fullOutput"
Write-Host "Current Windows identity: $currentIdentity"
Write-Host "No network or GitHub operation will be performed by the provisioner."
& $exePath --output-dir $fullOutput
if ($LASTEXITCODE -ne 0) {
    throw "Provisioning failed. Do not retry into a non-empty directory; inspect the directory first."
}
