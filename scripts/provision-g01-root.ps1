# Owner-local launcher for G01 root generation and restore.
[CmdletBinding()]
param(
    [string]$OutputDirectory = (Join-Path $env:USERPROFILE "G01-Root-Custody"),
    [switch]$Restore,
    [string]$RecoveryFile,
    [string]$Manifest
)
$ErrorActionPreference = "Stop"
$exePath = Join-Path $PSScriptRoot "g01-root-provision.exe"
if (-not (Test-Path -LiteralPath $exePath -PathType Leaf)) {
    throw "g01-root-provision.exe is missing. Keep it beside this script."
}
$profilePath = [IO.Path]::GetFullPath($env:USERPROFILE).TrimEnd('\')
$fullOutput = [IO.Path]::GetFullPath($OutputDirectory)
if (-not $fullOutput.StartsWith($profilePath + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw "Choose a new directory inside the current Windows user profile."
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
if ($Restore) {
    if (-not $RecoveryFile -or -not (Test-Path -LiteralPath $RecoveryFile -PathType Leaf)) {
        throw "Restore requires an existing -RecoveryFile."
    }
    if (-not $Manifest -or -not (Test-Path -LiteralPath $Manifest -PathType Leaf)) {
        throw "Restore requires an existing -Manifest."
    }
    & $exePath --restore --recovery-file $RecoveryFile --manifest $Manifest --output-dir $fullOutput
} else {
    & $exePath --output-dir $fullOutput
}
if ($LASTEXITCODE -ne 0) {
    throw "G01 operation failed. Inspect the output directory before retrying."
}
