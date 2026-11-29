# Isolated launcher for disposable G01 recovery fixtures only.
[CmdletBinding()]
param([string]$OutputDirectory=(Join-Path $env:USERPROFILE "G01-Test-Fixture-Custody"),[switch]$Restore,[string]$RecoveryFile,[string]$Manifest)
$ErrorActionPreference="Stop"
$exePath=Join-Path $PSScriptRoot "g01-recovery-fixture.exe"
if(-not(Test-Path -LiteralPath $exePath -PathType Leaf)){throw "g01-recovery-fixture.exe is missing."}
$profilePath=[IO.Path]::GetFullPath($env:USERPROFILE).TrimEnd('\')
$fullOutput=[IO.Path]::GetFullPath($OutputDirectory)
if(-not $fullOutput.StartsWith($profilePath+'\',[StringComparison]::OrdinalIgnoreCase)){throw "Output must be inside current Windows profile."}
if(-not(Test-Path -LiteralPath $fullOutput)){New-Item -ItemType Directory -Path $fullOutput|Out-Null}
if(@(Get-ChildItem -LiteralPath $fullOutput -Force).Count -ne 0){throw "Output directory must be empty."}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent().Name
& icacls.exe $fullOutput /inheritance:r|Out-Null
if($LASTEXITCODE -ne 0){throw "Could not remove inherited ACLs."}
& icacls.exe $fullOutput /grant:r "$($identity):(OI)(CI)F" "NT AUTHORITY\SYSTEM:(OI)(CI)F"|Out-Null
if($LASTEXITCODE -ne 0){throw "Could not restrict ACLs."}
Write-Host "TEST_ONLY_DO_NOT_TRUST — no production G01 mode."
if($Restore){
 if(-not $RecoveryFile -or -not(Test-Path -LiteralPath $RecoveryFile -PathType Leaf)){throw "Restore requires -RecoveryFile."}
 if(-not $Manifest -or -not(Test-Path -LiteralPath $Manifest -PathType Leaf)){throw "Restore requires -Manifest."}
 & $exePath --restore --recovery-file $RecoveryFile --manifest $Manifest --output-dir $fullOutput
}else{& $exePath --generate --output-dir $fullOutput}
if($LASTEXITCODE -ne 0){throw "Fixture operation failed."}
