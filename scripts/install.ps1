# AugNet: testnet-only, MAINNET_ENABLED=false, pre-external-audit
# The shared verifier downloads augnet-v0.1.0-alpha-x86_64-pc-windows-msvc.zip and SHA256SUMS.
param([string]$LocalDir, [string]$InstallDir = "$env:LOCALAPPDATA\augnet\bin")
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne 'Win32NT') { throw 'Windows only' }
$launcher = Join-Path $PSScriptRoot '..\python\src\augnet\cli.py'
$options = @('--install-dir', $InstallDir)
if ($LocalDir) { $options += @('--local-dir', $LocalDir) }
& py -3 -IB $launcher @options
if ($LASTEXITCODE -ne 0) { throw 'Verified installation failed' }
Write-Host "Add $InstallDir to your user PATH."
