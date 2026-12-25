<#
.SYNOPSIS
  Run the test suite, or the benchmark with -Bench, against the running stack.
#>
param([switch]$Bench)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
[string[]]$command = if ($Bench) { 'python', 'scripts/bench.py' } else { 'pytest' }
docker compose run --rm --build tests @command
exit $LASTEXITCODE
