<#
.SYNOPSIS
  Issue a short-lived agent token. With -Antigravity, also write it to .agents\mcp_config.json in -Workspace.
.EXAMPLE
  .\scripts\token.ps1 operator -Antigravity -Workspace C:\code\my-project
#>
param(
    [Parameter(Mandatory)][string]$Agent,
    [string]$Server = 'demo',
    [switch]$Antigravity,
    [string]$Workspace = (Get-Location).Path
)
$ErrorActionPreference = 'Stop'
$composeFile = Join-Path (Split-Path $PSScriptRoot -Parent) 'docker-compose.yml'
$token = docker compose --file $composeFile exec -T admin mcp-guard token $Agent
if ($LASTEXITCODE -ne 0) { throw 'No token was issued.' }

if (-not $Antigravity) { return $token }

$file = Join-Path $Workspace '.agents\mcp_config.json'
$config = if (Test-Path $file) { Get-Content $file -Raw -Encoding UTF8 | ConvertFrom-Json } else { [pscustomobject]@{} }
if (-not $config.PSObject.Properties['mcpServers']) {
    $config | Add-Member mcpServers ([pscustomobject]@{})
}
$entry = [pscustomobject]@{
    serverUrl = "http://127.0.0.1:8080/mcp/$Server"
    headers   = [pscustomobject]@{ Authorization = "Bearer $token" }
}
$config.mcpServers | Add-Member "guard-$Server" $entry -Force
New-Item -ItemType Directory -Force (Split-Path $file) | Out-Null
[IO.File]::WriteAllText($file, ($config | ConvertTo-Json -Depth 20))
Write-Host "Wrote $file. Keep it out of version control, and refresh the server in Antigravity."
