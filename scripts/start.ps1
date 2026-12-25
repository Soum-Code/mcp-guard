<#
.SYNOPSIS
  Build and start MCP-Guard. Creates .env with random secrets on the first run.
#>
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)

function New-Secret {
    $bytes = New-Object byte[] 32
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $random.GetBytes($bytes) } finally { $random.Dispose() }
    -join ($bytes | ForEach-Object { $_.ToString('x2') })
}

if (-not (Test-Path .env)) {
    $names = 'POSTGRES_PASSWORD', 'GUARD_DB_PASSWORD', 'GUARD_JWT_SECRET', 'GUARD_AUDIT_KEY', 'GUARD_ADMIN_PASSWORD', 'DEMO_UPSTREAM_KEY'
    $lines = $names | ForEach-Object { "$_=$(New-Secret)" }
    [IO.File]::WriteAllLines((Join-Path $PWD '.env'), [string[]]$lines)
    Write-Host 'Created .env with new random secrets.'
}

docker compose up --detach --build --wait
if ($LASTEXITCODE -ne 0) { throw 'MCP-Guard did not start. Is Docker Desktop running? Details: docker compose logs' }

Write-Host ''
Write-Host 'MCP endpoint:   http://127.0.0.1:8080/mcp/demo'
Write-Host 'Approvals page: http://127.0.0.1:8081  (user admin, password GUARD_ADMIN_PASSWORD in .env)'
