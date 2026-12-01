# QAC Cybersecurity - Windows launcher
# Usage:  .\scripts\launch.ps1            (HTTP on $env:PORT, default 8000)
#         .\scripts\launch.ps1 -Stdio     (stdio transport for MCP clients)
#         .\scripts\launch.ps1 -Test      (run the test suite first)
param(
    [switch]$Stdio,
    [switch]$Test,
    [int]$Port = 0
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $root
$env:PYTHONIOENCODING = 'utf-8'

if (-not $env:VENICE_API_KEY -and (Test-Path '.env')) {
    Write-Host 'Loading .env for local development (never commit it).'
    Get-Content '.env' | ForEach-Object {
        if ($_ -match '^\s*([A-Z_][A-Z0-9_]*)\s*=\s*(.*)$') {
            if (-not [Environment]::GetEnvironmentVariable($matches[1])) {
                [Environment]::SetEnvironmentVariable($matches[1], $matches[2], 'Process')
            }
        }
    }
}

if ($Test) {
    python -m pytest tests -q
    if ($LASTEXITCODE -ne 0) { throw 'tests failed; refusing to launch' }
}

if ($Stdio) {
    python server.py --stdio
} else {
    $p = if ($Port -gt 0) { $Port } else { if ($env:PORT) { [int]$env:PORT } else { 8000 } }
    Write-Host "Starting QAC Cybersecurity on http://127.0.0.1:$p/mcp (health: /healthz)"
    python server.py --port $p
}
