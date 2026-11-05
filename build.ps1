# Build script for CealProxy (portable single-file executable).
# Usage:  powershell -ExecutionPolicy Bypass -File build.ps1
#
# The Go toolchain is used from .toolchain\go when present (portable, no install),
# otherwise a system "go" from PATH is used.

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

$go = Join-Path $root '.toolchain\go\bin\go.exe'
if (-not (Test-Path $go)) {
    $cmd = Get-Command go -ErrorAction SilentlyContinue
    if (-not $cmd) { throw 'Go 工具链未找到：请把 Go 解压到 .toolchain\go 或安装 Go 并加入 PATH' }
    $go = $cmd.Source
}

# Keep all build state inside the project so no user-profile ACL is involved.
$cache = Join-Path $root '.cache'
New-Item -ItemType Directory -Force -Path (Join-Path $cache 'gocache'), (Join-Path $cache 'gobuild') | Out-Null
$env:GOCACHE = Join-Path $cache 'gocache'
$env:GOTMPDIR = Join-Path $cache 'gobuild'
$env:TMP = Join-Path $cache 'gobuild'
$env:TEMP = Join-Path $cache 'gobuild'
$env:CGO_ENABLED = '0'

Write-Host '==> go vet'
& $go vet ./...
if ($LASTEXITCODE -ne 0) { throw 'go vet failed' }

Write-Host '==> go test'
& $go test -count=1 ./...
if ($LASTEXITCODE -ne 0) { throw 'go test failed' }

$dist = Join-Path $root 'dist'
New-Item -ItemType Directory -Force -Path $dist | Out-Null

Write-Host '==> build'
# -s -w strips debug info; -trimpath removes local paths from the binary.
& $go build -trimpath -ldflags '-s -w' -o (Join-Path $dist 'cealproxy.exe') .
if ($LASTEXITCODE -ne 0) { throw 'go build failed' }

# Ship the rule file next to the exe so it can be edited without rebuilding
# (the rules are also embedded as a fallback).
Copy-Item (Join-Path $root 'Cealing-Host.json') (Join-Path $dist 'Cealing-Host.json') -Force
if (Test-Path (Join-Path $root 'cealproxy.example.json')) {
    Copy-Item (Join-Path $root 'cealproxy.example.json') (Join-Path $dist 'cealproxy.example.json') -Force
}
if (Test-Path (Join-Path $root 'README.md')) {
    Copy-Item (Join-Path $root 'README.md') (Join-Path $dist 'README.md') -Force
}

$exe = Get-Item (Join-Path $dist 'cealproxy.exe')
Write-Host ("==> done: {0} ({1:N2} MB)" -f $exe.FullName, ($exe.Length / 1MB))
