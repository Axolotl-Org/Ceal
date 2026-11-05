# Build script for CealProxy (two portable single-file executables).
#
#   dist\cealproxy.exe      console / CLI
#   dist\cealproxy-gui.exe  graphical (WebView2 native window, browser fallback)
#
# Usage:  pwsh -File build.ps1
#
# The Go toolchain is taken from .toolchain\go when present (portable, no
# install), otherwise a system "go" from PATH is used.

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

$go = Join-Path $root '.toolchain\go\bin\go.exe'
if (-not (Test-Path $go)) {
    $cmd = Get-Command go -ErrorAction SilentlyContinue
    if (-not $cmd) { throw 'Go 工具链未找到：请把 Go 解压到 .toolchain\go 或安装 Go 并加入 PATH' }
    $go = $cmd.Source
}

# Keep all build state inside the project (no user-profile ACL involved).
$cache = Join-Path $root '.cache'
New-Item -ItemType Directory -Force -Path (Join-Path $cache 'gocache'), (Join-Path $cache 'gobuild'), (Join-Path $cache 'gopath') | Out-Null
$env:GOCACHE = Join-Path $cache 'gocache'
$env:GOTMPDIR = Join-Path $cache 'gobuild'
$env:TMP = Join-Path $cache 'gobuild'
$env:TEMP = Join-Path $cache 'gobuild'
$env:GOPATH = Join-Path $cache 'gopath'
$env:CGO_ENABLED = '0'
if (-not $env:GOPROXY) { $env:GOPROXY = 'https://goproxy.cn,https://proxy.golang.org,direct' }

Write-Host '==> go vet'
& $go vet ./src/...
if ($LASTEXITCODE -ne 0) { throw 'go vet failed' }

Write-Host '==> go test'
& $go test -count=1 ./src/...
if ($LASTEXITCODE -ne 0) { throw 'go test failed' }

$dist = Join-Path $root 'dist'
New-Item -ItemType Directory -Force -Path $dist | Out-Null

# -s -w strips debug info; -trimpath removes local paths from the binary.
$ldflags = '-s -w'

Write-Host '==> build CLI (cealproxy.exe)'
& $go build -trimpath -ldflags $ldflags -o (Join-Path $dist 'cealproxy.exe') ./src/cmd/cealproxy
if ($LASTEXITCODE -ne 0) { throw 'cli build failed' }

Write-Host '==> build GUI (cealproxy-gui.exe)'
# -H windowsgui keeps the console window hidden for the windowed front-end.
& $go build -trimpath -ldflags "$ldflags -H windowsgui" -o (Join-Path $dist 'cealproxy-gui.exe') ./src/cmd/cealproxy-gui
if ($LASTEXITCODE -ne 0) { throw 'gui build failed' }

# Ship the rule file next to the exes so it can be edited without a rebuild
# (the same rules are also embedded as an offline fallback).
Copy-Item (Join-Path $root 'Cealing-Host.json') (Join-Path $dist 'Cealing-Host.json') -Force
if (Test-Path (Join-Path $root 'cealproxy.example.json')) {
    Copy-Item (Join-Path $root 'cealproxy.example.json') (Join-Path $dist 'cealproxy.example.json') -Force
}
if (Test-Path (Join-Path $root 'README.md')) {
    Copy-Item (Join-Path $root 'README.md') (Join-Path $dist 'README.md') -Force
}

Get-ChildItem $dist -Filter *.exe | ForEach-Object {
    Write-Host ("==> done: {0} ({1:N2} MB)" -f $_.Name, ($_.Length / 1MB))
}
