$ErrorActionPreference = 'Stop'

git -C $PSScriptRoot submodule update --init -- wireguard-go
if ($LASTEXITCODE -ne 0) { throw 'Could not check out wireguard-go.' }

$wireguardDir = Join-Path $PSScriptRoot 'wireguard-go'
$version = git -C $wireguardDir rev-parse HEAD
if ($LASTEXITCODE -ne 0) { throw 'Could not read the wireguard-go revision.' }

$tempRoot = (Resolve-Path -LiteralPath ([IO.Path]::GetTempPath())).Path
$buildDir = (New-Item -ItemType Directory -Path (Join-Path $tempRoot ([IO.Path]::GetRandomFileName()))).FullName
$previousCgo = $env:CGO_ENABLED
try {
    $archive = Join-Path $buildDir 'wireguard.tar'
    git -C $wireguardDir archive --output=$archive $version
    if ($LASTEXITCODE -ne 0) { throw 'Could not archive wireguard-go.' }
    tar.exe -xf $archive -C $buildDir
    if ($LASTEXITCODE -ne 0) { throw 'Could not extract wireguard-go.' }

    git -C $buildDir apply (Join-Path $PSScriptRoot 'wireguard-go-reconnect.patch')
    if ($LASTEXITCODE -ne 0) { throw 'Could not apply the TCP reconnect patch.' }
    [IO.File]::WriteAllText((Join-Path $buildDir 'libwg/version.go'), "package main`n`nconst Version = `"$version`"`n")

    Push-Location -LiteralPath $buildDir
    try {
        $env:CGO_ENABLED = '1'
        go build -trimpath -buildmode=c-archive -o libwg.a ./libwg
        if ($LASTEXITCODE -ne 0) { throw 'Could not build libwg.' }
    } finally {
        Pop-Location
        $env:CGO_ENABLED = $previousCgo
    }
    foreach ($artifact in 'libwg.a', 'libwg.h') {
        Move-Item -Force -LiteralPath (Join-Path $buildDir $artifact) -Destination $PSScriptRoot
    }
} finally {
    $resolvedBuildDir = (Resolve-Path -LiteralPath $buildDir).Path
    if ([IO.Path]::GetDirectoryName($resolvedBuildDir) -eq $tempRoot.TrimEnd('\')) {
        Remove-Item -LiteralPath $resolvedBuildDir -Recurse -Force
    }
}
