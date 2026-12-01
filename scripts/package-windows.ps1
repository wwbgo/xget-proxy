[CmdletBinding()]
param(
    [string] $Compiler = 'ISCC.exe',
    [string] $ExpectedTag
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
Push-Location -LiteralPath (Join-Path $PSScriptRoot '..')
try {
    $metadata = cargo metadata --locked --no-deps --format-version 1 | ConvertFrom-Json
    $package = $metadata.packages | Where-Object { $_.name -eq 'xget-proxy' }
    $version = $package.version
    if ($version -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+$') {
        throw "Expected a numeric three-part Cargo version, got '$version'."
    }
    if ($ExpectedTag -and $ExpectedTag -cne "v$version") {
        throw "Tag '$ExpectedTag' does not match Cargo version '$version'."
    }

    $iscc = (Get-Command -Name $Compiler -CommandType Application -ErrorAction Stop |
        Select-Object -First 1).Source
    # Use the same output path as the installer script even if the caller sets CARGO_TARGET_DIR.
    cargo build --locked --release --bins --target-dir target
    $cliVersion = & './target/release/xget-proxy.exe' --version
    if ($cliVersion -cne "xget-proxy $version") {
        throw "Unexpected CLI version '$cliVersion'."
    }

    $output = Join-Path (Get-Location) 'target/release-installer'
    New-Item -ItemType Directory -Path $output -Force | Out-Null
    & $iscc '/Qp' "/DAppVersion=$version" "/O$output" (Join-Path $PSScriptRoot 'xget-proxy.iss')
    $asset = Get-Item -LiteralPath (Join-Path $output "xget-proxy-$version-win-x64-setup.exe")
    $hash = (Get-FileHash -LiteralPath $asset.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $checksumPath = Join-Path $output 'SHA256SUMS.txt'
    [IO.File]::WriteAllText($checksumPath, "$hash  $($asset.Name)`n", [Text.Encoding]::ASCII)
    Write-Host "Created $($asset.FullName)"
} finally {
    Pop-Location
}
