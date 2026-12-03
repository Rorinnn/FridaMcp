#requires -Version 7.3

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

$targetDir = [IO.Path]::GetFullPath(($env:CARGO_TARGET_DIR ?? 'target'), $PSScriptRoot)
$source = Join-Path $targetDir 'x86_64-pc-windows-msvc/release/FridaMcp.exe'
$destination = Join-Path $targetDir 'release/FridaMcp.exe'
$packed = [IO.Path]::ChangeExtension($destination, 'packing.exe')

Push-Location -LiteralPath $PSScriptRoot
try {
    $tools = Join-Path $targetDir 'ReleaseTools'
    $upx = Join-Path $tools 'upx.exe'
    if (-not (Test-Path -LiteralPath $upx -PathType Leaf)) {
        $tag = (curl.exe -fsSLI --max-time 30 -o NUL -w '%{url_effective}' 'https://github.com/upx/upx/releases/latest').Split('/')[-1]
        $name = "upx-$($tag.TrimStart('v'))-win64"
        [IO.Directory]::CreateDirectory($tools) | Out-Null
        $archive = Join-Path $tools "$name.zip"
        curl.exe -fsSL --max-time 120 -o $archive "https://github.com/upx/upx/releases/download/$tag/$name.zip"
        Expand-Archive -LiteralPath $archive -DestinationPath $tools -Force
        Move-Item -LiteralPath (Join-Path $tools "$name/upx.exe") -Destination $upx
        Remove-Item -LiteralPath $archive
    }

    cargo build --release --locked --target-dir $targetDir
    [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($destination)) | Out-Null
    & $upx --best --lzma --no-env --force-overwrite -o $packed $source
    [IO.File]::Move($packed, $destination, $true)
    Write-Host "Published $destination"
}
finally {
    Pop-Location
    if (Test-Path -LiteralPath $packed -PathType Leaf) {
        Remove-Item -LiteralPath $packed
    }
}
