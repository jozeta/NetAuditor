<#
.SYNOPSIS
  Publishes the app, collector, RuleHelper and CLI into one folder that Install.ps1 installs from.
.DESCRIPTION
  Runs on the build computer; changes nothing on the system. Layout:
    <Output>\App\               WinUI app (self-contained) with RuleHelper\ beside it
    <Output>\Collector\         collector service
    <Output>\Cli\               command-line tool
    <Output>\Install.ps1, Uninstall.ps1, Clear-History.ps1
#>
param(
    [ValidateSet('x64', 'arm64')] [string] $Platform = 'x64',
    [string] $Output = (Join-Path $PSScriptRoot "..\artifacts\package-$Platform")
)
$ErrorActionPreference = 'Stop'
$Product = 'NetAuditor'   # must equal NetAuditor.Core.ProductInfo.Name (checked by ArchitectureTests)
$root = Resolve-Path (Join-Path $PSScriptRoot '..')
$rid = "win-$Platform"
$Output = [IO.Path]::GetFullPath($Output)
if (Test-Path -LiteralPath $Output) { throw "The output folder $Output exists. Remove it or choose another; nothing was overwritten." }

function Publish([string] $project, [string] $to, [string[]] $extra) {
    & dotnet publish (Join-Path $root $project) -c Release -r $rid -o $to @extra
    if ($LASTEXITCODE -ne 0) { throw "dotnet publish $project failed ($LASTEXITCODE)." }
}

Publish 'src\NetAuditor.App' (Join-Path $Output 'App') @("-p:Platform=$Platform")
# dotnet publish of an unpackaged WinUI app leaves out the resource index (.pri) and the compiled XAML (.xbf),
# without which the window cannot load. The build that publish ran produced them: copy them across.
$appBuild = Get-ChildItem -Directory (Join-Path $root "src\NetAuditor.App\bin\$Platform\Release") | ForEach-Object { Join-Path $_.FullName $rid } | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $appBuild) { throw "The app's build output for $rid was not found." }
Get-ChildItem -LiteralPath $appBuild -Recurse -File -Include *.pri, *.xbf | ForEach-Object {
    $relative = $_.FullName.Substring($appBuild.Length + 1)
    $dest = Join-Path (Join-Path $Output 'App') $relative
    New-Item -ItemType Directory -Path (Split-Path $dest) -Force | Out-Null
    if (-not (Test-Path -LiteralPath $dest)) { Copy-Item -LiteralPath $_.FullName -Destination $dest }
}
foreach ($required in "$Product.pri", 'MainWindow.xbf', 'App.xbf') {
    if (-not (Test-Path -LiteralPath (Join-Path $Output "App\$required"))) { throw "The published app is missing $required." }
}

Publish 'src\NetAuditor.RuleHelper' (Join-Path $Output 'App\RuleHelper') @('--self-contained', 'true')
Publish 'src\NetAuditor.Collector' (Join-Path $Output 'Collector') @('--self-contained', 'true')
Publish 'src\NetAuditor.Cli' (Join-Path $Output 'Cli') @('--self-contained', 'true')
foreach ($s in 'Install.ps1', 'Uninstall.ps1', 'Clear-History.ps1') { Copy-Item -LiteralPath (Join-Path $PSScriptRoot $s) -Destination $Output }
Write-Host "Package written to $Output. Install it with: powershell -NoProfile -ExecutionPolicy Bypass -File `"$Output\Install.ps1`" (as administrator)."
