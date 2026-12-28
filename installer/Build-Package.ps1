<#
.SYNOPSIS
  Publishes the app, collector, RuleHelper and CLI into one folder that Install.ps1 installs from.
.DESCRIPTION
  Runs on the build computer; changes nothing on the system. Layout:
    <Output>\App\               WinUI app (self-contained) with RuleHelper\ beside it
    <Output>\Collector\         collector service
    <Output>\Cli\               command-line tool
    <Output>\Install.ps1, Uninstall.ps1, Clear-History.ps1
  With -CertificateThumbprint, the product's own programs and libraries (<Product>*.exe, *.dll) and the three
  scripts are signed with that code-signing certificate from the current user's or the computer's certificate
  store. Other files (the .NET runtime, Windows App SDK) already carry Microsoft's signatures and are left as they are.
  -TimestampServer adds a timestamp, so the signatures stay valid after the certificate expires; it is the only
  step that contacts a server, and only the file hashes are sent to the server named.
  -Setup also writes <Output>.zip and one downloadable program, <Output>-Setup.exe, that carries the package.
#>
param(
    [ValidateSet('x64', 'arm64')] [string] $Platform = 'x64',
    [string] $Output = (Join-Path $PSScriptRoot "..\artifacts\package-$Platform"),
    [string] $CertificateThumbprint,
    [string] $TimestampServer,
    [switch] $Setup
)
$ErrorActionPreference = 'Stop'
$Product = 'NetAuditor'   # must equal NetAuditor.Core.ProductInfo.Name (checked by ArchitectureTests)
$root = Resolve-Path (Join-Path $PSScriptRoot '..')
$rid = "win-$Platform"
$Output = [IO.Path]::GetFullPath($Output)
if ($TimestampServer -and -not $CertificateThumbprint) { throw '-TimestampServer needs -CertificateThumbprint.' }
if ($TimestampServer -and $TimestampServer -notmatch '^https?://') { throw '-TimestampServer must be an http:// or https:// address.' }
$certificate = $null
if ($CertificateThumbprint) {
    # Look the certificate up before building, so a wrong thumbprint fails in seconds, not after the publish.
    $certificate = @(Get-ChildItem -LiteralPath Cert:\CurrentUser\My, Cert:\LocalMachine\My |
        Where-Object { $_.Thumbprint -eq $CertificateThumbprint -and $_.HasPrivateKey -and ($_.EnhancedKeyUsageList | Where-Object ObjectId -eq '1.3.6.1.5.5.7.3.3') }) | Select-Object -First 1
    if (-not $certificate) { throw "No code-signing certificate with a private key and thumbprint $CertificateThumbprint was found in CurrentUser\My or LocalMachine\My." }
}
if (Test-Path -LiteralPath $Output) { throw "The output folder $Output exists. Remove it or choose another; nothing was overwritten." }

function Publish([string] $project, [string] $to, [string[]] $extra) {
    & dotnet publish (Join-Path $root $project) -c Release -r $rid -o $to -p:DebugType=none -p:DebugSymbols=false @extra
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
foreach ($s in 'LICENSE', 'docs\DEPENDENCIES.md') { Copy-Item -LiteralPath (Join-Path $root $s) -Destination $Output }

if ($certificate) {
    $own = @(Get-ChildItem -LiteralPath $Output -Recurse -File | Where-Object {
        ($_.Name -like "$Product*" -and $_.Extension -in '.exe', '.dll') -or ($_.DirectoryName -eq $Output -and $_.Extension -eq '.ps1') })
    $signArgs = @{ Certificate = $certificate; HashAlgorithm = 'SHA256' }
    if ($TimestampServer) { $signArgs.TimestampServer = $TimestampServer }
    foreach ($f in $own) {
        $result = Set-AuthenticodeSignature -LiteralPath $f.FullName @signArgs
        # Valid, or UnknownError when the certificate does not chain to a trusted root (a test certificate): signed either way.
        if (-not $result.SignerCertificate -or $result.SignerCertificate.Thumbprint -ne $certificate.Thumbprint) { throw "Signing $($f.FullName) failed: $($result.StatusMessage)" }
    }
    $bad = @($own | Where-Object { (Get-AuthenticodeSignature -LiteralPath $_.FullName).Status -notin 'Valid', 'UnknownError' })
    if ($bad.Count -gt 0) { throw "These files did not verify after signing: $(($bad | ForEach-Object Name) -join ', ')" }
    Write-Host "Signed $($own.Count) files with $($certificate.Subject)$(if ($TimestampServer) { " (timestamp: $TimestampServer)" } else { ' (no timestamp)' })."
}
if ($Setup) {
    $zip = "$Output.zip"
    $exe = "$Output-Setup.exe"
    foreach ($f in $zip, $exe) { if (Test-Path -LiteralPath $f) { throw "$f exists. Remove it first; nothing was overwritten." } }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    # File by file: CreateFromDirectory in Windows PowerShell writes backslashes into the names.
    $archive = [IO.Compression.ZipFile]::Open($zip, 'Create')
    try {
        foreach ($f in Get-ChildItem -LiteralPath $Output -Recurse -File) {
            [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $f.FullName, $f.FullName.Substring($Output.Length + 1).Replace('\', '/'), 'Optimal')
        }
    } finally { $archive.Dispose() }
    $setupOut = "$Output-setup-build"
    & dotnet publish (Join-Path $root 'src\NetAuditor.Setup') -c Release -o $setupOut "-p:PackageZip=$zip"
    if ($LASTEXITCODE -ne 0) { throw "dotnet publish of the setup program failed ($LASTEXITCODE)." }
    Move-Item -LiteralPath (Join-Path $setupOut "$Product-Setup.exe") -Destination $exe
    if ($certificate) {
        $signArgs = @{ Certificate = $certificate; HashAlgorithm = 'SHA256' }
        if ($TimestampServer) { $signArgs.TimestampServer = $TimestampServer }
        if (-not (Set-AuthenticodeSignature -LiteralPath $exe @signArgs).SignerCertificate) { throw 'Signing the setup program failed.' }
    }
    Write-Host "Setup program written to $exe."
}
Write-Host "Package written to $Output. Install it with: powershell -NoProfile -ExecutionPolicy Bypass -File `"$Output\Install.ps1`" (as administrator)."
