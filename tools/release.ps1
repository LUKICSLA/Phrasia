<#
.SYNOPSIS
  Builds the Velopack installer, portable zip and update packages for Phrasia.

.DESCRIPTION
  1. Publishes a self-contained win-x64 build (folder, not single-file - Velopack makes delta updates from it).
  2. Downloads the previous release from GitHub so vpk can build a small delta package.
  3. Runs "vpk pack": Releases\Phrasia-win-Setup.exe, Phrasia-win-Portable.zip, Phrasia-<ver>-full.nupkg,
     delta, releases.win.json (both Setup and Portable copies update themselves from these).
  4. With -Upload: uploads everything to a DRAFT GitHub release v<ver> (needs a token in $env:GITHUB_TOKEN).
     Review the draft, add notes and the SHA-256 checksums, then publish it on GitHub.

.EXAMPLE
  ./tools/release.ps1
  ./tools/release.ps1 -Upload
#>
param(
    [switch]$Upload,
    [string]$RepoUrl = "https://github.com/LUKICSLA/Phrasia"
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

[xml]$proj = Get-Content "Phrasia.Wpf.csproj"
$version = ($proj.Project.PropertyGroup | Where-Object { $_.Version } | Select-Object -First 1).Version
if (-not $version) { throw "Version not found in Phrasia.Wpf.csproj" }
Write-Host "Phrasia $version" -ForegroundColor Cyan

if ($Upload) {
    # fail before building: vpk cannot upload into an existing release (e.g. an older non-Velopack one)
    if (-not $env:GITHUB_TOKEN) { throw "Set `$env:GITHUB_TOKEN to upload." }
    $api = $RepoUrl -replace "^https://github\.com/", "https://api.github.com/repos/"
    $headers = @{ Authorization = "Bearer $env:GITHUB_TOKEN"; Accept = "application/vnd.github+json"; "User-Agent" = "phrasia-release" }
    $exists = $true
    try { Invoke-RestMethod "$api/releases/tags/v$version" -Headers $headers | Out-Null }
    catch {
        if ($_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq 404) { $exists = $false } else { throw }
    }
    if ($exists) {
        throw "Release v$version already exists on GitHub. Increase <Version> in Phrasia.Wpf.csproj (and the tag) and try again."
    }
}

$publishDir = Join-Path $root "artifacts\velopack-publish"
$releasesDir = Join-Path $root "Releases"

dotnet tool restore
if ($LASTEXITCODE) { throw "dotnet tool restore failed" }

if (Test-Path $publishDir) { Remove-Item $publishDir -Recurse -Force }
# start clean: leftovers of this version would make vpk refuse to pack; the previous release is re-downloaded below
if (Test-Path $releasesDir) { Remove-Item $releasesDir -Recurse -Force }
dotnet publish Phrasia.Wpf.csproj -c Release -r win-x64 --self-contained true `
    -p:PublishSingleFile=false -p:DebugType=none -p:DebugSymbols=false -o $publishDir
if ($LASTEXITCODE) { throw "dotnet publish failed" }

# previous release -> delta package (no release yet / offline is fine: only a full package is made)
$ErrorActionPreference = "Continue" # vpk logs to stderr; Windows PowerShell would treat that as fatal
$tokenArgs = if ($env:GITHUB_TOKEN) { @("--token", $env:GITHUB_TOKEN) } else { @() } # avoids API rate limits in CI
dotnet vpk download github --repoUrl $RepoUrl -o $releasesDir @tokenArgs
$downloadFailed = $LASTEXITCODE
$ErrorActionPreference = "Stop"
if ($downloadFailed) { Write-Warning "Previous release not downloaded - building a full package only." }

dotnet vpk pack --packId Phrasia --packVersion $version --packDir $publishDir --mainExe Phrasia.exe `
    --packTitle Phrasia --packAuthors "Lukas Maar" --icon "Assets\phrasia.ico" -o $releasesDir
if ($LASTEXITCODE) { throw "vpk pack failed" }

Write-Host "`nSHA-256:" -ForegroundColor Cyan
Get-ChildItem $releasesDir -File | Where-Object { $_.Name -match "Setup\.exe$|Portable\.zip$" } |
    ForEach-Object { "{0}  {1}" -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.Name }

if ($Upload) {
    dotnet vpk upload github --repoUrl $RepoUrl --token $env:GITHUB_TOKEN -o $releasesDir `
        --tag "v$version" --releaseName "Phrasia $version"
    if ($LASTEXITCODE) { throw "vpk upload failed" }
    Write-Host "Draft release v$version created - add notes and the SHA-256 checksums, then publish it." -ForegroundColor Green
}
