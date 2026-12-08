<#
.SYNOPSIS
  Builds the Velopack installer, portable zip and update packages for Phrasia.

.DESCRIPTION
  1. Publishes a self-contained win-x64 build (folder, not single-file - Velopack makes delta updates from it).
  2. Downloads the previous release from GitHub so vpk can build a small delta package.
  3. Runs "vpk pack": Releases\Phrasia-win-Setup.exe, Phrasia-win-Portable.zip, Phrasia-<ver>-full.nupkg,
     delta, releases.win.json (both Setup and Portable copies update themselves from these).
  4. With -Upload: publishes the GitHub release v<ver> right away (needs a token in $env:GITHUB_TOKEN) - installed copies
     are offered the update immediately. The release text = the generated release notes + SHA-256 checksums.

  -Channel nightly (used by .github/workflows/nightly.yml): packs into the Velopack channel "nightly"
  (releases.nightly.json, Phrasia-nightly-Setup.exe ...), the delta is made from the previous nightly, and -Upload
  publishes a GitHub PRE-release right away (no draft). Installed copies see it only with Settings ›
  Updates & logs › Update channel = Nightly.

.EXAMPLE
  ./tools/release.ps1
  ./tools/release.ps1 -Upload
  ./tools/release.ps1 -Channel nightly          # version computed, e.g. 1.24.2-nightly.20261208.1432
  ./tools/release.ps1 -Channel nightly -Version 1.24.2-nightly.20261208.15 -ReleaseNotes notes.md -Upload
#>
param(
    [switch]$Upload,
    [string]$RepoUrl = "https://github.com/LUKICSLA/Phrasia",
    [ValidateSet("stable", "nightly")]
    [string]$Channel = "stable",
    # overrides <Version> from the .csproj (nightly builds)
    [string]$Version,
    # markdown file shown as the release notes and in the app's "What's new" window (default: generated from the commits since the previous stable tag)
    [string]$ReleaseNotes,
    # commit the new tag points at (defaults to the repository's default branch on GitHub)
    [string]$TargetCommitish
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot

# Changelog for the update package when no -ReleaseNotes file is given: commit subjects since the previous stable tag vX.Y.Z.
# Velopack packs it into the update; the app shows it in the "What's new" window after updating.
function New-ReleaseNotes([string]$AppName, [string]$Version, [string]$Path) {
    $prev = git tag --list "v*" --sort=-v:refname |
        Where-Object { $_ -match '^v\d+\.\d+\.\d+$' -and $_ -ne "v$Version" } | Select-Object -First 1
    $range = if ($prev) { "$prev..HEAD" } else { "HEAD" }
    $log = @(git log $range --no-merges --pretty="format:- %s (%h)" |
        Where-Object { $_ -and $_ -notmatch '^- (bump|set|update) version\b' })
    if (-not $prev) { $log = @($log | Select-Object -First 30) }
    if ($log.Count -eq 0) { $log = @("- Maintenance release") }
    $intro = if ($prev) { "Changes since $prev`:" } else { "Latest changes:" }
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Path) | Out-Null
    @("## $AppName $Version", "", $intro, "", ($log -join "`n")) | Set-Content $Path -Encoding utf8
    Write-Host "Release notes ($Path):" -ForegroundColor Cyan
    Get-Content $Path | Write-Host
}
Set-Location $root

[xml]$proj = Get-Content "Phrasia.Wpf.csproj"
# PowerShell variables are case-insensitive: $version IS the -Version parameter, so never overwrite it
# with the .csproj value before it has been read (that silently dropped the nightly version from the workflow)
$projVersion = ($proj.Project.PropertyGroup | Where-Object { $_.Version } | Select-Object -First 1).Version
if (-not $projVersion) { throw "Version not found in Phrasia.Wpf.csproj" }
$explicitVersion = -not [string]::IsNullOrWhiteSpace($Version)
if ($explicitVersion) {
    $Version = $Version.Trim()
    if ($Version -notmatch '^\d+\.\d+\.\d+(-[0-9A-Za-z][0-9A-Za-z.-]*)?$') { throw "Invalid -Version '$Version'" }
} else {
    $Version = $projVersion
}
$nightly = $Channel -eq "nightly"
if ($nightly -and -not $explicitVersion) {
    # no -Version (local run): next patch after the newest of the .csproj version and the stable tags vX.Y.Z,
    # same rule as nightly.yml; the time of day stands in for the workflow's run number
    $versions = @([version]$projVersion)
    foreach ($t in git tag --list "v*") { if ($t -match '^v(\d+\.\d+\.\d+)$') { $versions += [version]$Matches[1] } }
    $base = $versions | Sort-Object -Descending | Select-Object -First 1
    $now = (Get-Date).ToUniversalTime()
    $version = "$($base.Major).$($base.Minor).$($base.Build + 1)-nightly.$($now.ToString('yyyyMMdd')).$([int]$now.ToString('HHmm'))"
}
if ($nightly -and -not $version.Contains("-")) { throw "A nightly version needs a pre-release suffix, e.g. 1.24.2-nightly.20261208.1" }
Write-Host "Phrasia $version ($Channel)" -ForegroundColor Cyan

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
    -p:PublishSingleFile=false -p:DebugType=none -p:DebugSymbols=false "-p:Version=$version" -o $publishDir
if ($LASTEXITCODE) { throw "dotnet publish failed" }

# previous release -> delta package (no release yet / offline is fine: only a full package is made)
$ErrorActionPreference = "Continue" # vpk logs to stderr; Windows PowerShell would treat that as fatal
$tokenArgs = if ($env:GITHUB_TOKEN) { @("--token", $env:GITHUB_TOKEN) } else { @() } # avoids API rate limits in CI
# stable: the default channel ("win"), published releases only; nightly: the previous nightly pre-release
$channelArgs = if ($nightly) { @("--channel", "nightly") } else { @() }
$preArgs = if ($nightly) { @("--pre") } else { @() }
dotnet vpk download github --repoUrl $RepoUrl -o $releasesDir @tokenArgs @channelArgs @preArgs
$downloadFailed = $LASTEXITCODE
$ErrorActionPreference = "Stop"
if ($downloadFailed) { Write-Warning "Previous release not downloaded - building a full package only." }

if (-not $ReleaseNotes) {
    $ReleaseNotes = Join-Path $root "artifacts\release-notes.md"
    New-ReleaseNotes -AppName "Phrasia" -Version $version -Path $ReleaseNotes
}
$notesArgs = @("--releaseNotes", (Resolve-Path $ReleaseNotes).Path)
dotnet vpk pack --packId Phrasia --packVersion $version --packDir $publishDir --mainExe Phrasia.exe `
    --packTitle Phrasia --packAuthors "Lukas Maar" --icon "Assets\phrasia.ico" -o $releasesDir @channelArgs @notesArgs
if ($LASTEXITCODE) { throw "vpk pack failed" }

Write-Host "`nSHA-256:" -ForegroundColor Cyan
$checksums = @(Get-ChildItem $releasesDir -File | Where-Object { $_.Name -match "Setup\.exe$|Portable\.zip$" } |
    ForEach-Object { "{0}  {1}" -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.Name })
$checksums | Write-Host

if ($Upload) {
    $commitArgs = if ($TargetCommitish) { @("--targetCommitish", $TargetCommitish) } else { @() }
    if ($nightly) {
        # published at once as a pre-release: stable copies ignore it, nightly copies pick it up
        dotnet vpk upload github --repoUrl $RepoUrl --token $env:GITHUB_TOKEN -o $releasesDir @channelArgs `
            --tag "v$version" --releaseName "Phrasia $version (nightly)" --publish --pre @commitArgs
        if ($LASTEXITCODE) { throw "vpk upload failed" }
        Write-Host "Nightly pre-release v$version published." -ForegroundColor Green
    }
    else {
        # published at once (no draft): installed stable copies are offered it right away
        dotnet vpk upload github --repoUrl $RepoUrl --token $env:GITHUB_TOKEN -o $releasesDir `
            --tag "v$version" --releaseName "Phrasia $version" --publish @commitArgs
        if ($LASTEXITCODE) { throw "vpk upload failed" }
        # release page text: the generated notes (the same ones the app shows as "What's new") + SHA-256 checksums
        try {
            $body = (Get-Content $ReleaseNotes -Raw).Trim() + "`n`n### SHA-256`n`n" + '```text' + "`n" + ($checksums -join "`n") + "`n" + '```'
            $release = Invoke-RestMethod "$api/releases/tags/v$version" -Headers $headers
            $json = @{ body = $body } | ConvertTo-Json
            Invoke-RestMethod "$api/releases/$($release.id)" -Method Patch -Headers $headers `
                -ContentType "application/json; charset=utf-8" -Body ([System.Text.Encoding]::UTF8.GetBytes($json)) | Out-Null
        }
        catch { Write-Warning "Release published, but its text was not updated: $($_.Exception.Message)" }
        Write-Host "Release v$version published." -ForegroundColor Green
    }
}
