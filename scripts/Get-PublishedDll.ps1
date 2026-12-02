[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Directory, [string]$Repository=$env:GITHUB_REPOSITORY)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if ($Repository -cnotmatch '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$') { throw 'Invalid repository.' }
$text = & gh api "repos/$Repository/releases?per_page=100" --paginate --slurp
if ($LASTEXITCODE -ne 0) { throw 'Published release unavailable.' }
$pages = ($text -join "`n") | ConvertFrom-Json
$published = @(foreach ($page in $pages) { foreach ($item in $page) { if (-not $item.draft) { $item } } })
$release = $published | Sort-Object { [DateTimeOffset]$_.published_at } -Descending | Select-Object -First 1
if (-not $release) { throw 'Published release unavailable.' }
$tag = $release.tag_name
if ($tag -cnotmatch '^v[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9][A-Za-z0-9.-]*)?$') { throw 'Expected a published versioned release.' }
$name = "ProcessLasso-NoNag-$tag.zip"
$assets = @($release.assets | Where-Object { $_.name -ceq $name })
if ($assets.Count -ne 1) { throw 'Published DLL package unavailable or ambiguous.' }
$digest = $assets[0].PSObject.Properties['digest']
if (-not $digest -or $digest.Value -cnotmatch '^sha256:([a-f0-9]{64})$') { throw 'Published package SHA-256 digest unavailable or invalid.' }
$expected = $Matches[1]
$null = [IO.Directory]::CreateDirectory($Directory)
& gh release download $tag --repo $Repository --pattern $name --dir $Directory
if ($LASTEXITCODE -ne 0) { throw 'Published DLL package download failed.' }
$archive = Join-Path $Directory $name
if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expected) { throw 'Published package checksum mismatch.' }
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [IO.Compression.ZipFile]::OpenRead($archive)
try {
    $manifestEntry = $zip.GetEntry('ProcessLasso-NoNag/bin/manifest.json')
    $dllEntry = $zip.GetEntry('ProcessLasso-NoNag/bin/version.dll')
    if (-not $manifestEntry -or -not $dllEntry -or $manifestEntry.Length -gt 4096 -or $dllEntry.Length -gt 10485760) { throw 'Published release does not contain the expected DLL payload.' }
    $reader = [IO.StreamReader]::new($manifestEntry.Open())
    try { $manifest = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
    if ($manifest.Schema -ne 1 -or $manifest.Build -cne $tag -or $manifest.Sha256 -cnotmatch '^[a-f0-9]{64}$') { throw 'Invalid published DLL manifest.' }
    $dll = Join-Path $Directory 'version.dll'
    $inputStream = $dllEntry.Open()
    $outputStream = [IO.File]::Open($dll,[IO.FileMode]::CreateNew)
    try { $inputStream.CopyTo($outputStream) } finally { $inputStream.Dispose(); $outputStream.Dispose() }
    if ((Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant() -cne $manifest.Sha256) { throw 'Published DLL checksum mismatch.' }
    [pscustomobject]@{ Path=$dll; Hash=$manifest.Sha256; Release=$tag }
} finally { $zip.Dispose() }
