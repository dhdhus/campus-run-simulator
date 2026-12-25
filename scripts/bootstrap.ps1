<#
Campus Run Simulator - assemble the local Windows runtime from official packages.

The repository does not contain or redistribute third-party binaries.  This
script downloads the pinned official archives, verifies their SHA-256 hashes,
stages a runtime, self-tests it, and only then swaps it into app\runtime.

Usage:
  powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\bootstrap.ps1
  powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\bootstrap.ps1 -Offline -CacheDir D:\runtime-cache
  powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\bootstrap.ps1 -CheckOnly
#>
[CmdletBinding()]
param(
    [string]$CacheDir = (Join-Path $env:LOCALAPPDATA 'CampusRunDeploy\cache'),
    [switch]$Offline,
    [switch]$Force,
    [switch]$CheckOnly
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$RepoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$AppDir = Join-Path $RepoRoot 'app'
$Runtime = Join-Path $AppDir 'runtime'
$CacheDir = [IO.Path]::GetFullPath($CacheDir)
$script:Stage = $null

# Pinned official artifacts. Keep these values in sync with
# docs\THIRD_PARTY_NOTICES.md and the checks verified by the repository tests.
$Artifacts = @(
    @{ Name = 'node-v24.22.1-win-x64.zip'; Url = 'https://nodejs.org/dist/v24.22.1/node-v24.22.1-win-x64.zip'; Sha256 = 'd2046d28c2c3dcd211ac5145c0bf30e2047ef9dfb306693c8c6e2eccd8b95fa5'; Size = [int64]37748064 },
    @{ Name = 'python-3.12.10-embed-amd64.zip'; Url = 'https://www.python.org/ftp/python/3.12.10/python-3.12.10-embed-amd64.zip'; Sha256 = '4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3'; Size = [int64]11133606 },
    @{ Name = 'frida-16.7.19-cp37-abi3-win_amd64.whl'; Url = 'https://files.pythonhosted.org/packages/71/6d/aaa8ed547ffe79328e6f35dd1012a938b9b37e7be9985a84cf17518b1c32/frida-16.7.19-cp37-abi3-win_amd64.whl'; Sha256 = '9b2e2c7754b97035784a879723ae2f42f1f63c0fed51924c40c021252ec9ac75'; Size = [int64]33813390 },
    @{ Name = 'platform-tools_r37.0.3-win.zip'; Url = 'https://dl.google.com/android/repository/platform-tools_r37.0.3-win.zip'; Sha256 = '89d108360a3bf2924d3bea837239edaccc22fd6ff5befd3787c4348a9fe4f09d'; Size = [int64]8188601 },
    @{ Name = 'frida-server-16.7.19-android-x86_64.xz'; Url = 'https://github.com/frida/frida/releases/download/16.7.19/frida-server-16.7.19-android-x86_64.xz'; Sha256 = '4bc938db27cbe1fec859e28f6bd34d269995a719de2f10e97e28c1bdcd9416c7'; Size = [int64]32815140 }
)

# SHA-256 of the installed payloads used by the launcher and Frida scripts.
$ExpectedFiles = [ordered]@{
    'node\node.exe'                                         = 'd702daa815eabbff763c7d3808e235cf031cf2ca70211b56847bc72f51e240e5'
    'node\LICENSE'                                          = 'ed34dd8e3f0a78dbaf00d0444ce8e285b015b765379c2e17880455f70370f8e9'
    'python\python.exe'                                     = '4d6f5f81a4bca11191c4c7c6b43632694d0a4ce74e068619d8fdc161d469859a'
    'python\python312.dll'                                  = '9a0e3435aaa680d868150f87ab3e388ad2eebc22f87e036155c7b4eda8cd2120'
    'python\python312.zip'                                  = 'fb131c0ef7e35cc5250a74c8cd18744bf4115fb8163710711f3758d7df3d1f88'
    'python\Lib\site-packages\frida\_frida.pyd'             = 'd3052a1fa895684ef82810888233136edf4b203da17c0808f803df19df5caf1e'
    'adb.exe'                                               = 'bae5ce98846b19caa74a34900850caa8b21d01976932b2ad83baeb5de5651aee'
    'AdbWinApi.dll'                                         = 'ed20abfb8b423029a2278d3947c1a1235774afd1b0e0e08405591e6f1d237a49'
    'AdbWinUsbApi.dll'                                      = 'ac658211ac7991ce581f4f2efff86358abdca8eb1bc0f38d7686cbf4215f7c1f'
    'frida\frida-server'                                    = 'd27e9eba721e623e6b39186f98cf9f03f77be5ac0e3870edb158db62e24318eb'
}

function Write-Step([string]$Message) {
    Write-Host ('[bootstrap] ' + $Message)
}

function Get-Sha256([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Assert-Artifact($Item, [string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    if ((Get-Item -LiteralPath $Path).Length -ne $Item.Size) { return $false }
    return ((Get-Sha256 $Path) -eq $Item.Sha256)
}

function Get-VerifiedArtifact($Item) {
    $dest = Join-Path $CacheDir $Item.Name
    if (Test-Path -LiteralPath $dest) {
        if (Assert-Artifact $Item $dest) {
            Write-Step ('cache OK: ' + $Item.Name)
            return $dest
        }
        Write-Step ('cache entry has the wrong size or SHA-256; discarding ' + $Item.Name)
        Remove-Item -LiteralPath $dest -Force
    }
    if ($Offline) {
        throw ('Offline cache is missing or invalid: ' + $dest + '. Supply the pinned archive in -CacheDir or drop -Offline.')
    }
    $curl = Join-Path $env:SystemRoot 'System32\curl.exe'
    if (-not (Test-Path -LiteralPath $curl -PathType Leaf)) {
        $found = Get-Command curl.exe -ErrorAction SilentlyContinue
        if ($found) { $curl = $found.Source } else { throw 'curl.exe was not found (expected in System32 on Windows 10/11).' }
    }
    New-Item -ItemType Directory -Force -Path $CacheDir | Out-Null
    $part = $dest + '.part'
    if (Test-Path -LiteralPath $part) {
        if ((Get-Item -LiteralPath $part).Length -eq $Item.Size) {
            if ((Get-Sha256 $part) -eq $Item.Sha256) {
                Move-Item -LiteralPath $part -Destination $dest -Force
                Write-Step ('cache OK (completed previous partial download): ' + $Item.Name)
                return $dest
            }
        }
    }
    $ok = $false
    for ($attempt = 1; $attempt -le 5; $attempt++) {
        Write-Step ('download ' + $Item.Name + ' (attempt ' + $attempt + '/5)')
        & $curl '--fail' '--location' '--silent' '--show-error' '--connect-timeout' '20' '--max-time' '1800' '--speed-time' '90' '--speed-limit' '256' '--continue-at' '-' '--output' $part '--url' $Item.Url
        $rc = $LASTEXITCODE
        if ($rc -eq 0) { $ok = $true; break }
        Write-Step ('curl exit code ' + $rc + '; keeping partial file for resume')
        Start-Sleep -Seconds ([Math]::Min(8, 2 * $attempt))
    }
    if (-not $ok) { throw ('Download failed for ' + $Item.Url + '. Existing good cache files are kept; a partial file may remain as ' + $part) }
    if (-not (Test-Path -LiteralPath $part -PathType Leaf)) { throw ('Download reported success but produced no file: ' + $part) }
    if ((Get-Item -LiteralPath $part).Length -ne $Item.Size) {
        throw ('Size mismatch for ' + $Item.Name + ': expected ' + $Item.Size + ', got ' + (Get-Item -LiteralPath $part).Length + '. Refusing to install.')
    }
    $actual = Get-Sha256 $part
    if ($actual -ne $Item.Sha256) {
        throw ('SHA-256 mismatch for ' + $Item.Name + ': expected ' + $Item.Sha256 + ', got ' + $actual + '. Refusing to install.')
    }
    Move-Item -LiteralPath $part -Destination $dest -Force
    Write-Step ('verified and cached: ' + $Item.Name + ' (' + $Item.Size + ' bytes)')
    return $dest
}

function Assert-Runtime([string]$Dir) {
    $manifest = Join-Path $Dir 'runtime-manifest.json'
    $pth = Join-Path $Dir 'python\python312._pth'
    if (-not (Test-Path -LiteralPath $manifest -PathType Leaf)) { throw ('Runtime manifest missing under ' + $Dir) }
    if (-not (Test-Path -LiteralPath $pth -PathType Leaf)) { throw ('Runtime Python _pth file missing under ' + $Dir) }
    $bad = @()
    foreach ($rel in $ExpectedFiles.Keys) {
        $file = Join-Path $Dir $rel
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
            $bad += ('missing ' + $rel)
        } elseif ((Get-Sha256 $file) -ne $ExpectedFiles[$rel]) {
            $bad += ('hash mismatch ' + $rel)
        }
    }
    if ($bad.Count -gt 0) { throw ('Runtime payload check failed: ' + ($bad -join '; ')) }

    $nodeExe = Join-Path $Dir 'node\node.exe'
    $nodeVersion = (& $nodeExe '--version' 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $nodeVersion -ne 'v24.22.1') {
        throw ('Node self-test failed (exit ' + $LASTEXITCODE + '): ' + $nodeVersion)
    }

    $pyExe = Join-Path $Dir 'python\python.exe'
    $code = "import sys, frida; sys.path.insert(0, sys.argv[1]); import vdump; print('python=' + sys.version.split()[0] + ' frida=' + getattr(frida, '__version__', 'ok'))"
    $pyText = (& $pyExe '-c' $code (Join-Path $AppDir 'lib') 2>&1 | Out-String).Trim()
    $pyRc = $LASTEXITCODE
    if ($pyRc -ne 0 -or $pyText -notmatch 'python=3\.12\.10 frida=16\.7\.19') {
        throw ('Python/Frida self-test failed (exit ' + $pyRc + '): ' + $pyText)
    }
    Write-Step ('runtime check OK: Node ' + $nodeVersion + ', ' + $pyText)
}

function New-StagedRuntime {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $stamp = [DateTime]::Now.ToString('yyyyMMdd-HHmmss') + '-' + $PID
    $stage = Join-Path $AppDir ('.runtime-staging-' + $stamp)
    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    $script:Stage = $stage
    $tmp = Join-Path $stage '_extract'
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null

    $paths = @{}
    foreach ($item in $Artifacts) { $paths[$item.Name] = Get-VerifiedArtifact $item }

    Write-Step 'extract Node.js'
    $nodeTmp = Join-Path $tmp 'node'
    [IO.Compression.ZipFile]::ExtractToDirectory($paths['node-v24.22.1-win-x64.zip'], $nodeTmp)
    $nodeSrc = Join-Path $nodeTmp 'node-v24.22.1-win-x64'
    New-Item -ItemType Directory -Force -Path (Join-Path $stage 'node') | Out-Null
    Copy-Item -LiteralPath (Join-Path $nodeSrc 'node.exe') -Destination (Join-Path $stage 'node\node.exe')
    Copy-Item -LiteralPath (Join-Path $nodeSrc 'LICENSE') -Destination (Join-Path $stage 'node\LICENSE')

    Write-Step 'extract embeddable CPython and Frida wheel'
    $pyDir = Join-Path $stage 'python'
    [IO.Compression.ZipFile]::ExtractToDirectory($paths['python-3.12.10-embed-amd64.zip'], $pyDir)
    $site = Join-Path $pyDir 'Lib\site-packages'
    New-Item -ItemType Directory -Force -Path $site | Out-Null
    [IO.Compression.ZipFile]::ExtractToDirectory($paths['frida-16.7.19-cp37-abi3-win_amd64.whl'], $site)
    [IO.File]::WriteAllText((Join-Path $pyDir 'python312._pth'), "python312.zip`r`nLib\site-packages`r`n.`r`n", [Text.Encoding]::ASCII)

    Write-Step 'extract Android Platform-Tools (adb only)'
    $ptTmp = Join-Path $tmp 'platform-tools'
    [IO.Compression.ZipFile]::ExtractToDirectory($paths['platform-tools_r37.0.3-win.zip'], $ptTmp)
    $pt = Join-Path $ptTmp 'platform-tools'
    foreach ($name in @('adb.exe', 'AdbWinApi.dll', 'AdbWinUsbApi.dll')) {
        Copy-Item -LiteralPath (Join-Path $pt $name) -Destination (Join-Path $stage $name)
    }
    New-Item -ItemType Directory -Force -Path (Join-Path $stage 'licenses') | Out-Null
    Copy-Item -LiteralPath (Join-Path $pt 'NOTICE.txt') -Destination (Join-Path $stage 'licenses\Android-Platform-Tools-NOTICE.txt')
    Copy-Item -LiteralPath (Join-Path $pt 'source.properties') -Destination (Join-Path $stage 'licenses\Android-Platform-Tools-source.properties')

    Write-Step 'decompress frida-server (.xz) with the staged Python'
    New-Item -ItemType Directory -Force -Path (Join-Path $stage 'frida') | Out-Null
    $fridaOut = Join-Path $stage 'frida\frida-server'
    & (Join-Path $pyDir 'python.exe') (Join-Path $PSScriptRoot 'runtime_lzma.py') $paths['frida-server-16.7.19-android-x86_64.xz'] $fridaOut
    if ($LASTEXITCODE -ne 0) { throw ('frida-server decompression failed with exit code ' + $LASTEXITCODE) }
    Copy-Item -LiteralPath (Join-Path $site 'frida-16.7.19.dist-info\licenses\COPYING') -Destination (Join-Path $stage 'licenses\Frida-COPYING.txt')

    $manifest = [ordered]@{
        generatedAt = [DateTime]::UtcNow.ToString('o')
        versions = [ordered]@{ node = '24.22.1'; python = '3.12.10'; frida = '16.7.19'; platformTools = '37.0.3' }
        artifacts = @($Artifacts | ForEach-Object {
            [ordered]@{ name = $_.Name; url = $_.Url; sha256 = $_.Sha256; bytes = $_.Size }
        })
    }
    $json = ($manifest | ConvertTo-Json -Depth 6) + "`n"
    [IO.File]::WriteAllText((Join-Path $stage 'runtime-manifest.json'), $json, (New-Object System.Text.UTF8Encoding -ArgumentList $false))

    Remove-Item -LiteralPath $tmp -Recurse -Force
    Assert-Runtime $stage
    return $stage
}

try {
    if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'runtime_lzma.py') -PathType Leaf)) {
        throw 'scripts\runtime_lzma.py is missing next to bootstrap.ps1.'
    }
    if ($CheckOnly) {
        Assert-Runtime $Runtime
        Write-Step ('runtime installed at ' + $Runtime)
        exit 0
    }
    if ((Test-Path -LiteralPath $Runtime -PathType Container) -and -not $Force) {
        try {
            Assert-Runtime $Runtime
            Write-Step ('already installed and verified: ' + $Runtime + ' (use -Force to rebuild)')
            exit 0
        } catch {
            Write-Step ('existing runtime is incomplete or differs from the pinned build; rebuilding')
        }
    }

    $script:Stage = New-StagedRuntime
    $backup = Join-Path $AppDir '.runtime-backup'
    $hadOld = Test-Path -LiteralPath $Runtime -PathType Container
    if ($hadOld) {
        if (Test-Path -LiteralPath $backup -PathType Container) {
            Remove-Item -LiteralPath $backup -Recurse -Force
        }
        Move-Item -LiteralPath $Runtime -Destination $backup
    }
    try {
        Move-Item -LiteralPath $script:Stage -Destination $Runtime
        $script:Stage = $null
    } catch {
        if ($hadOld -and (Test-Path -LiteralPath $backup -PathType Container) -and -not (Test-Path -LiteralPath $Runtime)) {
            Move-Item -LiteralPath $backup -Destination $Runtime
        }
        throw ('Could not move the staged runtime into app\runtime. Stop running Campus services and retry. ' + $_.Exception.Message)
    }
    Write-Step ('installed: ' + $Runtime)
    if ($hadOld) { Write-Step ('previous runtime kept at ' + $backup) }
    Write-Step 'next: run the environment check in AGENT_DEPLOY.md (MuMu Player 12 is a separate prerequisite).'
    exit 0
} catch {
    Write-Host ('[bootstrap] ERROR: ' + $_.Exception.Message) -ForegroundColor Red
    if ($script:Stage -and (Test-Path -LiteralPath $script:Stage -PathType Container)) {
        Remove-Item -LiteralPath $script:Stage -Recurse -Force -ErrorAction SilentlyContinue
    }
    exit 1
}
