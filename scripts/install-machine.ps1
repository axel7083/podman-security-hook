<#
.SYNOPSIS
Install podman-security-hook inside podman machines, from a Windows host.

.DESCRIPTION
Podman hooks run where podman runs containers: inside the machine's Linux VM (WSL or
Hyper-V). This script gets the Linux binary matching each VM's architecture, copies it in
through "podman machine ssh", and runs "podman-security-hook install" there for the
machine's mode (rootless as the machine user, rootful with sudo).

.EXAMPLE
.\install-machine.ps1
.\install-machine.ps1 -All -Mode both
.\install-machine.ps1 my-machine -Binary .\dist\podman-security-hook_linux_amd64_v1\podman-security-hook
.\install-machine.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    # Machines to install into (default: the default machine).
    [Parameter(Position = 0, ValueFromRemainingArguments = $true)]
    [string[]] $Machine,
    # Every running machine.
    [switch] $All,
    # auto follows the machine's rootful setting.
    [ValidateSet('auto', 'rootless', 'rootful', 'both')]
    [string] $Mode = 'auto',
    # Release tag, e.g. v0.1.0.
    [string] $Version = 'latest',
    # Local Linux binary to use instead of downloading (must match the VM architecture).
    [string] $Binary,
    # Don't wait for the scanner image and vulnerability DB (a timer loads them).
    [switch] $SkipDb,
    # Remove the hook instead.
    [switch] $Uninstall
)

$ErrorActionPreference = 'Stop'
$Repo = if ($env:PODMAN_SECURITY_HOOK_REPO) { $env:PODMAN_SECURITY_HOOK_REPO } else { 'axel7083/podman-security-hook' }
$Name = 'podman-security-hook'

function Log([string] $msg) { Write-Host "==> $msg" }

# Run a command in the machine; fail on a non-zero exit code.
function Invoke-Machine([string] $m, [string] $cmd, $stdin = $null) {
    if ($null -ne $stdin) { $out = $stdin | & podman machine ssh $m $cmd } else { $out = & podman machine ssh $m $cmd }
    if ($LASTEXITCODE -ne 0) { throw "podman machine ssh $m '$cmd' failed (exit $LASTEXITCODE)" }
    return $out
}

if (-not (Get-Command podman -ErrorAction SilentlyContinue)) { throw 'podman not found' }
if ($Binary -and -not (Test-Path -LiteralPath $Binary -PathType Leaf)) { throw "$Binary not found" }

$list = & podman machine list --format json | ConvertFrom-Json
if ($All) {
    $Machine = @($list | Where-Object { $_.Running } | ForEach-Object { $_.Name })
    if (-not $Machine) { throw 'no running machine' }
} elseif (-not $Machine) {
    $Machine = @($list | Where-Object { $_.Default } | ForEach-Object { $_.Name })
    if (-not $Machine) { throw 'no default machine; pass a machine name' }
}

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("$Name-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null
$fetched = @{}

# Returns the path of a verified binary for linux/$arch, downloading once per arch.
function Get-HookBinary([string] $arch) {
    if ($fetched.ContainsKey($arch)) { return $fetched[$arch] }
    $base = if ($Version -eq 'latest') { "https://github.com/$Repo/releases/latest/download" } else { "https://github.com/$Repo/releases/download/$Version" }
    $archive = "${Name}_linux_$arch.tar.gz"
    $archivePath = Join-Path $tmp $archive
    $sumsPath = Join-Path $tmp 'checksums.txt'
    Log "downloading $base/$archive"
    $ProgressPreference = 'SilentlyContinue' # Invoke-WebRequest is very slow with the progress bar
    Invoke-WebRequest -UseBasicParsing -Uri "$base/$archive" -OutFile $archivePath
    Invoke-WebRequest -UseBasicParsing -Uri "$base/checksums.txt" -OutFile $sumsPath
    $want = Get-Content $sumsPath | ForEach-Object { $f = $_ -split '\s+'; if ($f[1] -eq $archive) { $f[0] } } | Select-Object -First 1
    if (-not $want) { throw "$archive is not listed in checksums.txt" }
    $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $archivePath).Hash
    if ($got -ne $want) { throw "checksum mismatch for $archive" }
    $dir = Join-Path $tmp $arch
    New-Item -ItemType Directory -Path $dir | Out-Null
    & tar.exe -xzf $archivePath -C $dir $Name # tar.exe ships with Windows 10 1803+
    if ($LASTEXITCODE -ne 0) { throw "could not extract $archive" }
    $fetched[$arch] = Join-Path $dir $Name
    return $fetched[$arch]
}

try {
    foreach ($m in $Machine) {
        Log "machine $m"
        $info = (& podman machine inspect $m | ConvertFrom-Json)[0]
        if ($info.State -ne 'running') { throw "machine $m is not running (podman machine start $m)" }

        $effective = $Mode
        if ($effective -eq 'auto') { $effective = if ($info.Rootful) { 'rootful' } else { 'rootless' } }
        $prefixes = switch ($effective) { 'rootless' { @('env') } 'rootful' { @('sudo') } 'both' { @('env', 'sudo') } }

        if ($Uninstall) {
            foreach ($p in $prefixes) {
                $bin = if ($p -eq 'sudo') { "/usr/local/libexec/$Name" } else { "`$HOME/.local/libexec/$Name" }
                Log ("uninstalling (" + $(if ($p -eq 'sudo') { 'rootful' } else { 'rootless' }) + ")")
                Invoke-Machine $m "if [ -x $bin ]; then $p $bin uninstall; else echo 'not installed'; fi" | Write-Host
            }
            continue
        }

        $arch = switch ((Invoke-Machine $m 'uname -m').Trim()) {
            'x86_64' { 'amd64' }
            { $_ -in 'aarch64', 'arm64' } { 'arm64' }
            default { throw "unsupported architecture in machine $m" }
        }
        $bin = if ($Binary) { (Resolve-Path -LiteralPath $Binary).Path } else { Get-HookBinary $arch }

        # Base64 text over stdin: PowerShell pipes text, not bytes, to native commands.
        # "base64 -i" ignores the CRLF line breaks.
        $remote = "/tmp/$Name.$PID"
        Log "copying the linux/$arch binary"
        $b64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($bin), 'InsertLineBreaks')
        Invoke-Machine $m "base64 -di > $remote && chmod 755 $remote" $b64 | Out-Null
        $ver = Invoke-Machine $m "$remote version"
        if ("$ver" -notmatch "linux/$arch") { throw "the binary does not run in machine $m (wrong architecture?)" }

        $installArgs = if ($SkipDb) { '--skip-db' } else { '' }
        foreach ($p in $prefixes) {
            Log ("installing (" + $(if ($p -eq 'sudo') { 'rootful' } else { 'rootless' }) + ")")
            Invoke-Machine $m "$p $remote install $installArgs" | Write-Host
        }
        Invoke-Machine $m "rm -f $remote" | Out-Null
    }
    Log 'done'
} finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
