# Downloads sing-box from its release page, checks it against the hash below and puts sing-box.exe into
# a directory. Only CI uses it, to run a VPN client that looks for its own way out over Kite:
#
#   scripts\fetch-sing-box.ps1 target\sing-box
param(
    [Parameter(Mandatory = $true)][string]$Out
)

$ErrorActionPreference = 'Stop'

$version = '1.14.9'
$name = "sing-box-$version-windows-amd64"
$sha256 = '51fe912f6b357aca1863a747e9e521603c922fdc1557eecbef5f1271186c76f1'

New-Item -ItemType Directory -Path $Out -Force | Out-Null
$zip = Join-Path $Out "$name.zip"
Invoke-WebRequest -Uri "https://github.com/SagerNet/sing-box/releases/download/v$version/$name.zip" -OutFile $zip -UseBasicParsing
$actual = (Get-FileHash -Path $zip -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actual -ne $sha256) {
    Remove-Item $zip
    throw "$name.zip has SHA-256 $actual, expected $sha256"
}
Expand-Archive -Path $zip -DestinationPath $Out -Force
Copy-Item (Join-Path $Out "$name\*") $Out -Force
Write-Host "sing-box $version is in $Out"
