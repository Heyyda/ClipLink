param([string]$KeyName = 'ClipLink.ReleaseSigning.v1')
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$out = Join-Path $root 'out'
$version = ([xml](Get-Content (Join-Path $root 'Client/Client.csproj') -Raw)).Project.PropertyGroup.Version
foreach ($binary in 'client/ClipLink.exe','portable/ClipLink.exe') {
    if ((Get-Item (Join-Path $out $binary)).VersionInfo.ProductVersion.Split('+')[0] -ne $version) {
        throw "Version mismatch: $binary"
    }
}
$metadata = [ordered]@{
    Version = $version
    Full = (Get-FileHash (Join-Path $out 'ClipLink-Setup-win-x64.exe')).Hash
    Lite = (Get-FileHash (Join-Path $out 'ClipLink-Lite-Update-win-x64.exe')).Hash
}
$key = [Security.Cryptography.CngKey]::Open($KeyName)
$signer = [Security.Cryptography.ECDsaCng]::new($key)
try {
    $public = [Convert]::ToBase64String($signer.ExportSubjectPublicKeyInfo())
    if (!(Select-String -LiteralPath (Join-Path $root 'Client/Updates.cs') -SimpleMatch $public -Quiet)) {
        throw 'The signing key does not match the client.'
    }
    $body = [Text.Encoding]::UTF8.GetBytes(($metadata | ConvertTo-Json -Compress))
    $sig = $signer.SignData($body,[Security.Cryptography.HashAlgorithmName]::SHA256)
    $manifest = [ordered]@{ body=[Convert]::ToBase64String($body); signature=[Convert]::ToBase64String($sig) }
    [IO.File]::WriteAllText((Join-Path $out 'cliplink-update.json'),($manifest | ConvertTo-Json -Compress))
} finally { $signer.Dispose(); $key.Dispose() }
