param([Parameter(Mandatory)][string]$InnoCompiler, [Parameter(Mandatory)][string]$NotesFile)
$ErrorActionPreference = 'Stop'
$compiler = (Resolve-Path $InnoCompiler).Path
$notes = (Resolve-Path $NotesFile).Path
Push-Location (Split-Path $PSScriptRoot)
try {
    if ((git status --porcelain) -or $LASTEXITCODE) { throw 'Commit the release sources first.' }
    $v = ([xml](Get-Content Client/Client.csproj -Raw)).Project.PropertyGroup.Version
    if (!(Select-String -LiteralPath Installer/ClipLink.iss -Pattern ('^AppVersion=' + [regex]::Escape($v) + '$') -Quiet)) {
        throw 'Installer and client versions must match.'
    }
    $head = git rev-parse HEAD
    $published = gh api repos/Heyyda/ClipLink/commits/main --jq .sha
    if ($LASTEXITCODE -or $head -ne $published) { throw 'Push the release commit to main first.' }
    & ./build.ps1 -InnoCompiler $compiler
    & ./Installer/sign-release.ps1
    gh release create "v$v" out/ClipLink-Setup-win-x64.exe out/ClipLink-Lite-win-x64.zip out/ClipLink-Lite-Update-win-x64.exe out/cliplink-update.json --repo Heyyda/ClipLink --target $head --title "ClipLink $v" --notes-file $notes --latest
    if ($LASTEXITCODE) { throw 'Release publication failed.' }
} finally { Pop-Location }
