param([string]$InnoCompiler)
$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    dotnet restore Client/Client.csproj --locked-mode
    if ($LASTEXITCODE) { throw 'Client restore failed.' }
    dotnet restore Server/Server.csproj --locked-mode
    if ($LASTEXITCODE) { throw 'Server restore failed.' }
    dotnet publish Client/Client.csproj --no-restore -c Release --self-contained -o out/client
    if ($LASTEXITCODE) { throw 'Client publish failed.' }
    dotnet publish Client/Client.csproj --no-restore -c Release --no-self-contained -o out/portable
    if ($LASTEXITCODE) { throw 'Portable publish failed.' }
    Compress-Archive -Path out/portable/ClipLink.exe,out/portable/ClipLink.dll,out/portable/ClipLink.deps.json,out/portable/ClipLink.runtimeconfig.json,LICENSE -DestinationPath out/ClipLink-Lite-win-x64.zip -Force
    dotnet publish Server/Server.csproj --no-restore -c Release -o out/server
    if ($LASTEXITCODE) { throw 'Server publish failed.' }
    if ($InnoCompiler) {
        & $InnoCompiler Installer/ClipLink.iss
        if ($LASTEXITCODE) { throw 'Installer build failed.' }
        & $InnoCompiler /DLite Installer/ClipLink.iss
        if ($LASTEXITCODE) { throw 'Lite updater build failed.' }
    }
} finally {
    Pop-Location
}
