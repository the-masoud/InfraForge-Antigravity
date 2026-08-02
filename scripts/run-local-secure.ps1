param(
    [string]$ConfigPath = ".tmp\fresh-runtime-20260729\config.toml",
    [string]$SecretDirectory = ".tmp\local-auth",
    [string]$BinaryPath = "dist\infraforge.exe"
)

$ErrorActionPreference = "Stop"
$repositoryRoot = Split-Path -Parent $PSScriptRoot

function Resolve-RepositoryPath([string]$Path) {
    if ([IO.Path]::IsPathRooted($Path)) {
        return [IO.Path]::GetFullPath($Path)
    }
    return [IO.Path]::GetFullPath((Join-Path $repositoryRoot $Path))
}

function Get-OrCreateSecret([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) {
        $bytes = New-Object byte[] 48
        $generator = [Security.Cryptography.RandomNumberGenerator]::Create()
        try {
            $generator.GetBytes($bytes)
        }
        finally {
            $generator.Dispose()
        }
        [IO.File]::WriteAllText($Path, [Convert]::ToBase64String($bytes))
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
        & icacls.exe $Path /inheritance:r /grant:r "$($identity):(R,W)" | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "Could not restrict access to $Path"
        }
    }
    $token = [IO.File]::ReadAllText($Path).Trim()
    if ($token.Length -lt 32) {
        throw "Secret file $Path is invalid"
    }
    return $token
}

$resolvedConfig = Resolve-RepositoryPath $ConfigPath
$resolvedBinary = Resolve-RepositoryPath $BinaryPath
$resolvedSecretDirectory = Resolve-RepositoryPath $SecretDirectory
New-Item -ItemType Directory -Force -Path $resolvedSecretDirectory | Out-Null

$adminPasswordPath = Join-Path $resolvedSecretDirectory "admin-password.txt"
$null = Get-OrCreateSecret $adminPasswordPath
Remove-Item Env:INFRAFORGE_ADMIN_TOKEN -ErrorAction SilentlyContinue
Remove-Item Env:INFRAFORGE_MCP_TOKEN -ErrorAction SilentlyContinue
Remove-Item Env:INFRAFORGE_API_TOKEN -ErrorAction SilentlyContinue

& $resolvedBinary admin bootstrap --username admin --password-file $adminPasswordPath --config $resolvedConfig
if ($LASTEXITCODE -ne 0) {
    Write-Host "Administrator bootstrap was skipped (an account may already exist)."
}

Write-Host "Starting InfraForge with username and password authentication."
Write-Host "Username: admin"
Write-Host "Temporary password file: $adminPasswordPath"
Write-Host "Create scoped MCP service tokens after signing in."
& $resolvedBinary serve --config $resolvedConfig
exit $LASTEXITCODE
