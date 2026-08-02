param(
    [string]$Distribution = "Ubuntu",
    [int]$Port = 22222,
    [switch]$KeepServer
)

$ErrorActionPreference = "Stop"
$repositoryRoot = Split-Path -Parent $PSScriptRoot
$runtimeDirectory = Join-Path $repositoryRoot ".tmp\wsl-ssh-integration"
New-Item -ItemType Directory -Force -Path $runtimeDirectory | Out-Null

$privateKeyPath = Join-Path $runtimeDirectory "client_ed25519"
if (-not (Test-Path -LiteralPath $privateKeyPath)) {
    & ssh-keygen.exe -q -t ed25519 -N '""' -f $privateKeyPath
    if ($LASTEXITCODE -ne 0) {
        throw "ssh-keygen failed"
    }
}

$linuxUser = (& wsl.exe -d $Distribution -- bash -lc "id -un").Trim()
if ($LASTEXITCODE -ne 0 -or $linuxUser -notmatch '^[a-z_][a-z0-9_-]*$') {
    throw "Could not determine a safe Linux test username"
}
$publicKey = (Get-Content -Raw -LiteralPath ($privateKeyPath + ".pub")).Trim()
$publicKeyBase64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($publicKey))

Write-Host "Installing the isolated SSH test-server dependency in WSL..."
& wsl.exe -d $Distribution -u root -- bash -lc "DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server"
if ($LASTEXITCODE -ne 0) {
    throw "Could not install openssh-server in WSL"
}

$setupScript = @'
set -eu
test_user="$1"
test_port="$2"
public_key_base64="$3"
runtime=/tmp/infraforge-sshd
install -d -m 0755 "$runtime" /run/sshd
printf '%s' "$public_key_base64" | base64 -d > "$runtime/authorized_keys"
chmod 0600 "$runtime/authorized_keys"
chown "$test_user" "$runtime/authorized_keys"
if [ ! -f "$runtime/ssh_host_ed25519_key" ]; then
  ssh-keygen -q -t ed25519 -N '' -f "$runtime/ssh_host_ed25519_key"
fi
if [ -f "$runtime/sshd.pid" ]; then
  kill "$(cat "$runtime/sshd.pid")" 2>/dev/null || true
  rm -f "$runtime/sshd.pid"
fi
printf '%s\n' \
  "Port $test_port" \
  "ListenAddress 0.0.0.0" \
  "HostKey $runtime/ssh_host_ed25519_key" \
  "PidFile $runtime/sshd.pid" \
  "AuthorizedKeysFile $runtime/authorized_keys" \
  "StrictModes no" \
  "PubkeyAuthentication yes" \
  "PasswordAuthentication no" \
  "KbdInteractiveAuthentication no" \
  "PermitRootLogin no" \
  "UsePAM no" \
  "AllowUsers $test_user" \
  "Subsystem sftp internal-sftp" \
  "LogLevel VERBOSE" > "$runtime/sshd_config"
/usr/sbin/sshd -t -f "$runtime/sshd_config"
nohup /usr/sbin/sshd -D -e -f "$runtime/sshd_config" > "$runtime/sshd.log" 2>&1 &
for attempt in $(seq 1 50); do
  [ -f "$runtime/sshd.pid" ] && exit 0
  sleep 0.1
done
exit 1
'@

$setupScript | & wsl.exe -d $Distribution -u root -- bash -s -- $linuxUser $Port $publicKeyBase64
if ($LASTEXITCODE -ne 0) {
    throw "Could not start the isolated WSL SSH server"
}

try {
    $ready = $false
    for ($attempt = 0; $attempt -lt 50; $attempt++) {
        if (Test-NetConnection -ComputerName 127.0.0.1 -Port $Port -InformationLevel Quiet -WarningAction SilentlyContinue) {
            $ready = $true
            break
        }
        Start-Sleep -Milliseconds 100
    }
    if (-not $ready) {
        throw "The WSL SSH test server did not become reachable"
    }

    $env:INFRAFORGE_TEST_SSH_HOST = "127.0.0.1"
    $env:INFRAFORGE_TEST_SSH_PORT = $Port.ToString()
    $env:INFRAFORGE_TEST_SSH_USER = $linuxUser
    $env:INFRAFORGE_TEST_SSH_PRIVATE_KEY_FILE = $privateKeyPath
    Remove-Item Env:INFRAFORGE_TEST_SSH_KEY_PASSPHRASE -ErrorAction SilentlyContinue

    Push-Location $repositoryRoot
    try {
        go test ./internal/sshx -run '^TestLinuxSSHIntegration$' -count=1 -v
        if ($LASTEXITCODE -ne 0) {
            throw "Linux SSH integration test failed"
        }
    }
    finally {
        Pop-Location
    }
}
finally {
    if (-not $KeepServer) {
        & wsl.exe -d $Distribution -u root -- bash -lc 'test -f /tmp/infraforge-sshd/sshd.pid && kill "$(cat /tmp/infraforge-sshd/sshd.pid)" || true'
    }
}
