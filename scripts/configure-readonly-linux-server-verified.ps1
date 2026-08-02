[CmdletBinding()]
param(
    [string]$ServerAddress,
    [string]$ServerName,
    [int]$SshPort,
    [string]$AdminUsername,
    [string]$ReadOnlyUsername,
    [string]$AllowedSourceCIDR,
    [string]$InfraForgeURL,
    [string]$InfraForgeAdminUsername,
    [switch]$EnableMCPAccess
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

# Host-key discovery is intentionally handled by the interactive ssh.exe
# connection and InfraForge's own first health check. ssh-keyscan.exe is not
# required because older Windows builds may be incompatible with newer
# OpenSSH servers and fail on modern KEX advertisements.

function ConvertTo-PlainText {
    param([Parameter(Mandatory)][Security.SecureString]$SecureValue)

    $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecureValue)
    try {
        return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
    }
    finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
    }
}

function ConvertTo-Base64 {
    param([AllowEmptyString()][string]$Value)

    return [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Value))
}

function Read-ValueWithDefault {
    param(
        [Parameter(Mandatory)][string]$Prompt,
        [Parameter(Mandatory)][string]$Default
    )

    $value = (Read-Host "$Prompt [$Default]").Trim()
    if ([string]::IsNullOrWhiteSpace($value)) {
        return $Default
    }
    return $value
}

function Read-YesNo {
    param(
        [Parameter(Mandatory)][string]$Prompt,
        [bool]$Default = $false
    )

    $suffix = if ($Default) { "[Y/n]" } else { "[y/N]" }
    $answer = (Read-Host "$Prompt $suffix").Trim()
    if ([string]::IsNullOrWhiteSpace($answer)) {
        return $Default
    }
    if ($answer -match '^(?i:y|yes)$') {
        return $true
    }
    if ($answer -match '^(?i:n|no)$') {
        return $false
    }
    throw "Enter yes or no for: $Prompt"
}

function Get-InfraForgeErrorMessage {
    param([Parameter(Mandatory)]$ErrorRecord)

    try {
        $response = $ErrorRecord.Exception.Response
        if ($null -ne $response -and
            $response.PSObject.Properties.Name -contains "Content" -and
            $null -ne $response.Content) {
            $content = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
            $payload = $content | ConvertFrom-Json
            if ($payload.error) {
                return [string]$payload.error
            }
        }
        if ($null -ne $response -and
            $response.PSObject.Methods.Name -contains "GetResponseStream") {
            $stream = $response.GetResponseStream()
            if ($null -ne $stream) {
                $reader = New-Object IO.StreamReader($stream)
                try {
                    $payload = $reader.ReadToEnd() | ConvertFrom-Json
                    if ($payload.error) {
                        return [string]$payload.error
                    }
                }
                finally {
                    $reader.Dispose()
                }
            }
        }
    }
    catch {
        # Return a stable non-secret fallback instead of dumping HTTP headers.
    }
    return "InfraForge API request failed."
}

if (-not (Get-Command "ssh.exe" -ErrorAction SilentlyContinue)) {
    throw "Windows OpenSSH command 'ssh.exe' is required."
}

if ([string]::IsNullOrWhiteSpace($ServerName)) {
    $ServerName = (Read-Host "Server display name").Trim()
}
if ([string]::IsNullOrWhiteSpace($ServerAddress)) {
    $ServerAddress = (Read-Host "Server IP address or hostname").Trim()
}
if ($SshPort -eq 0) {
    $portText = Read-ValueWithDefault -Prompt "SSH port" -Default "22"
    if (-not [int]::TryParse($portText, [ref]$SshPort)) {
        throw "SSH port must be a number."
    }
}
if ([string]::IsNullOrWhiteSpace($AdminUsername)) {
    $AdminUsername = (Read-Host "Existing privileged SSH username").Trim()
}
if ([string]::IsNullOrWhiteSpace($ReadOnlyUsername)) {
    $ReadOnlyUsername = Read-ValueWithDefault -Prompt "New monitoring username" -Default "infra"
}
if ($null -eq $AllowedSourceCIDR) {
    $AllowedSourceCIDR = (Read-Host "Allowed InfraForge source CIDR (recommended; leave blank for any source)").Trim()
}
if ([string]::IsNullOrWhiteSpace($InfraForgeURL)) {
    $InfraForgeURL = Read-ValueWithDefault -Prompt "InfraForge URL" -Default "http://127.0.0.1:8741"
}
if ([string]::IsNullOrWhiteSpace($InfraForgeAdminUsername)) {
    $InfraForgeAdminUsername = Read-ValueWithDefault -Prompt "InfraForge administrator username" -Default "admin"
}
$enableForMCP = $EnableMCPAccess.IsPresent
if (-not $EnableMCPAccess.IsPresent) {
    $enableForMCP = Read-YesNo -Prompt "Enable this server for MCP discovery and operations" -Default $false
}

$adminPasswordSecure = Read-Host "InfraForge administrator password" -AsSecureString
$newPasswordSecure = Read-Host "Password for Linux account '$ReadOnlyUsername'" -AsSecureString
$confirmPasswordSecure = Read-Host "Confirm the new Linux account password" -AsSecureString

try {
# Validate every non-secret input and both supplied credentials before the
# first command capable of changing the remote server.
if ($ServerAddress -notmatch '^[A-Za-z0-9._:-]+$') {
    throw "ServerAddress contains unsupported characters."
}
if ($ServerName -notmatch '^[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}$') {
    throw "ServerName must contain 1-63 letters, digits, spaces, dots, underscores, or hyphens."
}
if ($SshPort -lt 1 -or $SshPort -gt 65535) {
    throw "SSH port must be between 1 and 65535."
}
if ($AdminUsername -notmatch '^[a-z_][a-z0-9_-]*[$]?$') {
    throw "The privileged SSH username is invalid."
}
if ($ReadOnlyUsername -notmatch '^[a-z_][a-z0-9_-]{0,30}$') {
    throw "The new username must be a valid Linux username with at most 31 characters."
}
if ($ReadOnlyUsername -eq "root") {
    throw "The InfraForge account cannot be root."
}
if ($AllowedSourceCIDR -and
    $AllowedSourceCIDR -notmatch '^([0-9A-Fa-f:.]+/[0-9]{1,3})(,([0-9A-Fa-f:.]+/[0-9]{1,3}))*$') {
    throw "AllowedSourceCIDR must be one CIDR or a comma-separated CIDR list without spaces."
}
if ($InfraForgeAdminUsername -notmatch '^[A-Za-z0-9_.@-]{1,128}$') {
    throw "The InfraForge administrator username is invalid."
}

$infraForgeUri = $null
if (-not [Uri]::TryCreate($InfraForgeURL, [UriKind]::Absolute, [ref]$infraForgeUri) -or
    $infraForgeUri.Scheme -notin @("http", "https") -or
    $infraForgeUri.AbsolutePath -ne "/" -or
    -not [string]::IsNullOrEmpty($infraForgeUri.Query) -or
    -not [string]::IsNullOrEmpty($infraForgeUri.Fragment)) {
    throw "InfraForgeURL must be an absolute HTTP or HTTPS origin without a path, query, or fragment."
}
if ($infraForgeUri.Scheme -eq "http" -and
    $infraForgeUri.Host -notin @("127.0.0.1", "localhost", "::1")) {
    throw "Plain HTTP is permitted only for a loopback InfraForge URL. Use HTTPS for remote access."
}
$InfraForgeURL = $InfraForgeURL.TrimEnd("/")

$newPassword = ConvertTo-PlainText $newPasswordSecure
$confirmPassword = ConvertTo-PlainText $confirmPasswordSecure
try {
    if ($newPassword -cne $confirmPassword) {
        throw "The new account passwords do not match."
    }
    if ($newPassword.Length -lt 3) {
        throw "The new Linux account password must contain at least 3 characters."
    }
    if ($newPassword.Contains("`n") -or $newPassword.Contains("`r") -or $newPassword.Contains("`0")) {
        throw "The password cannot contain NUL or newline characters."
    }
    $passwordBase64 = ConvertTo-Base64 $newPassword
}
finally {
    $newPassword = $null
    $confirmPassword = $null
    $confirmPasswordSecure.Dispose()
    $confirmPasswordSecure = $null
}

$adminPasswordCheck = ConvertTo-PlainText $adminPasswordSecure
try {
    if ([string]::IsNullOrEmpty($adminPasswordCheck)) {
        throw "The InfraForge administrator password cannot be empty."
    }
}
finally {
    $adminPasswordCheck = $null
}

# Do not make local ssh-keyscan a prerequisite. The first interactive ssh.exe
# connection below uses StrictHostKeyChecking=ask and displays the server's
# fingerprint. Verify that fingerprint through an independent trusted channel
# before accepting it. InfraForge will independently stop at an unapproved host
# key during its first health check.
Write-Host
Write-Warning "The first SSH connection may ask you to accept the host key for $ServerAddress`:$SshPort."
Write-Warning "Verify the displayed fingerprint independently before answering yes."

$target = "$AdminUsername@$ServerAddress"
$commonSshArguments = @(
    "-T",
    "-p", $SshPort.ToString(),
    "-o", "StrictHostKeyChecking=ask",
    "-o", "ConnectTimeout=15",
    "-o", "ServerAliveInterval=15",
    "-o", "ServerAliveCountMax=2"
)
$privilegeProbe = @'
if [ "$(id -u)" -eq 0 ]; then
    printf '%s\n' '__INFRAFORGE_ROOT__'
elif ! command -v sudo >/dev/null 2>&1; then
    printf '%s\n' '__INFRAFORGE_NO_SUDO__'
    exit 1
elif sudo -n true >/dev/null 2>&1; then
    printf '%s\n' '__INFRAFORGE_SUDO_NOPASSWD__'
else
    printf '%s\n' '__INFRAFORGE_SUDO_PASSWORD__'
fi
'@

Write-Host
Write-Host "Checking privilege escalation for $target on port $SshPort."
Write-Host "ssh.exe will securely prompt for the existing SSH login password if needed."
Write-Host

$probeOutput = @(& ssh.exe @commonSshArguments $target $privilegeProbe)
$probeExitCode = $LASTEXITCODE
$privilegeMode = $probeOutput |
    Where-Object { $_ -match '^__INFRAFORGE_(ROOT|SUDO_NOPASSWD|SUDO_PASSWORD|NO_SUDO)__$' } |
    Select-Object -Last 1

if ($privilegeMode -eq "__INFRAFORGE_NO_SUDO__") {
    throw "The connected account is not root and sudo is unavailable. No server changes were made."
}
if ($probeExitCode -ne 0 -or [string]::IsNullOrWhiteSpace($privilegeMode)) {
    throw "Unable to validate remote privilege escalation. No server changes were made."
}

$sudoPasswordBase64 = $null
if ($privilegeMode -eq "__INFRAFORGE_SUDO_PASSWORD__") {
    $sudoPasswordSecure = Read-Host "Sudo password for existing account '$AdminUsername'" -AsSecureString
    $sudoPassword = ConvertTo-PlainText $sudoPasswordSecure
    try {
        if ([string]::IsNullOrEmpty($sudoPassword)) {
            throw "The sudo password cannot be empty."
        }
        if ($sudoPassword.Contains("`n") -or $sudoPassword.Contains("`r") -or $sudoPassword.Contains("`0")) {
            throw "The sudo password cannot contain NUL or newline characters."
        }
        $sudoPasswordBase64 = ConvertTo-Base64 $sudoPassword
    }
    finally {
        $sudoPassword = $null
        $sudoPasswordSecure.Dispose()
    }
}

$usernameBase64 = ConvertTo-Base64 $ReadOnlyUsername
$sourceCIDRBase64 = ConvertTo-Base64 $AllowedSourceCIDR
$displayNameBase64 = ConvertTo-Base64 $ServerName

$linuxProvisioner = @'
set -Eeuo pipefail
umask 077

readonly_user="$(printf '%s' "$readonly_user_b64" | base64 -d)"
readonly_password="$(printf '%s' "$readonly_password_b64" | base64 -d)"
allowed_source="$(printf '%s' "$allowed_source_b64" | base64 -d)"
display_name="$(printf '%s' "$display_name_b64" | base64 -d)"
unset readonly_password_b64
staging_directory=""
ssh_update_pending=0
sshd_directory_existed=1
dropin_existed=0
main_config_changed=0

cleanup() {
  unset readonly_password 2>/dev/null || true
  if [ "$ssh_update_pending" -eq 1 ]; then
    rm -f "${sshd_dropin}.new"
    if [ "$dropin_existed" -eq 1 ]; then
      rm -f "$sshd_dropin"
      cp -a "$staging_directory/previous-dropin.conf" "$sshd_dropin"
    else
      rm -f "$sshd_dropin"
    fi
    if [ "$main_config_changed" -eq 1 ]; then
      cp -a "$staging_directory/original-sshd-config" "$sshd_main"
    fi
    if [ "$sshd_directory_existed" -eq 0 ]; then
      rmdir "$sshd_directory" 2>/dev/null || true
    fi
    echo "Previous SSH configuration restored; SSH was not reloaded." >&2
  fi
  if [ -n "$staging_directory" ] && [ -d "$staging_directory" ]; then
    rm -rf -- "$staging_directory"
  fi
}
trap cleanup EXIT

case "$readonly_user" in
  ''|root|*[!a-z0-9_-]*)
    echo "Invalid read-only username." >&2
    exit 2
    ;;
esac

if ! command -v sshd >/dev/null 2>&1 && [ ! -x /usr/sbin/sshd ]; then
  echo "OpenSSH server is not installed." >&2
  exit 3
fi

missing_tools=()
for tool in free ps uptime df ip ss systemctl journalctl runuser; do
  command -v "$tool" >/dev/null 2>&1 || missing_tools+=("$tool")
done

if [ "${#missing_tools[@]}" -gt 0 ]; then
  echo "Installing required read-only status tools: ${missing_tools[*]}"
  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq procps iproute2 util-linux
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y procps-ng iproute util-linux
  elif command -v yum >/dev/null 2>&1; then
    yum install -y procps-ng iproute util-linux
  elif command -v zypper >/dev/null 2>&1; then
    zypper --non-interactive install procps iproute2 util-linux
  else
    echo "Unsupported package manager. Install procps and iproute2 manually." >&2
    exit 4
  fi
fi

for tool in free ps uptime df ip ss systemctl journalctl runuser; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "Required command is unavailable after package setup: $tool" >&2
    exit 5
  fi
done

if id "$readonly_user" >/dev/null 2>&1; then
  echo "Reusing existing Linux account: $readonly_user"
  usermod --shell /bin/bash "$readonly_user"
else
  echo "Creating Linux account: $readonly_user"
  useradd --create-home --shell /bin/bash --user-group "$readonly_user"
fi
printf '%s:%s\n' "$readonly_user" "$readonly_password" | chpasswd
unset readonly_password

readonly_home="$(getent passwd "$readonly_user" | cut -d: -f6)"
if [ -n "$readonly_home" ] && [ -f "$readonly_home/.ssh/authorized_keys" ]; then
  echo "Preserving existing authorized keys: $readonly_home/.ssh/authorized_keys"
else
  echo "No existing authorized_keys file found; none will be created."
fi

# These groups permit reading system journals and traditional distribution
# logs. They do not grant sudo or service-control privileges.
supplementary_groups=()
getent group systemd-journal >/dev/null 2>&1 && supplementary_groups+=("systemd-journal")
getent group adm >/dev/null 2>&1 && supplementary_groups+=("adm")
if [ "${#supplementary_groups[@]}" -gt 0 ]; then
  group_list="$(IFS=,; printf '%s' "${supplementary_groups[*]}")"
  usermod --append --groups "$group_list" "$readonly_user"
fi

status_script=/usr/local/bin/infraforge-readonly-status
cat > "$status_script" <<'STATUS_SCRIPT'
#!/bin/sh
set -eu
echo "== identity =="
hostname 2>/dev/null || uname -n || true
uname -srmo 2>/dev/null || uname -a || true
. /etc/os-release 2>/dev/null || true
printf 'OS: %s\n' "${PRETTY_NAME:-unknown}"

echo
echo "== uptime and load =="
uptime -p 2>/dev/null || uptime || true
cat /proc/loadavg 2>/dev/null || true

echo
echo "== memory =="
free -h || true

echo
echo "== cpu =="
if command -v lscpu >/dev/null 2>&1; then
  lscpu || true
else
  grep -E '^(processor|model name|cpu cores|siblings)' /proc/cpuinfo 2>/dev/null || true
fi

echo
echo "== disks =="
df -hPT || true

echo
echo "== network addresses =="
ip -brief address || true

echo
echo "== routes =="
ip route || true

echo
echo "== socket summary =="
ss -s || true

echo
echo "== failed services =="
systemctl --failed --no-pager --plain 2>/dev/null || true
STATUS_SCRIPT
chown root:root "$status_script"
chmod 0755 "$status_script"

sshd_main=/etc/ssh/sshd_config
sshd_directory=/etc/ssh/sshd_config.d
sshd_binary="$(command -v sshd || printf '/usr/sbin/sshd')"
match_line="Match User $readonly_user"
if [ -n "$allowed_source" ]; then
  match_line="$match_line Address $allowed_source"
fi

sshd_dropin="$sshd_directory/90-infraforge-${readonly_user}.conf"
staging_directory="$(mktemp -d /etc/ssh/.infraforge-sshd-test.XXXXXX)"
staged_dropin_directory="$staging_directory/sshd_config.d"
mkdir -p "$staged_dropin_directory"
if [ -d "$sshd_directory" ]; then
  cp -a "$sshd_directory/." "$staged_dropin_directory/"
else
  sshd_directory_existed=0
fi

candidate_dropin="$staged_dropin_directory/90-infraforge-${readonly_user}.conf"
rm -f -- "$candidate_dropin"
cat > "$candidate_dropin" <<EOF
# Managed by InfraForge provisioning for display name: $display_name
$match_line
    AuthenticationMethods any
    PasswordAuthentication yes
    PubkeyAuthentication yes
    KbdInteractiveAuthentication no
    AllowAgentForwarding no
    AllowTcpForwarding no
    AllowStreamLocalForwarding no
    X11Forwarding no
    PermitTunnel no
    GatewayPorts no
    PermitUserRC no
    PermitTTY no
    MaxSessions 4

Match all
EOF
chmod 0600 "$candidate_dropin"

staged_main="$staging_directory/sshd_config"
include_pattern='^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf([[:space:]]+#.*)?[[:space:]]*$'
if grep -Eq "$include_pattern" "$sshd_main"; then
  awk -v replacement="$staged_dropin_directory/*.conf" '
    $1 == "Include" && $2 == "/etc/ssh/sshd_config.d/*.conf" {
      print "Include " replacement
      next
    }
    { print }
  ' "$sshd_main" > "$staged_main"
else
  cp -a "$sshd_main" "$staged_main"
  printf '\nMatch all\nInclude %s/*.conf\n' "$staged_dropin_directory" >> "$staged_main"
fi

# Validate the complete candidate configuration before touching the live
# configuration. The existing SSH session remains open throughout this work.
if ! "$sshd_binary" -t -f "$staged_main"; then
  echo "Candidate SSH configuration is invalid; live SSH configuration was not changed." >&2
  exit 6
fi

if [ -d /etc/sudoers.d ]; then
  sudoers_file="/etc/sudoers.d/infraforge-${readonly_user}"
  if [ -e "$sudoers_file" ]; then
    echo "Removing obsolete InfraForge sudoers file: $sudoers_file"
  fi
  rm -f "$sudoers_file"
fi

cp -a "$sshd_main" "$staging_directory/original-sshd-config"
if [ -e "$sshd_dropin" ]; then
  if [ -L "$sshd_dropin" ]; then
    echo "Refusing to replace symbolic-link SSH drop-in: $sshd_dropin" >&2
    exit 6
  fi
  cp -a "$sshd_dropin" "$staging_directory/previous-dropin.conf"
  dropin_existed=1
fi

# From this point until the live sshd check succeeds, the EXIT trap restores
# every SSH configuration file changed by this script.
ssh_update_pending=1
mkdir -p "$sshd_directory"
chmod 0755 "$sshd_directory"
rm -f "$sshd_dropin.new"
install -o root -g root -m 0600 "$candidate_dropin" "$sshd_dropin.new"
mv -f "$sshd_dropin.new" "$sshd_dropin"
if ! grep -Eq "$include_pattern" "$sshd_main"; then
  main_config_changed=1
  printf '\nMatch all\nInclude /etc/ssh/sshd_config.d/*.conf\n' >> "$sshd_main"
fi

if ! "$sshd_binary" -t; then
  echo "Installed SSH configuration failed validation." >&2
  exit 7
fi
ssh_update_pending=0

if command -v systemctl >/dev/null 2>&1; then
  if systemctl is-active --quiet sshd; then
    systemctl reload sshd
  elif systemctl is-active --quiet ssh; then
    systemctl reload ssh
  else
    echo "Warning: neither sshd.service nor ssh.service is active; SSH configuration was validated but not reloaded." >&2
  fi
else
  pkill -HUP -x sshd 2>/dev/null || true
fi

run_as_user() {
  runuser -u "$readonly_user" -- "$@"
}

run_as_user "$status_script" >/dev/null
run_as_user systemctl list-units --type=service --no-pager --plain >/dev/null
if getent group systemd-journal >/dev/null 2>&1; then
  run_as_user journalctl -n 1 --no-pager >/dev/null
fi

echo
echo "InfraForge read-only account configured successfully."
echo "Display name: $display_name"
echo "Linux user: $readonly_user"
echo "SSH restrictions: forwarding, tunneling, user rc, environment, and TTY disabled"
echo "Sudo access: none"
echo "Status command: $status_script"
if [ -n "$allowed_source" ]; then
  echo "Allowed SSH source CIDR(s): $allowed_source"
else
  echo "Allowed SSH source CIDR(s): unrestricted (restrict this in production)"
fi
echo
echo "Useful read-only commands:"
echo "  infraforge-readonly-status"
echo "  systemctl status nginx --no-pager"
echo "  systemctl list-units --type=service --no-pager"
echo "  journalctl -u nginx -n 200 --no-pager"
echo "  journalctl -p warning -n 200 --no-pager"
'@

$payloadHeader = @"
readonly_user_b64='$usernameBase64'
readonly_password_b64='$passwordBase64'
allowed_source_b64='$sourceCIDRBase64'
display_name_b64='$displayNameBase64'
"@
$remoteScript = ($payloadHeader + "`n" + $linuxProvisioner).Replace("`r`n", "`n")
$payloadHeader = $null
$passwordBase64 = $null
$usernameBase64 = $null

switch ($privilegeMode) {
    "__INFRAFORGE_ROOT__" {
        $remoteCommand = 'if [ "$(id -u)" -ne 0 ]; then printf "%s\n" "root access changed; no server changes were made" >&2; exit 1; fi; exec /bin/bash -s'
    }
    "__INFRAFORGE_SUDO_NOPASSWD__" {
        $remoteCommand = 'if ! sudo -n true >/dev/null 2>&1; then printf "%s\n" "passwordless sudo access changed; no server changes were made" >&2; exit 1; fi; exec sudo -n /bin/bash -s'
    }
    "__INFRAFORGE_SUDO_PASSWORD__" {
        # The password itself is supplied as the first line of SSH stdin. This
        # wrapper validates sudo before Bash receives any provisioning input.
        $remoteCommand = @'
set -eu
IFS= read -r sudo_password_b64
if [ "$(id -u)" -eq 0 ]; then
    unset sudo_password_b64
    exec /bin/bash -s
fi
sudo_password="$(printf '%s' "$sudo_password_b64" | base64 -d)"
unset sudo_password_b64
if ! printf '%s\n' "$sudo_password" | sudo -S -k -p '' true >/dev/null; then
    unset sudo_password
    printf '%s\n' 'sudo authentication failed; no server changes were made' >&2
    exit 1
fi
if sudo -n true >/dev/null 2>&1; then
    unset sudo_password
    exec sudo -n /bin/bash -s
fi
{ printf '%s\n' "$sudo_password"; cat; } | sudo -S -k -p '' /bin/bash -s
result=$?
unset sudo_password
exit "$result"
'@
        $remoteScript = ($sudoPasswordBase64 + "`n" + $remoteScript).Replace("`r`n", "`n")
        $sudoPasswordBase64 = $null
    }
    default {
        throw "Unexpected privilege validation result. No server changes were made."
    }
}
$sshArguments = $commonSshArguments + @($target, $remoteCommand)

Write-Host
Write-Host "Connecting to $target on port $SshPort."
Write-Host "ssh.exe will securely prompt for the existing SSH password if a key is not available."
if ($privilegeMode -eq "__INFRAFORGE_ROOT__") {
    Write-Host "The connected account is root; sudo is not required."
}
elseif ($privilegeMode -eq "__INFRAFORGE_SUDO_NOPASSWD__") {
    Write-Host "Passwordless sudo was validated."
}
else {
    Write-Host "Password-protected sudo will be validated again before any changes are made."
}
Write-Host

try {
    $remoteScript | & ssh.exe @sshArguments
    if ($LASTEXITCODE -ne 0) {
        throw "Linux provisioning failed with SSH exit code $LASTEXITCODE."
    }
    $provisioningResult = "completed"
}
finally {
    $remoteScript = $null
    $remoteCommand = $null
    $sudoPasswordBase64 = $null
}

Write-Host
Write-Host "Server-side provisioning is complete."
Write-Host "Testing an actual SSH login and the read-only status command."
Write-Host "When ssh.exe prompts, enter the password for '$ReadOnlyUsername'."
Write-Host

$monitorTarget = "$ReadOnlyUsername@$ServerAddress"
# Use echo rather than printf escape sequences because some Windows OpenSSH /
# PowerShell combinations have returned literal "n" characters for "\n".
# Parsing below is also deliberately independent of line boundaries.
$monitorTestCommand = '/usr/local/bin/infraforge-readonly-status; status_rc=$?; echo "__INFRAFORGE_STATUS_EXIT__=$status_rc"; echo "__INFRAFORGE_MONITOR_LOGIN_OK__"; exit 0'
$monitorSshArguments = $commonSshArguments + @($monitorTarget, $monitorTestCommand)
$monitorOutput = @(& ssh.exe @monitorSshArguments 2>&1)
$monitorExitCode = $LASTEXITCODE
$monitorText = @($monitorOutput | ForEach-Object { [string]$_ })
$monitorCombinedText = $monitorText -join "`n"

$loginMarkerFound = $monitorCombinedText.Contains("__INFRAFORGE_MONITOR_LOGIN_OK__")
$statusMatches = [regex]::Matches(
    $monitorCombinedText,
    '__INFRAFORGE_STATUS_EXIT__=(?<code>[0-9]+)'
)

if ($monitorExitCode -ne 0 -or -not $loginMarkerFound) {
    $monitorDiagnostic = ($monitorText | Select-Object -Last 20) -join [Environment]::NewLine
    throw "Provisioning completed, but SSH login validation for '$ReadOnlyUsername' failed (ssh exit code $monitorExitCode). InfraForge registration was not attempted.`n$monitorDiagnostic"
}
if ($statusMatches.Count -eq 0) {
    $monitorDiagnostic = ($monitorText | Select-Object -Last 20) -join [Environment]::NewLine
    throw "SSH login for '$ReadOnlyUsername' succeeded, but the status result marker was missing. InfraForge registration was not attempted.`n$monitorDiagnostic"
}

$statusExitCode = [int]$statusMatches[$statusMatches.Count - 1].Groups["code"].Value
if ($statusExitCode -ne 0) {
    $monitorDiagnostic = ($monitorText | Where-Object { $_ -notlike '*__INFRAFORGE_*' } | Select-Object -Last 20) -join [Environment]::NewLine
    throw "SSH login for '$ReadOnlyUsername' succeeded, but /usr/local/bin/infraforge-readonly-status returned exit code $statusExitCode. InfraForge registration was not attempted.`n$monitorDiagnostic"
}

$monitorOutput = $null
$monitorText = $null
$monitorCombinedText = $null
$statusMatches = $null
$monitorTestCommand = $null
Write-Host "Monitoring account SSH login and status command: passed"

# API contract verified against internal/domain/server.go,
# internal/webui/server.go, internal/webui/web/app.js, and server_test.go:
# list -> {"servers":[...]}, create/update -> {"server":{...}},
# camelCase ServerInput fields, session cookie + X-CSRF-Token, and If-Match.
$registrationResult = "not_attempted"
$healthCheckResult = "not_attempted"
$infraForgeServerID = $null
$hostKeyApprovalRequired = $true
$registrationFailure = $null
$infraForgeSession = New-Object Microsoft.PowerShell.Commands.WebRequestSession

try {
    Write-Host
    Write-Host "Signing in to InfraForge at $InfraForgeURL."

    $adminPassword = ConvertTo-PlainText $adminPasswordSecure
    $loginPayload = @{
        username = $InfraForgeAdminUsername
        password = $adminPassword
        totp = ""
    }
    $loginJSON = $loginPayload | ConvertTo-Json -Compress
    try {
        $loginResult = Invoke-RestMethod `
            -Method Post `
            -Uri "$InfraForgeURL/api/auth/login" `
            -WebSession $infraForgeSession `
            -Headers @{ "X-InfraForge-Request" = "1" } `
            -ContentType "application/json" `
            -Body $loginJSON
    }
    finally {
        $adminPassword = $null
        $loginPayload.password = $null
        $loginPayload = $null
        $loginJSON = $null
    }

    if ([string]::IsNullOrWhiteSpace([string]$loginResult.csrfToken)) {
        throw "InfraForge login did not return a CSRF token."
    }
    $csrfToken = [string]$loginResult.csrfToken
    $apiHeaders = @{
        "X-InfraForge-Request" = "1"
        "X-CSRF-Token" = $csrfToken
    }

    $serverList = Invoke-RestMethod `
        -Method Get `
        -Uri "$InfraForgeURL/api/servers" `
        -WebSession $infraForgeSession `
        -Headers @{ "X-InfraForge-Request" = "1" }

    $matchingServers = @(
        $serverList.servers | Where-Object {
            ([string]$_.name).Equals($ServerName, [StringComparison]::OrdinalIgnoreCase) -or
            (
                ([string]$_.host).Equals($ServerAddress, [StringComparison]::OrdinalIgnoreCase) -and
                [int]$_.port -eq $SshPort -and
                ([string]$_.username).Equals($ReadOnlyUsername, [StringComparison]::OrdinalIgnoreCase)
            )
        }
    )
    $matchingServers = @($matchingServers | Sort-Object -Property id -Unique)
    if ($matchingServers.Count -gt 1) {
        throw "Multiple existing InfraForge records match the supplied name or SSH target. Resolve the ambiguity in the dashboard before rerunning."
    }

    $shouldSubmitServer = $true
    $existingServer = $null
    if ($matchingServers.Count -eq 1) {
        $existingServer = $matchingServers[0]
        $infraForgeServerID = [long]$existingServer.id
        Write-Host "Matching InfraForge server found: ID $infraForgeServerID, revision $($existingServer.revision)."
        $shouldSubmitServer = Read-YesNo `
            -Prompt "Update this record with the newly provisioned monitoring credential" `
            -Default $false
        if (-not $shouldSubmitServer) {
            $registrationResult = "existing_record_preserved"
        }
    }

    if ($shouldSubmitServer) {
        $monitorPassword = ConvertTo-PlainText $newPasswordSecure
        $serverPayload = @{
            name = $ServerName
            host = $ServerAddress
            port = $SshPort
            username = $ReadOnlyUsername
            authType = "password"
            password = $monitorPassword
            privateKey = ""
            keyPassphrase = ""
            tags = if ($enableForMCP) { "readonly,linux" } else { "readonly,linux,mcp-disabled" }
            notes = "Provisioned by configure-readonly-linux-server.ps1"
            enabled = $enableForMCP
            keepCredentials = $false
            forgetHostKey = $false
        }
        $serverJSON = $serverPayload | ConvertTo-Json -Compress
        try {
            if ($null -eq $existingServer) {
                $serverResponse = Invoke-RestMethod `
                    -Method Post `
                    -Uri "$InfraForgeURL/api/servers" `
                    -WebSession $infraForgeSession `
                    -Headers $apiHeaders `
                    -ContentType "application/json" `
                    -Body $serverJSON
                $registrationResult = "created"
            }
            else {
                $updateHeaders = @{
                    "X-InfraForge-Request" = "1"
                    "X-CSRF-Token" = $csrfToken
                    "If-Match" = [string]$existingServer.revision
                }
                $serverResponse = Invoke-RestMethod `
                    -Method Put `
                    -Uri "$InfraForgeURL/api/servers/$infraForgeServerID" `
                    -WebSession $infraForgeSession `
                    -Headers $updateHeaders `
                    -ContentType "application/json" `
                    -Body $serverJSON
                $updateHeaders = $null
                $registrationResult = "updated"
            }
            $infraForgeServerID = [long]$serverResponse.server.id
        }
        finally {
            $monitorPassword = $null
            $serverPayload.password = $null
            $serverPayload = $null
            $serverJSON = $null
        }
    }

    if ($null -ne $infraForgeServerID) {
        try {
            $checkResponse = Invoke-RestMethod `
                -Method Post `
                -Uri "$InfraForgeURL/api/servers/$infraForgeServerID/check" `
                -WebSession $infraForgeSession `
                -Headers $apiHeaders
            if ($checkResponse.check.ok) {
                $healthCheckResult = "passed"
                $hostKeyApprovalRequired = $false
            }
            else {
                $healthCheckResult = "failed"
            }
        }
        catch {
            $checkError = Get-InfraForgeErrorMessage $_
            if ($checkError -match '(?i)host key is unapproved:\s*([^;]+)') {
                $observedInfraForgeFingerprint = $Matches[1].Trim()
                Write-Host
                Write-Host "InfraForge observed SSH fingerprint: $observedInfraForgeFingerprint"
                Write-Warning "Verify this fingerprint through an independent trusted channel."
                $approval = (Read-Host "Type APPROVE to pin this fingerprint in InfraForge").Trim()
                if ($approval -ceq "APPROVE") {
                    try {
                        $checkResponse = Invoke-RestMethod `
                            -Method Post `
                            -Uri "$InfraForgeURL/api/servers/$infraForgeServerID/check?approveHostKey=true" `
                            -WebSession $infraForgeSession `
                            -Headers $apiHeaders
                        if ($checkResponse.check.ok) {
                            $healthCheckResult = "passed"
                            $hostKeyApprovalRequired = $false
                        }
                        else {
                            $healthCheckResult = "failed"
                        }
                    }
                    catch {
                        $healthCheckResult = "failed: $(Get-InfraForgeErrorMessage $_)"
                    }
                }
                else {
                    $healthCheckResult = "host_key_approval_required"
                    $hostKeyApprovalRequired = $true
                }
            }
            else {
                $healthCheckResult = "failed: $checkError"
            }
        }
    }
}
catch {
    $registrationResult = "failed"
    $registrationFailure = Get-InfraForgeErrorMessage $_
    if ($registrationFailure -eq "InfraForge API request failed." -and $_.Exception.Message) {
        $registrationFailure = $_.Exception.Message
    }
    Write-Warning "Remote provisioning completed, but InfraForge registration did not complete: $registrationFailure"
}
finally {
    $csrfToken = $null
    $apiHeaders = $null
    $loginResult = $null
    $infraForgeSession = $null
}

Write-Host
Write-Host "InfraForge provisioning summary"
Write-Host "  Server name: $ServerName"
Write-Host "  Host and port: $ServerAddress`:$SshPort"
Write-Host "  Linux username: $ReadOnlyUsername"
Write-Host "  Provisioning result: $provisioningResult"
Write-Host "  InfraForge server ID: $(if ($null -eq $infraForgeServerID) { 'not assigned' } else { $infraForgeServerID })"
Write-Host "  InfraForge registration result: $registrationResult"
Write-Host "  Health-check result: $healthCheckResult"
Write-Host "  Host-key approval still required: $hostKeyApprovalRequired"
Write-Host "  MCP access enabled: $enableForMCP"

if ($null -ne $registrationFailure) {
    throw "Linux provisioning completed, but InfraForge registration failed. Correct the reported API issue and safely rerun this script."
}
}
finally {
    if ($null -ne $newPasswordSecure) {
        $newPasswordSecure.Dispose()
        $newPasswordSecure = $null
    }
    if ($null -ne $adminPasswordSecure) {
        $adminPasswordSecure.Dispose()
        $adminPasswordSecure = $null
    }
    $passwordBase64 = $null
    $sudoPasswordBase64 = $null
    $adminPassword = $null
    $monitorPassword = $null
    $csrfToken = $null
    $apiHeaders = $null
}
