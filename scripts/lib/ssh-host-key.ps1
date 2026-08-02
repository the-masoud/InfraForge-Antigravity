Set-StrictMode -Version Latest

function Invoke-NativeProcessCapture {
    param(
        [Parameter(Mandatory)][string]$FileName,
        [Parameter(Mandatory)][string]$Arguments,
        [AllowNull()][string]$StandardInput
    )

    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = $FileName
    $startInfo.Arguments = $Arguments
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $startInfo.RedirectStandardInput = $null -ne $StandardInput

    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $startInfo
    try {
        if (-not $process.Start()) {
            throw "Could not start native process: $FileName"
        }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        if ($null -ne $StandardInput) {
            $process.StandardInput.Write($StandardInput)
            $process.StandardInput.Close()
        }
        $process.WaitForExit()
        return [pscustomobject]@{
            ExitCode = $process.ExitCode
            StdOut = $stdoutTask.GetAwaiter().GetResult()
            StdErr = $stderrTask.GetAwaiter().GetResult()
        }
    }
    finally {
        $process.Dispose()
    }
}

function Resolve-SSHKeyScanResult {
    param(
        [Parameter(Mandatory)][string]$ServerAddress,
        [Parameter(Mandatory)][ValidateRange(1, 65535)][int]$Port,
        [AllowEmptyString()][string]$StdOut,
        [AllowEmptyString()][string]$StdErr,
        [Parameter(Mandatory)][int]$ExitCode
    )

    if ($ServerAddress -notmatch '^[A-Za-z0-9._:-]+$') {
        throw "ServerAddress contains unsupported characters."
    }

    $expectedHosts = if ($Port -eq 22) {
        @($ServerAddress, "[$ServerAddress]:22")
    }
    else {
        @("[$ServerAddress]:$Port")
    }
    $records = @()
    foreach ($rawLine in ($StdOut -split "\r?\n")) {
        $line = $rawLine.Trim()
        if ([string]::IsNullOrWhiteSpace($line) -or $line.StartsWith("#")) {
            continue
        }
        if ($line -notmatch '^(?<host>\S+)\s+(?<type>\S+)\s+(?<key>[A-Za-z0-9+/]+={0,3})(?:\s+.*)?$') {
            continue
        }
        $recordHost = $Matches.host
        $recordType = $Matches.type
        $recordKey = $Matches.key
        $hostMatches = $false
        foreach ($expectedHost in $expectedHosts) {
            if ($recordHost.Equals($expectedHost, [StringComparison]::OrdinalIgnoreCase)) {
                $hostMatches = $true
                break
            }
        }
        if (-not $hostMatches) {
            continue
        }
        if ($recordType -notmatch '^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)$') {
            continue
        }
        try {
            $decodedKey = [Convert]::FromBase64String($recordKey)
            if ($decodedKey.Length -lt 16) {
                continue
            }
        }
        catch {
            continue
        }
        $records += [pscustomobject]@{
            Host = $recordHost
            KeyType = $recordType
            Key = $recordKey
            Line = "$recordHost $recordType $recordKey"
        }
    }

    $diagnostic = $StdErr.Trim()
    if ($diagnostic.Length -gt 2000) {
        $diagnostic = $diagnostic.Substring(0, 2000) + "..."
    }
    if ($ExitCode -ne 0) {
        if ([string]::IsNullOrWhiteSpace($diagnostic)) {
            $diagnostic = "no diagnostic output"
        }
        throw "ssh-keyscan failed with exit code $ExitCode`: $diagnostic"
    }
    if ($records.Count -eq 0) {
        if ([string]::IsNullOrWhiteSpace($diagnostic)) {
            $diagnostic = "no diagnostic output"
        }
        throw "ssh-keyscan returned no valid host keys for $ServerAddress`:$Port. Diagnostic: $diagnostic"
    }

    return @(
        $records |
            Sort-Object `
                @{ Expression = {
                    if ($_.KeyType -eq "ssh-ed25519") { 0 }
                    elseif ($_.KeyType -like "ecdsa-*") { 1 }
                    elseif ($_.KeyType -eq "ssh-rsa") { 2 }
                    else { 3 }
                } }, `
                KeyType, Key -Unique
    )
}

function Get-SSHHostKeyRecords {
    param(
        [Parameter(Mandatory)][string]$SSHKeyScanPath,
        [Parameter(Mandatory)][string]$ServerAddress,
        [Parameter(Mandatory)][ValidateRange(1, 65535)][int]$Port
    )

    $result = Invoke-NativeProcessCapture `
        -FileName $SSHKeyScanPath `
        -Arguments "-T 10 -p $Port $ServerAddress" `
        -StandardInput $null
    return Resolve-SSHKeyScanResult `
        -ServerAddress $ServerAddress `
        -Port $Port `
        -StdOut $result.StdOut `
        -StdErr $result.StdErr `
        -ExitCode $result.ExitCode
}

function Get-SSHHostKeyFingerprint {
    param(
        [Parameter(Mandatory)][string]$SSHKeygenPath,
        [Parameter(Mandatory)][string]$PublicKeyRecord
    )

    $result = Invoke-NativeProcessCapture `
        -FileName $SSHKeygenPath `
        -Arguments "-lf -" `
        -StandardInput ($PublicKeyRecord + [Environment]::NewLine)
    if ($result.ExitCode -ne 0 -or [string]::IsNullOrWhiteSpace($result.StdOut)) {
        $diagnostic = $result.StdErr.Trim()
        if ([string]::IsNullOrWhiteSpace($diagnostic)) {
            $diagnostic = "no diagnostic output"
        }
        throw "ssh-keygen could not calculate a fingerprint: $diagnostic"
    }
    return $result.StdOut.Trim()
}
