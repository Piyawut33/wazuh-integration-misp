################################
## Script to remove malicious for detection in ioc in misp
################################

# Read the Alert that triggered the Active Response in manager and convert to Array
$INPUT_JSON = Read-Host
$INPUT_ARRAY = $INPUT_JSON | ConvertFrom-Json 
$INPUT_ARRAY = $INPUT_ARRAY | ConvertFrom-Json
$ErrorActionPreference = "SilentlyContinue"

$command = $INPUT_ARRAY."command"
$hostip = (Get-WmiObject -Class Win32_NetworkAdapterConfiguration | where {$_.DHCPEnabled -ne $null -and $_.DefaultIPGateway -ne $null}).IPAddress | Select-Object -First 1
$destinationDomain = $INPUT_ARRAY."parameters"."alert"."data"."misp"."value"
$IOCtype = $INPUT_ARRAY."parameters"."alert"."data"."misp"."type"
$IOCdescription = $INPUT_ARRAY."parameters"."alert"."data"."misp"."source"."description"

# Check if it is an IP address, domain, or hash based on IOCtype
if ($IOCtype -eq 'ip' -or $IOCtype -eq 'ip-src' -or $IOCtype -eq 'ip-dst') {
    # It is an IP address
    $resolvedIPs = @($destinationDomain)

    if ($resolvedIPs) {
        foreach ($ip in $resolvedIPs) {
            $existingRule = Get-NetFirewallRule -DisplayName "Wazuh Active Response - $ip" -ErrorAction SilentlyContinue
            if ($command -eq 'add' -AND $ip -ne '127.0.0.1' -And $ip -ne '0.0.0.0' -And $ip -ne $hostip -AND -not $existingRule) {
                New-NetFirewallRule -DisplayName "Wazuh Active Response - $ip" -Direction Outbound -LocalPort Any -Protocol Any -Action Block -RemoteAddress $ip
                echo "$ip added to blocklist via Windows Firewall" | ConvertTo-Json -Compress | Out-File -width 2000 C:\"Program Files (x86)\"\\ossec-agent\\active-response\\active-responses.log -Append
            } elseif ($command -eq 'delete' -AND $ip -ne '127.0.0.1' -And $ip -ne '0.0.0.0' -And $ip -ne $hostip -AND $existingRule) {
                Remove-NetFirewallRule -DisplayName "Wazuh Active Response - $ip"
                echo "$ip removed from blocklist via Windows Firewall" | ConvertTo-Json -Compress | Out-File -width 2000 C:\"Program Files (x86)\"\\ossec-agent\\active-response\\active-responses.log -Append
            }
        }
    } else {
        echo "Failed to resolve domain $destinationDomain" | ConvertTo-Json -Compress | Out-File -width 2000 C:\"Program Files (x86)\"\\ossec-agent\\active-response\\active-responses.log -Append -Encoding ascii
    }

} elseif ($IOCtype -eq 'domain') {
    # Add domain to hosts file and resolve to 127.0.0.1
    $hostsPath = "C:\\Windows\\System32\\drivers\\etc\\hosts"
    $hostEntry = "127.0.0.1`t$destinationDomain"

    if (-not (Select-String -Path $hostsPath -Pattern "^127\.0\.0\.1`t$destinationDomain$" -Quiet)) {
        Add-Content -Path $hostsPath -Value $hostEntry
        echo "$destinationDomain added to hosts file with 127.0.0.1" | ConvertTo-Json -Compress | Out-File -width 2000 C:\"Program Files (x86)\"\\ossec-agent\\active-response\\active-responses.log -Append
    }
} elseif ($IOCtype -eq 'md5' -or $IOCtype -eq 'sha1' -or $IOCtype -eq 'sha256') {
    # Handle hash types (md5, sha1, sha256)
    # Extract path from IOCdescription if it contains hash type
    $pathPattern = "[C-Z]:.*?(?=\sFileCreate)"
    $pathMatches = [regex]::Matches($IOCdescription, $pathPattern) | Select-Object -First 1
    $resolvedPath = if ($pathMatches) { $pathMatches.Value } else { "Path not found in description" }

    # Delete the file at resolvedPath
    if (Test-Path $resolvedPath) {
        Remove-Item -Path $resolvedPath -Force
        echo "File $resolvedPath deleted" | ConvertTo-Json -Compress | Out-File -width 2000 C:\"Program Files (x86)\"\\ossec-agent\\active-response\\active-responses.log -Append
    } else {
        echo "File $resolvedPath not found" | ConvertTo-Json -Compress | Out-File -width 2000 C:\"Program Files (x86)\"\\ossec-agent\\active-response\\active-responses.log -Append
    }
}
