<#
.SYNOPSIS
    Spider - Interactive threat intelligence lookup tool.

.DESCRIPTION
    Queries VirusTotal, AbuseIPDB, and IPQualityScore for information on
    IP addresses, domains, URLs, and file hashes. Menu-driven so you pick
    the artifact type and source(s) per run, or load a list from a file.

.NOTES
    Set your API keys with the 'keys' command, or set them as environment
    variables before running:
        $env:VT_API_KEY, $env:ABUSEIPDB_API_KEY, $env:IPQS_API_KEY
#>

# ============================================================
# THEME - green-on-black terminal look
# ============================================================
$Global:ThemeBorder  = "DarkGreen"
$Global:ThemeText    = "Green"
$Global:Mode         = "Simple"   # "Simple" (plain verdicts, non-technical) or "Advanced" (full technical detail)
$Global:ThemeAccent  = "White"
$Global:BoxWidth     = 60

function Initialize-Theme {
    try {
        $Host.UI.RawUI.BackgroundColor = "Black"
        $Host.UI.RawUI.ForegroundColor = "Green"
        Clear-Host
    } catch {
        # Some hosts (ISE, certain terminals) don't allow changing these - ignore and continue
    }
}

function Write-BoxTop {
    param([int]$Width = $Global:BoxWidth)
    Write-Host ("+" + ("=" * ($Width - 2)) + "+") -ForegroundColor $Global:ThemeBorder
}

function Write-BoxBottom {
    param([int]$Width = $Global:BoxWidth)
    Write-Host ("+" + ("=" * ($Width - 2)) + "+") -ForegroundColor $Global:ThemeBorder
}

function Write-BoxDivider {
    param([int]$Width = $Global:BoxWidth)
    Write-Host ("+" + ("-" * ($Width - 2)) + "+") -ForegroundColor $Global:ThemeBorder
}

function Write-BoxLine {
    param(
        [string]$Text = "",
        [string]$Color = $Global:ThemeText,
        [int]$Width = $Global:BoxWidth,
        [switch]$Center
    )
    $inner = $Width - 4
    if ($Text.Length -gt $inner) { $Text = $Text.Substring(0, $inner) }
    if ($Center) {
        $pad = [Math]::Max(0, ($inner - $Text.Length))
        $left = [Math]::Floor($pad / 2)
        $right = $pad - $left
        $content = (" " * $left) + $Text + (" " * $right)
    } else {
        $content = $Text.PadRight($inner)
    }
    Write-Host "| " -ForegroundColor $Global:ThemeBorder -NoNewline
    Write-Host $content -ForegroundColor $Color -NoNewline
    Write-Host " |" -ForegroundColor $Global:ThemeBorder
}

function Write-Field {
    param(
        [string]$Label,
        [string]$Value,
        [string]$Color = $Global:ThemeText
    )
    $paddedLabel = ($Label + ":").PadRight(16)
    Write-Host "  $paddedLabel" -ForegroundColor DarkGreen -NoNewline
    Write-Host " $Value" -ForegroundColor $Color
}

function Show-Banner {
    Write-Host ""
    Write-Host '        /\  /\        /\  /\        ' -ForegroundColor DarkGreen
    Write-Host '       (  \/  )      (  \/  )        ' -ForegroundColor DarkGreen
    Write-Host '     .--\    /--.  .--\    /--.       ' -ForegroundColor DarkGreen
    Write-Host '    ( (  \  /  ) )( (  \  /  ) )      ' -ForegroundColor DarkGreen
    Write-Host '     \ \  \/  / /  \ \  \/  / /       ' -ForegroundColor DarkGreen
    Write-Host '      \_\    /_/    \_\    /_/        ' -ForegroundColor DarkGreen
    Write-Host ""
    Write-Host "  ####  ####   #####  ####   #####  #### " -ForegroundColor Green
    Write-Host "  #      #   #    #    #   #  #      #   #" -ForegroundColor Green
    Write-Host "   ###   ####     #    #   #  ####   #### " -ForegroundColor Green
    Write-Host "      #  #        #    #   #  #      #  # " -ForegroundColor Green
    Write-Host "  ####   #      #####  ####   #####  #   #" -ForegroundColor Green
    Write-Host ""
    Write-Host "        [ threat intel recon tool - VT / AbuseIPDB / IPQS ]" -ForegroundColor DarkGreen
    Write-Host ""
}

Initialize-Theme

# ============================================================
# CONFIG - API Keys
# ============================================================
$ConfigDir  = Join-Path $env:USERPROFILE ".spider"
$ConfigPath = Join-Path $ConfigDir "config.json"

function ConvertTo-CleanKey {
    param([string]$Key)
    if (-not $Key) { return "" }
    $clean = $Key -replace '[\x00-\x1F\x7F]', ''
    return $clean.Trim()
}

$script:Keys = @{
    VT    = ConvertTo-CleanKey $(if ($env:VT_API_KEY)        { $env:VT_API_KEY }        else { "" })
    Abuse = ConvertTo-CleanKey $(if ($env:ABUSEIPDB_API_KEY) { $env:ABUSEIPDB_API_KEY } else { "" })
    IPQS  = ConvertTo-CleanKey $(if ($env:IPQS_API_KEY)      { $env:IPQS_API_KEY }      else { "" })
}

function Get-SpiderKey {
    param([ValidateSet('VT','Abuse','IPQS')][string]$Name)
    return $script:Keys[$Name]
}

function Set-SpiderKey {
    param([string]$Name, [string]$Value)
    $script:Keys[$Name] = ConvertTo-CleanKey $Value
}

function Clear-SpiderKeys {
    $script:Keys = @{ VT = ""; Abuse = ""; IPQS = "" }
    [GC]::Collect()
}

function Hide-Secrets {
    param([string]$Text)
    if (-not $Text) { return $Text }
    foreach ($k in $script:Keys.Values) {
        if ($k) { $Text = $Text.Replace($k, '***') }
    }
    return $Text
}

function Protect-ApiKey {
    # Encrypts a plaintext string using Windows DPAPI (current user + machine)
    param([string]$PlainText)
    if (-not $PlainText) { return "" }
    $secure = ConvertTo-SecureString -String $PlainText -AsPlainText -Force
    return ConvertFrom-SecureString -SecureString $secure
}

function Unprotect-ApiKey {
    # Decrypts a DPAPI-encrypted string back to plaintext
    param([string]$EncryptedText)
    if (-not $EncryptedText) { return "" }
    try {
        $secure = ConvertTo-SecureString -String $EncryptedText
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
        try {
            return [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        } finally {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
    } catch {
        Write-Host "Warning: could not decrypt saved key (config may be from a different user/machine)." -ForegroundColor Yellow
        return ""
    }
}

function Save-ApiKeysToDisk {
    if (-not (Test-Path $ConfigDir)) {
        New-Item -ItemType Directory -Path $ConfigDir -Force | Out-Null
    }
    $configObject = [PSCustomObject]@{
        VtApiKey     = Protect-ApiKey -PlainText $script:Keys.VT
        AbuseIpdbKey = Protect-ApiKey -PlainText $script:Keys.Abuse
        IpqsApiKey   = Protect-ApiKey -PlainText $script:Keys.IPQS
    }
    $configObject | ConvertTo-Json | Set-Content -Path $ConfigPath -Encoding UTF8
    Write-Host "Keys saved to $ConfigPath (encrypted for your Windows account)." -ForegroundColor Green
}

function Load-ApiKeysFromDisk {
    if (-not (Test-Path $ConfigPath)) { return }
    try {
        $loaded = Get-Content -Path $ConfigPath -Raw | ConvertFrom-Json
        if ($loaded.VtApiKey)     { $script:Keys.VT    = ConvertTo-CleanKey (Unprotect-ApiKey -EncryptedText $loaded.VtApiKey) }
        if ($loaded.AbuseIpdbKey) { $script:Keys.Abuse = ConvertTo-CleanKey (Unprotect-ApiKey -EncryptedText $loaded.AbuseIpdbKey) }
        if ($loaded.IpqsApiKey)   { $script:Keys.IPQS  = ConvertTo-CleanKey (Unprotect-ApiKey -EncryptedText $loaded.IpqsApiKey) }
    } catch {
        Write-Host "Warning: could not read saved config at $ConfigPath. $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

Load-ApiKeysFromDisk

# ============================================================
# API KEY MANAGEMENT
# ============================================================

function Get-MaskedKey {
    param([string]$Key)
    if (-not $Key) { return "(not set)" }
    return "************ (set)"
}

function Show-ApiKeyStatus {
    Write-Host ""
    Write-BoxTop
    Write-BoxLine "API KEY STATUS" -Color $Global:ThemeAccent -Center
    Write-BoxDivider
    Write-BoxLine ("[1] VirusTotal      $(Get-MaskedKey (Get-SpiderKey 'VT'))")
    Write-BoxLine ("[2] AbuseIPDB       $(Get-MaskedKey (Get-SpiderKey 'Abuse'))")
    Write-BoxLine ("[3] IPQualityScore  $(Get-MaskedKey (Get-SpiderKey 'IPQS'))")
    Write-BoxBottom
    Write-Host "  config: $ConfigPath" -ForegroundColor DarkGreen
}

function Set-ApiKeys {
    $editing = $true
    while ($editing) {
        Show-ApiKeyStatus
        Write-Host ""
        Write-Host "  [1] Set VirusTotal key"      -ForegroundColor Green
        Write-Host "  [2] Set AbuseIPDB key"        -ForegroundColor Green
        Write-Host "  [3] Set IPQualityScore key"   -ForegroundColor Green
        Write-Host "  [4] Save keys to disk (persist across runs)" -ForegroundColor Green
        Write-Host "  [5] Clear saved config file"  -ForegroundColor Green
        Write-Host "  [B] Back to main menu"        -ForegroundColor DarkGreen
        $choice = Read-Host "`n> Choice"

        switch ($choice) {
            "1" {
                $secure = Read-Host "Enter VirusTotal API key" -AsSecureString
                Set-SpiderKey -Name 'VT' -Value (ConvertFrom-SecureStringToPlainText -Secure $secure)
                Write-Host "VirusTotal key updated (in memory - choose option 4 to save)." -ForegroundColor Green
            }
            "2" {
                $secure = Read-Host "Enter AbuseIPDB API key" -AsSecureString
                Set-SpiderKey -Name 'Abuse' -Value (ConvertFrom-SecureStringToPlainText -Secure $secure)
                Write-Host "AbuseIPDB key updated (in memory - choose option 4 to save)." -ForegroundColor Green
            }
            "3" {
                $secure = Read-Host "Enter IPQualityScore API key" -AsSecureString
                Set-SpiderKey -Name 'IPQS' -Value (ConvertFrom-SecureStringToPlainText -Secure $secure)
                Write-Host "IPQualityScore key updated (in memory - choose option 4 to save)." -ForegroundColor Green
            }
            "4" { Save-ApiKeysToDisk }
            "5" {
                if (Test-Path $ConfigPath) {
                    Remove-Item -Path $ConfigPath -Force
                    Write-Host "Saved config removed." -ForegroundColor Green
                } else {
                    Write-Host "No saved config file to remove." -ForegroundColor Yellow
                }
            }
            "B" { $editing = $false }
            "b" { $editing = $false }
            default { Write-Host "Invalid choice." -ForegroundColor Red }
        }
    }
}

function ConvertFrom-SecureStringToPlainText {
    param([System.Security.SecureString]$Secure)
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Secure)
    try {
        return [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    } finally {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
}

# ============================================================
# HELPERS
# ============================================================


function Write-Section {
    param([string]$Title)
    Write-Host ""
    Write-BoxDivider
    Write-BoxLine $Title -Color $Global:ThemeAccent
    Write-BoxDivider
}

function ConvertTo-UrlSafeBase64NoPadding {
    # VirusTotal v3 requires the URL id to be base64url-encoded, no '=' padding
    param([string]$InputString)
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($InputString)
    $b64 = [Convert]::ToBase64String($bytes)
    $b64 = $b64.Replace('+','-').Replace('/','_').TrimEnd('=')
    return $b64
}

function Invoke-SafeRestMethod {
    param(
        [string]$Uri,
        [hashtable]$Headers,
        [string]$Label
    )
    $script:LastStatusCode = $null
    try {
        $result = Invoke-RestMethod -Uri $Uri -Method Get -Headers $Headers -ErrorAction Stop
        $script:LastStatusCode = 200
        return $result
    } catch {
        $msg = Hide-Secrets $_.Exception.Message
        if ($_.Exception.Response) {
            $script:LastStatusCode = [int]$_.Exception.Response.StatusCode.value__
            if ($script:LastStatusCode -eq 404) {
                # 404 from VT/IPQS/AbuseIPDB usually means "never seen this artifact before",
                # not a real error - let the caller decide how to present that
                Write-Host "[$Label] Not found (HTTP 404) - no prior record for this artifact." -ForegroundColor Yellow
            } else {
                Write-Host "[$Label] Request failed (HTTP $($script:LastStatusCode)): $msg" -ForegroundColor Red
            }
        } else {
            # No HTTP response at all - likely a connection/TLS/DNS failure rather than an API error
            Write-Host "[$Label] Request failed (no response - connection/TLS/DNS issue?): $msg" -ForegroundColor Red
        }
        return $null
    }
}

# ============================================================
# VIRUSTOTAL LOOKUPS
# ============================================================

function Get-VtHeaders {
    return @{ "x-apikey" = (Get-SpiderKey 'VT') }
}

function Get-VtIpReport {
    param([string]$Ip)
    if (-not (Get-SpiderKey 'VT')) { Write-Host "No VT API key set, skipping VirusTotal." -ForegroundColor Yellow; return }
    $uri = "https://www.virustotal.com/api/v3/ip_addresses/$Ip"
    $resp = Invoke-SafeRestMethod -Uri $uri -Headers (Get-VtHeaders) -Label "VT-IP"
    if (-not $resp -or -not $resp.data) { Write-Host "No VT data for $Ip" -ForegroundColor Yellow; return }

    $attr = $resp.data.attributes
    $stats = $attr.last_analysis_stats

    if ($Global:Mode -eq "Advanced") {
        Write-Section "VIRUSTOTAL :: IP $Ip"
        Write-Field "Malicious"  $stats.malicious  -Color $(if ($stats.malicious -gt 0) {"Red"} else {"Green"})
        Write-Field "Suspicious" $stats.suspicious
        Write-Field "Harmless"   $stats.harmless
        Write-Field "Undetected" $stats.undetected
        Write-Field "Country"    $attr.country
        Write-Field "AS Owner"   $attr.as_owner
        Write-Field "ASN"        $attr.asn
        Write-Field "Reputation" $attr.reputation
        if ($attr.tags) { Write-Field "Tags" ($attr.tags -join ', ') }
    }

    return @{
        VT_Malicious     = $stats.malicious
        VT_Suspicious    = $stats.suspicious
        VT_TotalEngines  = ($stats.malicious + $stats.suspicious + $stats.harmless + $stats.undetected)
        VT_Country       = $attr.country
        VT_ASOwner       = $attr.as_owner
        VT_Reputation    = $attr.reputation
    }
}

function Get-VtDomainReport {
    param([string]$Domain)
    if (-not (Get-SpiderKey 'VT')) { Write-Host "No VT API key set, skipping VirusTotal." -ForegroundColor Yellow; return }
    $uri = "https://www.virustotal.com/api/v3/domains/$Domain"
    $resp = Invoke-SafeRestMethod -Uri $uri -Headers (Get-VtHeaders) -Label "VT-Domain"
    if (-not $resp -or -not $resp.data) {
        if ($script:LastStatusCode -eq 404) {
            if ($Global:Mode -eq "Advanced") {
                Write-Section "VIRUSTOTAL :: DOMAIN $Domain"
                Write-Field "Status" "NOT IN DATABASE" -Color Yellow
            }
            return @{ VT_Unknown = $true }
        }
        Write-Host "No VT data for $Domain" -ForegroundColor Yellow
        return
    }

    $attr = $resp.data.attributes
    $stats = $attr.last_analysis_stats

    if ($Global:Mode -eq "Advanced") {
        Write-Section "VIRUSTOTAL :: DOMAIN $Domain"
        Write-Field "Malicious"  $stats.malicious -Color $(if ($stats.malicious -gt 0) {"Red"} else {"Green"})
        Write-Field "Suspicious" $stats.suspicious
        Write-Field "Harmless"   $stats.harmless
        Write-Field "Undetected" $stats.undetected
        Write-Field "Reputation" $attr.reputation
        Write-Field "Created"    $(if ($attr.creation_date) { [DateTimeOffset]::FromUnixTimeSeconds($attr.creation_date).UtcDateTime } else { 'N/A' })
        if ($attr.categories) {
            Write-Field "Categories" ""
            $attr.categories.PSObject.Properties | ForEach-Object { Write-Host "      $($_.Name): $($_.Value)" -ForegroundColor Green }
        }
    }

    return @{
        VT_Malicious    = $stats.malicious
        VT_Suspicious   = $stats.suspicious
        VT_TotalEngines = ($stats.malicious + $stats.suspicious + $stats.harmless + $stats.undetected)
        VT_Reputation   = $attr.reputation
    }
}

function Get-VtUrlReport {
    param([string]$Url)
    if (-not (Get-SpiderKey 'VT')) { Write-Host "No VT API key set, skipping VirusTotal." -ForegroundColor Yellow; return }
    $urlId = ConvertTo-UrlSafeBase64NoPadding -InputString $Url
    $uri = "https://www.virustotal.com/api/v3/urls/$urlId"
    $resp = Invoke-SafeRestMethod -Uri $uri -Headers (Get-VtHeaders) -Label "VT-URL"
    if (-not $resp -or -not $resp.data) {
        if ($script:LastStatusCode -eq 404) {
            if ($Global:Mode -eq "Advanced") {
                Write-Section "VIRUSTOTAL :: URL $Url"
                Write-Field "Status" "NOT IN DATABASE" -Color Yellow
            }
            return @{ VT_Unknown = $true }
        }
        Write-Host "No existing VT report for $Url (not yet scanned)." -ForegroundColor Yellow
        return
    }

    $attr = $resp.data.attributes
    $stats = $attr.last_analysis_stats

    if ($Global:Mode -eq "Advanced") {
        Write-Section "VIRUSTOTAL :: URL $Url"
        Write-Field "Malicious"  $stats.malicious -Color $(if ($stats.malicious -gt 0) {"Red"} else {"Green"})
        Write-Field "Suspicious" $stats.suspicious
        Write-Field "Harmless"   $stats.harmless
        Write-Field "Undetected" $stats.undetected
        Write-Field "Final URL"  $attr.last_final_url
        Write-Field "Title"      $attr.title
    }

    return @{
        VT_Malicious    = $stats.malicious
        VT_Suspicious   = $stats.suspicious
        VT_TotalEngines = ($stats.malicious + $stats.suspicious + $stats.harmless + $stats.undetected)
        VT_FinalURL     = $attr.last_final_url
    }
}

function Get-VtHashReport {
    param([string]$Hash)
    if (-not (Get-SpiderKey 'VT')) { Write-Host "No VT API key set, skipping VirusTotal." -ForegroundColor Yellow; return }
    $uri = "https://www.virustotal.com/api/v3/files/$Hash"
    $resp = Invoke-SafeRestMethod -Uri $uri -Headers (Get-VtHeaders) -Label "VT-Hash"

    if (-not $resp -or -not $resp.data) {
        if ($script:LastStatusCode -eq 404) {
            # This does NOT mean the file is safe - it means nobody has ever submitted
            # this exact file to VirusTotal before. Brand-new/custom malware looks
            # identical to this from VT's perspective. Flag as unknown, not clean.
            if ($Global:Mode -eq "Advanced") {
                Write-Section "VIRUSTOTAL :: HASH $Hash"
                Write-Field "Status" "NOT IN DATABASE" -Color Yellow
            }
            return @{ VT_Unknown = $true; SHA256 = $Hash }
        }
        Write-Host "No VT data for $Hash" -ForegroundColor Yellow
        return
    }

    $attr = $resp.data.attributes
    $stats = $attr.last_analysis_stats

    if ($Global:Mode -eq "Advanced") {
        Write-Section "VIRUSTOTAL :: HASH $Hash"
        Write-Field "Malicious"  $stats.malicious -Color $(if ($stats.malicious -gt 0) {"Red"} else {"Green"})
        Write-Field "Suspicious" $stats.suspicious
        Write-Field "Harmless"   $stats.harmless
        Write-Field "Undetected" $stats.undetected
        Write-Field "Type"       $attr.type_description
        Write-Field "Size"       "$($attr.size) bytes"
        Write-Field "MD5"        $attr.md5
        Write-Field "SHA1"       $attr.sha1
        Write-Field "SHA256"     $attr.sha256
        if ($attr.names) { Write-Field "Known names" ($attr.names -join ', ') }
    }

    return @{
        VT_Malicious    = $stats.malicious
        VT_Suspicious   = $stats.suspicious
        VT_TotalEngines = ($stats.malicious + $stats.suspicious + $stats.harmless + $stats.undetected)
        VT_Type         = $attr.type_description
        MD5             = $attr.md5
        SHA1            = $attr.sha1
        SHA256          = $attr.sha256
    }
}

# ============================================================
# ABUSEIPDB LOOKUP (IP reputation)
# ============================================================

function Get-AbuseIpdbReport {
    param([string]$Ip)
    $key = Get-SpiderKey 'Abuse'
    if (-not $key) { Write-Host "No AbuseIPDB API key set, skipping." -ForegroundColor Yellow; return }
    $headers = @{ "Key" = $key; "Accept" = "application/json" }
    $uri = "https://api.abuseipdb.com/api/v2/check?ipAddress=$Ip&maxAgeInDays=90&verbose=true"
    $resp = Invoke-SafeRestMethod -Uri $uri -Headers $headers -Label "AbuseIPDB"
    if (-not $resp -or -not $resp.data) { Write-Host "No AbuseIPDB data for $Ip" -ForegroundColor Yellow; return }

    $d = $resp.data

    if ($Global:Mode -eq "Advanced") {
        Write-Section "ABUSEIPDB :: $Ip"
        Write-Field "Abuse Score"   "$($d.abuseConfidenceScore)%" -Color $(if ($d.abuseConfidenceScore -gt 50) {"Red"} elseif ($d.abuseConfidenceScore -gt 0) {"Yellow"} else {"Green"})
        Write-Field "Total Reports" $d.totalReports
        Write-Field "Country"       $d.countryCode
        Write-Field "ISP"           $d.isp
        Write-Field "Domain"        $d.domain
        Write-Field "Whitelisted"   $d.isWhitelisted
        Write-Field "Usage Type"    $d.usageType
        Write-Field "Last Reported" $d.lastReportedAt
    }

    return @{
        Abuse_Score   = $d.abuseConfidenceScore
        Abuse_Reports = $d.totalReports
        Abuse_ISP     = $d.isp
    }
}

# ============================================================
# IPQUALITYSCORE LOOKUP (VPN / proxy / fraud detection)
# ============================================================

function Invoke-IpqsRequest {
    param(
        [ValidateSet('ip','url')][string]$Kind,
        [string]$Target,
        [string]$Query,
        [string]$Label
    )
    $key = Get-SpiderKey 'IPQS'

    if ($Kind -eq 'ip') {
        $headerUri = "https://www.ipqualityscore.com/api/json/ip/$Target`?$Query"
        $pathUri   = "https://www.ipqualityscore.com/api/json/ip/$key/$Target`?$Query"
    } else {
        $enc = [Uri]::EscapeDataString($Target)
        $headerUri = "https://www.ipqualityscore.com/api/json/url?url=$enc&$Query"
        $pathUri   = "https://www.ipqualityscore.com/api/json/url/$key/$enc`?$Query"
    }

    $resp = Invoke-SafeRestMethod -Uri $headerUri -Headers @{ "IPQS-KEY" = $key } -Label $Label
    if ($resp -and $resp.success -ne $false) { return $resp }

    if ($resp -and $resp.message -match 'credit|quota|limit') { return $resp }

    return (Invoke-SafeRestMethod -Uri $pathUri -Headers @{} -Label $Label)
}

function Get-IpqsReport {
    param([string]$Ip)
    if (-not (Get-SpiderKey 'IPQS')) {
        Write-Host "[IPQS] No API key set (skipping)." -ForegroundColor Yellow
        return
    }

    Write-Host "[IPQS] Querying for $Ip ..." -ForegroundColor DarkGreen
    $resp = Invoke-IpqsRequest -Kind ip -Target $Ip -Query "strictness=1&allow_public_access_points=true" -Label "IPQS"

    if (-not $resp) {
        Write-Host "[IPQS] No response object returned (request likely failed - see error above, if any)." -ForegroundColor Red
        return
    }

    # Always show raw success/message so failures are visible no matter the mode
    Write-Host "[IPQS] success=$($resp.success)  message=$($resp.message)" -ForegroundColor DarkGreen

    if ($resp.success -eq $false) {
        Write-Host "[IPQS] API reported failure for $Ip`: $($resp.message)" -ForegroundColor Red
        return
    }

    if ($Global:Mode -eq "Advanced") {
        Write-Section "IPQUALITYSCORE :: $Ip"
        Write-Field "Fraud Score"      $resp.fraud_score -Color $(if ($resp.fraud_score -gt 75) {"Red"} elseif ($resp.fraud_score -gt 40) {"Yellow"} else {"Green"})
        Write-Field "VPN"              $resp.vpn -Color $(if ($resp.vpn) {"Yellow"} else {"Green"})
        Write-Field "Proxy"            $resp.proxy -Color $(if ($resp.proxy) {"Yellow"} else {"Green"})
        Write-Field "Tor"              $resp.tor -Color $(if ($resp.tor) {"Red"} else {"Green"})
        Write-Field "Recent Abuse"     $resp.recent_abuse -Color $(if ($resp.recent_abuse) {"Red"} else {"Green"})
        Write-Field "Bot Status"       $resp.bot_status
        Write-Field "Connection Type"  $resp.connection_type
        Write-Field "ISP"              $resp.ISP
        Write-Field "Country"          $resp.country_code
        Write-Field "ASN"              $resp.ASN
        Write-Field "Organization"     $resp.organization
        Write-Field "Host"             $resp.host
        Write-Field "Mobile"           $resp.mobile
        Write-Field "Active VPN"       $resp.active_vpn
        Write-Field "Active Tor"       $resp.active_tor
        Write-Field "Abuse Velocity"   $resp.abuse_velocity
    }

    return @{
        IPQS_FraudScore = $resp.fraud_score
        IPQS_VPN        = $resp.vpn
        IPQS_Proxy      = $resp.proxy
        IPQS_Tor        = $resp.tor
    }
}

function Get-IpqsUrlReport {
    param([string]$Url)
    if (-not (Get-SpiderKey 'IPQS')) {
        Write-Host "[IPQS] No API key set (skipping)." -ForegroundColor Yellow
        return
    }

    Write-Host "[IPQS] Querying URL scanner for $Url ..." -ForegroundColor DarkGreen
    # strictness=0 is the lowest/cheapest tier - higher values consume more credits
    # per request for deeper checks, which can exhaust a limited credit balance fast.
    $resp = Invoke-IpqsRequest -Kind url -Target $Url -Query "strictness=0" -Label "IPQS-URL"

    if (-not $resp) {
        Write-Host "[IPQS-URL] No response object returned (request likely failed - see error above, if any)." -ForegroundColor Red
        return
    }

    Write-Host "[IPQS-URL] success=$($resp.success)  message=$($resp.message)" -ForegroundColor DarkGreen

    if ($resp.success -eq $false) {
        Write-Host "[IPQS-URL] API reported failure for $Url`: $($resp.message)" -ForegroundColor Red
        return
    }

    if ($Global:Mode -eq "Advanced") {
        Write-Section "IPQUALITYSCORE :: URL $Url"
        Write-Field "Risk Score"    $resp.risk_score -Color $(if ($resp.risk_score -gt 75) {"Red"} elseif ($resp.risk_score -gt 40) {"Yellow"} else {"Green"})
        Write-Field "Unsafe"        $resp.unsafe -Color $(if ($resp.unsafe) {"Red"} else {"Green"})
        Write-Field "Phishing"      $resp.phishing -Color $(if ($resp.phishing) {"Red"} else {"Green"})
        Write-Field "Malware"       $resp.malware -Color $(if ($resp.malware) {"Red"} else {"Green"})
        Write-Field "Suspicious"    $resp.suspicious -Color $(if ($resp.suspicious) {"Yellow"} else {"Green"})
        Write-Field "Spamming"      $resp.spamming -Color $(if ($resp.spamming) {"Yellow"} else {"Green"})
        Write-Field "Adult"         $resp.adult
        Write-Field "Parking"       $resp.parking
        Write-Field "Domain"        $resp.domain
        Write-Field "Domain Rank"   $resp.domain_rank
        if ($resp.domain_age) { Write-Field "Domain Age" $resp.domain_age.human }
        Write-Field "DNS Valid"     $resp.dns_valid
        Write-Field "Redirected"    $resp.redirected
    }

    return @{
        IPQS_URL_RiskScore = $resp.risk_score
        IPQS_URL_Unsafe    = $resp.unsafe
        IPQS_URL_Phishing  = $resp.phishing
        IPQS_URL_Malware   = $resp.malware
    }
}

# ============================================================
# ARTIFACT TYPE AUTO-DETECTION (for mixed large files)
# ============================================================

function Get-ArtifactTypeAuto {
    param([string]$Value)
    $v = $Value.Trim()

    if ($v -match '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$') { return "IP" }
    if ($v -match '^[0-9a-fA-F:]+:[0-9a-fA-F:]+$') { return "IP" }              # basic IPv6 check
    if ($v -match '^[0-9a-fA-F]{32}$')  { return "Hash" }                        # MD5
    if ($v -match '^[0-9a-fA-F]{40}$')  { return "Hash" }                        # SHA1
    if ($v -match '^[0-9a-fA-F]{64}$')  { return "Hash" }                        # SHA256
    if ($v -match '^(https?|ftp)://')   { return "URL" }
    if ($v -match '^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$') { return "Domain" }

    return $null
}

# ============================================================
# PLAIN-LANGUAGE VERDICT (for Simple mode / quick read at a glance)
# ============================================================

function Get-Verdict {
    param($Row)

    # If VT has never seen this artifact at all (HTTP 404), that is NOT the same as
    # "checked and clean" - it means no data exists either way. A brand-new custom
    # threat looks identical to a harmless-but-obscure file/domain from VT's view.
    if ($Row.VT_Unknown -eq $true) {
        return @{
            Level   = "UNKNOWN"
            Color   = "DarkGreen"
            Message = "This hasn't been seen by VirusTotal before, so there's no data either way. This does NOT mean it's safe - it could simply be new, rare, or custom-built. Treat it with the same caution you would something completely unverified.So I mean IDK my love may be safe."
            Reasons = @()
        }
    }

    $hasVt    = $null -ne $Row.VT_Malicious
    $hasAbuse = $null -ne $Row.Abuse_Score
    $hasIpqs  = ($null -ne $Row.IPQS_FraudScore) -or ($null -ne $Row.IPQS_URL_RiskScore)

    if (-not ($hasVt -or $hasAbuse -or $hasIpqs)) {
        return @{
            Level   = "UNKNOWN"
            Color   = "Yellow"
            Message = "No source returned any data for this, so nothing could be checked. This is NOT a clean result. Check that your API keys are set (type 'keys') and that the lookups did not fail above."
            Reasons = @()
        }
    }

    $missing = @()
    if ($Row.Type -in @("IP","Domain","URL","Hash") -and -not $hasVt) { $missing += "VirusTotal" }
    if ($Row.Type -eq "IP"  -and -not $hasAbuse) { $missing += "AbuseIPDB" }
    if ($Row.Type -in @("IP","URL") -and -not $hasIpqs) { $missing += "IPQualityScore" }

    $malicious   = 0; if ($Row.VT_Malicious)     { $malicious   = [int]$Row.VT_Malicious }
    $suspicious  = 0; if ($Row.VT_Suspicious)    { $suspicious  = [int]$Row.VT_Suspicious }
    $totalEngines = 0; if ($Row.VT_TotalEngines) { $totalEngines = [int]$Row.VT_TotalEngines }
    $abuseScore  = 0; if ($Row.Abuse_Score)      { $abuseScore  = [int]$Row.Abuse_Score }
    $fraudScore  = 0; if ($Row.IPQS_FraudScore)  { $fraudScore  = [int]$Row.IPQS_FraudScore }
    $tor   = $Row.IPQS_Tor -eq $true
    $vpn   = $Row.IPQS_VPN -eq $true
    $proxy = $Row.IPQS_Proxy -eq $true

    $urlRiskScore = 0; if ($Row.IPQS_URL_RiskScore) { $urlRiskScore = [int]$Row.IPQS_URL_RiskScore }
    $urlUnsafe    = $Row.IPQS_URL_Unsafe -eq $true
    $urlPhishing  = $Row.IPQS_URL_Phishing -eq $true
    $urlMalware   = $Row.IPQS_URL_Malware -eq $true

    # Ratios, not raw counts - "3 flagged" means something very different out of 5 engines
    # vs out of 90 engines. VT typically scans with 70-90 engines, so a handful of noisy/
    # low-quality engines flagging a huge, reputable domain (e.g. google.com) as "suspicious"
    # is normal background noise, not a signal.
    $maliciousRatio  = if ($totalEngines -gt 0) { $malicious  / $totalEngines } else { 0 }
    $suspiciousRatio = if ($totalEngines -gt 0) { $suspicious / $totalEngines } else { 0 }

    $reasons = @()
    # Require BOTH a minimum absolute count AND a meaningful ratio, so a single stray
    # engine out of 90 doesn't trigger anything, but genuine multi-vendor agreement does.
    if ($malicious -ge 2 -and $maliciousRatio -gt 0.03)  { $reasons += "$malicious of $totalEngines security vendors flagged it as malicious" }
    if ($abuseScore -gt 25) { $reasons += "an abuse confidence score of $abuseScore%" }
    if ($fraudScore -gt 50) { $reasons += "a fraud score of $fraudScore" }
    if ($tor)   { $reasons += "it's a Tor exit node" }
    if ($vpn)   { $reasons += "it's using a VPN" }
    if ($proxy) { $reasons += "it's using a proxy" }
    if ($urlPhishing) { $reasons += "IPQualityScore flagged it as a phishing URL" }
    if ($urlMalware)  { $reasons += "IPQualityScore flagged it as hosting malware" }
    if ($urlUnsafe -and -not $urlPhishing -and -not $urlMalware) { $reasons += "IPQualityScore marked the URL as unsafe" }
    if ($urlRiskScore -gt 75 -and $reasons.Count -eq 0) { $reasons += "IPQualityScore URL risk score of $urlRiskScore" }
    if ($suspicious -ge 3 -and $suspiciousRatio -gt 0.1 -and $reasons.Count -eq 0) {
        $reasons += "$suspicious of $totalEngines vendors marked it suspicious"
    }

    if (($malicious -ge 5 -and $maliciousRatio -gt 0.08) -or $abuseScore -gt 75 -or $fraudScore -gt 85 -or $tor -or $urlPhishing -or $urlMalware) {
        return @{
            Level   = "DANGEROUS"
            Color   = "Red"
            Message = "Multiple sources flag this as high-risk. Avoid interacting with it."
            Reasons = $reasons
        }
    } elseif ($reasons.Count -gt 0) {
        return @{
            Level   = "SUSPICIOUS"
            Color   = "Yellow"
            Message = "Some risk indicators found. Proceed with caution."
            Reasons = $reasons
        }
    } else {
        return @{
            Level   = "SAFE"
            Color   = "Green"
            Message = $(if ($missing.Count -gt 0) { "No significant risk indicators found, but these sources returned no data and were NOT checked: " + ($missing -join ", ") + "." } else { "No significant risk indicators found across the sources checked." })
            Reasons = $reasons
        }
    }
}

function Write-BoxWrapped {
    param(
        [string]$Text,
        [string]$Color = $Global:ThemeText,
        [int]$Width = $Global:BoxWidth
    )
    $inner = $Width - 4
    $words = $Text -split '\s+'
    $line = ""
    foreach ($word in $words) {
        $candidate = if ($line) { "$line $word" } else { $word }
        if ($candidate.Length -gt $inner) {
            if ($line) { Write-BoxLine $line -Color $Color -Width $Width }
            $line = $word
        } else {
            $line = $candidate
        }
    }
    if ($line) { Write-BoxLine $line -Color $Color -Width $Width }
}

function Show-Verdict {
    param($Row)
    $v = Get-Verdict -Row $Row

    Write-Host ""
    Write-BoxTop
    Write-BoxLine "VERDICT: $($v.Level)" -Color $v.Color -Center
    Write-BoxDivider
    Write-BoxWrapped $v.Message
    if ($v.Reasons.Count -gt 0) {
        Write-BoxLine "Why:"
        foreach ($r in $v.Reasons) { Write-BoxWrapped ("- " + $r) }
    }
    Write-BoxBottom
}

# ============================================================
# DISPATCH - run all relevant sources for a given artifact type
# ============================================================

function Invoke-ArtifactLookup {
    param(
        [ValidateSet("IP","Domain","URL","Hash")]
        [string]$Type,
        [string]$Value
    )
    Write-Host ""
    Write-Host ">> QUERY: " -ForegroundColor DarkGreen -NoNewline
    Write-Host "$Type :: $Value" -ForegroundColor White

    $row = [ordered]@{
        Timestamp = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
        Type      = $Type
        Value     = $Value
    }

    switch ($Type) {
        "IP" {
            $vt    = Get-VtIpReport -Ip $Value
            $abuse = Get-AbuseIpdbReport -Ip $Value
            $ipqs  = Get-IpqsReport -Ip $Value
            foreach ($h in @($vt, $abuse, $ipqs)) {
                if ($h) { foreach ($k in $h.Keys) { $row[$k] = $h[$k] } }
            }
        }
        "Domain" {
            $vt = Get-VtDomainReport -Domain $Value
            if ($vt) { foreach ($k in $vt.Keys) { $row[$k] = $vt[$k] } }
        }
        "URL" {
            $vt   = Get-VtUrlReport -Url $Value
            $ipqs = Get-IpqsUrlReport -Url $Value
            foreach ($h in @($vt, $ipqs)) {
                if ($h) { foreach ($k in $h.Keys) { $row[$k] = $h[$k] } }
            }
        }
        "Hash" {
            $vt = Get-VtHashReport -Hash $Value
            if ($vt) { foreach ($k in $vt.Keys) { $row[$k] = $vt[$k] } }
        }
    }

    $result = [PSCustomObject]$row
    Show-Verdict -Row $result

    Write-Host ""
    Write-Host ("-" * $Global:BoxWidth) -ForegroundColor DarkGreen

    return $result
}

# ============================================================
# MENU / MAIN LOOP
# ============================================================

function Get-LocalFileHashInfo {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        Write-Host "  [!] File not found: $Path" -ForegroundColor Red
        return $null
    }
    try {
        $fileInfo = Get-Item -LiteralPath $Path
        Write-Host "  [i] Hashing $($fileInfo.Name) ($([Math]::Round($fileInfo.Length / 1KB, 1)) KB)..." -ForegroundColor DarkGreen
        $md5    = (Get-FileHash -LiteralPath $Path -Algorithm MD5).Hash
        $sha1   = (Get-FileHash -LiteralPath $Path -Algorithm SHA1).Hash
        $sha256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
        return @{
            Name   = $fileInfo.Name
            Size   = $fileInfo.Length
            MD5    = $md5
            SHA1   = $sha1
            SHA256 = $sha256
        }
    } catch {
        Write-Host "  [!] Failed to hash file: $($_.Exception.Message)" -ForegroundColor Red
        return $null
    }
}

function Invoke-FileHashCheck {
    param([string]$Path)
    $info = Get-LocalFileHashInfo -Path $Path
    if (-not $info) { return }

    Write-Host ""
    Write-BoxTop
    Write-BoxLine "LOCAL FILE HASHED" -Color $Global:ThemeAccent -Center
    Write-BoxDivider
    Write-BoxLine "File:   $($info.Name)"
    Write-BoxLine "Size:   $($info.Size) bytes"
    Write-BoxLine "MD5:    $($info.MD5)"
    Write-BoxLine "SHA1:   $($info.SHA1)"
    Write-BoxLine "SHA256: $($info.SHA256)"
    Write-BoxBottom

    Write-Host "  [i] Checking SHA256 against VirusTotal..." -ForegroundColor Green
    # SHA256 is the canonical id VT indexes by; hash never leaves your machine except
    # as this fingerprint - the file itself is never uploaded or transmitted anywhere
    Invoke-ArtifactLookup -Type "Hash" -Value $info.SHA256 | Out-Null
}

function Show-QuickCommands {
    Write-Host ""
    Write-BoxTop
    Write-BoxLine "QUICK COMMANDS" -Color $Global:ThemeAccent -Center
    Write-BoxDivider
    Write-BoxLine "Just paste an IP / domain / URL / hash to check it"
    Write-BoxLine "Or paste a file path to hash it and check OSINT sources"
    Write-BoxDivider
    Write-BoxLine "bulk   - check a list of many at once"
    Write-BoxLine "keys   - manage API keys"
    Write-BoxLine "mode   - switch to Advanced mode (full technical detail)"
    Write-BoxLine "clear  - clear the screen"
    Write-BoxLine "quit   - exit"
    Write-BoxBottom
}

function Show-MainMenu {
    Write-Host ""
    Write-BoxTop
    Write-BoxLine "MAIN MENU (Advanced)" -Color $Global:ThemeAccent -Center
    Write-BoxDivider
    Write-BoxLine "[1] Smart lookup   - paste anything, auto-detects type" -Color White
    Write-BoxDivider
    Write-BoxLine "[2] IP Address     (VT + AbuseIPDB + IPQS)"
    Write-BoxLine "[3] Domain         (VirusTotal)"
    Write-BoxLine "[4] URL            (VT + IPQS)"
    Write-BoxLine "[5] File Hash      (VirusTotal) - already have a hash"
    Write-BoxLine "[6] Hash a local file (VirusTotal) - point at a file on disk"
    Write-BoxLine "[7] Bulk file analysis (large lists)"
    Write-BoxLine "[8] Manage API keys"
    Write-BoxLine "[9] Clear screen"
    Write-BoxLine "[10] Switch mode (Simple/Advanced)"
    Write-BoxLine "[Q] Quit" -Color DarkGreen
    Write-BoxBottom
}

function Read-ArtifactType {
    Write-Host "Select artifact type for this file:" -ForegroundColor Green
    Write-Host "  [1] IP Address  [2] Domain  [3] URL  [4] Hash  [5] Auto-detect (mixed file)" -ForegroundColor Green
    $choice = Read-Host "> Choice"
    switch ($choice) {
        "1" { return "IP" }
        "2" { return "Domain" }
        "3" { return "URL" }
        "4" { return "Hash" }
        "5" { return "Auto" }
        default { Write-Host "  [!] Invalid choice." -ForegroundColor Red; return $null }
    }
}

function Invoke-SmartArtifact {
    param([string]$Value)
    $val = $Value.Trim()

    # Strip surrounding quotes - Windows "Copy as path" wraps paths in double quotes
    $unquoted = $val.Trim('"').Trim("'")
    if (Test-Path -LiteralPath $unquoted -PathType Leaf) {
        Write-Host "  [i] Detected as: local file - hashing it now" -ForegroundColor Green
        Invoke-FileHashCheck -Path $unquoted
        return
    }

    $detected = Get-ArtifactTypeAuto -Value $val
    if (-not $detected) {
        Write-Host "  [!] Couldn't tell what that is from the format." -ForegroundColor Yellow
        $detected = Read-ArtifactType
        if ($detected -eq "Auto") { $detected = $null }
    } else {
        Write-Host "  [i] Detected as: $detected" -ForegroundColor Green
    }
    if ($detected) { Invoke-ArtifactLookup -Type $detected -Value $val | Out-Null }
}

function Invoke-BulkAnalysis {
    $path = Read-Host "> Enter full path to list file"
    if (-not (Test-Path $path)) {
        Write-Host "  [!] File not found: $path" -ForegroundColor Red
        return
    }
    $type = Read-ArtifactType
    if (-not $type) { return }

    $entries = Get-Content $path | Where-Object { $_.Trim() -ne "" } | ForEach-Object { $_.Trim() } | Select-Object -Unique
    $total = $entries.Count
    if ($total -eq 0) {
        Write-Host "  [!] File is empty." -ForegroundColor Yellow
        return
    }

    Write-Host ""
    Write-Host "  [i] $total unique artifact(s) loaded." -ForegroundColor Green
    $delayInput = Read-Host "> Delay between lookups in seconds (default 5, recommended for API rate limits)"
    $delay = 5
    if ($delayInput -match '^\d+$') { $delay = [int]$delayInput }

    $results = [System.Collections.Generic.List[object]]::new()
    $skipped = 0
    $i = 0

    foreach ($entry in $entries) {
        $i++
        Write-Progress -Activity "Spider bulk analysis" -Status "[$i / $total] $entry" -PercentComplete (($i / $total) * 100)

        $lookupType = $type
        if ($type -eq "Auto") {
            $lookupType = Get-ArtifactTypeAuto -Value $entry
            if (-not $lookupType) {
                Write-Host "  [!] Could not auto-detect type for '$entry', skipping." -ForegroundColor Yellow
                $skipped++
                continue
            }
        }

        $result = Invoke-ArtifactLookup -Type $lookupType -Value $entry
        if ($result) {
            $verdict = Get-Verdict -Row $result
            $result | Add-Member -NotePropertyName "Verdict" -NotePropertyValue $verdict.Level -Force
            $results.Add($result)
        }

        if ($i -lt $total) { Start-Sleep -Seconds $delay }
    }
    Write-Progress -Activity "Spider bulk analysis" -Completed

    # Summary + CSV export
    Write-Host ""
    Write-BoxTop
    Write-BoxLine "BULK ANALYSIS COMPLETE" -Color $Global:ThemeAccent -Center
    Write-BoxDivider
    Write-BoxLine "Processed: $($results.Count) / $total  (skipped: $skipped)"

    $verdicts = $results | ForEach-Object { (Get-Verdict -Row $_).Level }
    $dangerous  = ($verdicts | Where-Object { $_ -eq "DANGEROUS" }).Count
    $suspicious = ($verdicts | Where-Object { $_ -eq "SUSPICIOUS" }).Count
    $unknown    = ($verdicts | Where-Object { $_ -eq "UNKNOWN" }).Count
    $safe       = ($verdicts | Where-Object { $_ -eq "SAFE" }).Count
    Write-BoxLine "Dangerous:  $dangerous" -Color $(if ($dangerous -gt 0) {"Red"} else {"Green"})
    Write-BoxLine "Suspicious: $suspicious" -Color $(if ($suspicious -gt 0) {"Yellow"} else {"Green"})
    Write-BoxLine "Unknown:    $unknown" -Color "DarkGreen"
    Write-BoxLine "Safe:       $safe" -Color "Green"
    Write-BoxBottom

    if ($results.Count -gt 0) {
        $exportChoice = Read-Host "> Export full results to CSV? (Y/n)"
        if ($exportChoice -ne "n" -and $exportChoice -ne "N") {
            # [Environment]::GetFolderPath resolves the REAL Desktop path,
            # including OneDrive-redirected desktops (fixes USERPROFILE\Desktop not existing)
            $defaultDir = [Environment]::GetFolderPath("Desktop")
            if (-not $defaultDir -or -not (Test-Path $defaultDir)) {
                $defaultDir = $PSScriptRoot
                if (-not $defaultDir) { $defaultDir = (Get-Location).Path }
            }
            $defaultName = "spider_results_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"
            $outPath = Read-Host "> Output path (blank for $defaultDir\$defaultName)"
            if (-not $outPath) { $outPath = Join-Path $defaultDir $defaultName }

            try {
                $outDir = Split-Path -Path $outPath -Parent
                if ($outDir -and -not (Test-Path $outDir)) {
                    New-Item -ItemType Directory -Path $outDir -Force | Out-Null
                }
                $results | Export-Csv -Path $outPath -NoTypeInformation -Encoding UTF8
                Write-Host "  [+] Results saved to $outPath" -ForegroundColor Green
            } catch {
                Write-Host "  [!] Failed to save CSV: $($_.Exception.Message)" -ForegroundColor Red
                $fallback = Join-Path $env:TEMP $defaultName
                try {
                    $results | Export-Csv -Path $fallback -NoTypeInformation -Encoding UTF8
                    Write-Host "  [+] Saved to fallback location instead: $fallback" -ForegroundColor Yellow
                } catch {
                    Write-Host "  [!] Fallback save also failed: $($_.Exception.Message)" -ForegroundColor Red
                }
            }
        }
    }
}

function Invoke-ModeToggle {
    $Global:Mode = if ($Global:Mode -eq "Simple") { "Advanced" } else { "Simple" }
    Write-Host "  [i] Mode switched to $($Global:Mode)." -ForegroundColor Green
    if ($Global:Mode -eq "Simple") {
        Write-Host "      Results will show a plain verdict (SAFE/SUSPICIOUS/DANGEROUS)." -ForegroundColor DarkGreen
        Write-Host "      'menu' now shows quick commands only." -ForegroundColor DarkGreen
    } else {
        Write-Host "      Results will show full technical detail from each source." -ForegroundColor DarkGreen
        Write-Host "      'menu' now shows the full numbered menu (force artifact type, etc)." -ForegroundColor DarkGreen
    }
}

function Invoke-MenuSelection {
    param([string]$Selection)
    switch ($Selection) {
        "1"  { $val = Read-Host "> Paste an IP, domain, URL, or hash"; if ($val) { Invoke-SmartArtifact -Value $val } }
        "2"  { $val = Read-Host "> Enter IP address"; if ($val) { Invoke-ArtifactLookup -Type "IP" -Value $val | Out-Null } }
        "3"  { $val = Read-Host "> Enter domain";     if ($val) { Invoke-ArtifactLookup -Type "Domain" -Value $val | Out-Null } }
        "4"  { $val = Read-Host "> Enter URL";        if ($val) { Invoke-ArtifactLookup -Type "URL" -Value $val | Out-Null } }
        "5"  { $val = Read-Host "> Enter hash (MD5/SHA1/SHA256)"; if ($val) { Invoke-ArtifactLookup -Type "Hash" -Value $val | Out-Null } }
        "6"  { $val = Read-Host "> Enter path to file"; if ($val) { Invoke-FileHashCheck -Path ($val.Trim('"').Trim("'")) } }
        "7"  { Invoke-BulkAnalysis }
        "8"  { Set-ApiKeys }
        "9"  { Initialize-Theme; Show-Banner }
        "10" { Invoke-ModeToggle }
        "Q" { $script:SpiderRunning = $false }
        "q" { $script:SpiderRunning = $false }
        default { Write-Host "  [!] Invalid selection, try again." -ForegroundColor Red }
    }
}

function Start-Spider {
    Show-Banner

    Write-Host "  Choose a mode:" -ForegroundColor Green
    Write-Host "  [1] Simple   - plain SAFE/SUSPICIOUS/DANGEROUS verdicts (recommended if you're not a security analyst)" -ForegroundColor Green
    Write-Host "  [2] Advanced - full technical detail from every source (for security analysts)" -ForegroundColor Green
    $modeChoice = Read-Host "> Mode (default 1)"
    $Global:Mode = if ($modeChoice -eq "2") { "Advanced" } else { "Simple" }

    if (-not $script:Keys.VT -and -not $script:Keys.Abuse -and -not $script:Keys.IPQS) {
        Write-Host "  [!] No API keys are set (VT_API_KEY / ABUSEIPDB_API_KEY / IPQS_API_KEY)." -ForegroundColor Yellow
        Write-Host "  [!] Set env vars or type 'keys' below." -ForegroundColor Yellow
    }

    Write-Host ""
    Write-Host "  Just paste an IP, domain, URL, or hash below and hit Enter to check it." -ForegroundColor Green
    Write-Host "  You can also paste a file path (e.g. a downloaded file) to hash and check it." -ForegroundColor Green
    Write-Host "  Or type: bulk | keys | mode | clear | quit  (type 'menu' for more)" -ForegroundColor DarkGreen

    $script:SpiderRunning = $true
    try {
        while ($script:SpiderRunning) {
            $userInput = Read-Host "`n>"
            if (-not $userInput) { continue }
            $trimmed = $userInput.Trim()
            $lower = $trimmed.ToLower()

            switch ($lower) {
                "menu" {
                    if ($Global:Mode -eq "Advanced") {
                        Show-MainMenu
                        $selection = Read-Host "`n> Select an option"
                        Invoke-MenuSelection -Selection $selection
                    } else {
                        Show-QuickCommands
                    }
                }
                "quit" { $script:SpiderRunning = $false }
                "exit" { $script:SpiderRunning = $false }
                "q"    { $script:SpiderRunning = $false }
                "keys" { Set-ApiKeys }
                "bulk" { Invoke-BulkAnalysis }
                "hashfile" { $val = Read-Host "> Enter path to file"; if ($val) { Invoke-FileHashCheck -Path ($val.Trim('"').Trim("'")) } }
                "file"     { $val = Read-Host "> Enter path to file"; if ($val) { Invoke-FileHashCheck -Path ($val.Trim('"').Trim("'")) } }
                "mode" { Invoke-ModeToggle }
                "clear" { Initialize-Theme; Show-Banner }
                "cls"   { Initialize-Theme; Show-Banner }
                default {
                    # Anything else is treated as an artifact to look up
                    Invoke-SmartArtifact -Value $trimmed
                }
            }
        }
    } finally {
        Clear-SpiderKeys
    }
    Write-Host ""
    Write-Host "  connection terminated." -ForegroundColor DarkGreen
}

# Entry point
Start-Spider