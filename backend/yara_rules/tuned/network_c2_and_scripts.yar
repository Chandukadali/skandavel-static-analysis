/*
 * Tuned Network C2, PowerShell Dropper, and LOLBin/Shell Staging Rules
 */

rule Suspicious_PowerShell_Encoded_Dropper {
    meta:
        author = "Malware Triage Pipeline"
        description = "Detects obfuscated PowerShell download cradle or encoded execution flags"
        category = "execution_and_dynamic_loading"
        severity = "high"
        confidence = "high"
        mitre_attack = "T1059.001,T1105"
        false_positive_risk = "low"
    strings:
        $ps = /powershell(\.exe)?/ ascii wide nocase
        $enc1 = /-e(nc|ncodedcommand)\s+/ ascii wide nocase
        $enc2 = "FromBase64String" ascii wide nocase
        $dl1 = "Net.WebClient" ascii wide nocase
        $dl2 = "DownloadString" ascii wide nocase
        $dl3 = "DownloadFile" ascii wide nocase
        $iex1 = "Invoke-Expression" ascii wide nocase
        $iex2 = /\biex\b/ ascii wide nocase
        $hidden = /-w(indowstyle)?\s+hidden/ ascii wide nocase
    condition:
        filesize < 10MB and
        $ps and
        (
            (1 of ($enc*) and (1 of ($dl*) or 1 of ($iex*) or $hidden)) or
            (1 of ($dl*) and 1 of ($iex*) and $hidden)
        )
}

rule Suspicious_LOLBin_Or_Shell_Dropper {
    meta:
        author = "Malware Triage Pipeline"
        description = "Detects LOLBin certutil/bitsadmin downloads or UNIX curl/wget shell pipe staging"
        category = "network_c2"
        severity = "high"
        confidence = "high"
        mitre_attack = "T1105,T1059.004"
        false_positive_risk = "low"
    strings:
        $cert1 = "certutil" ascii wide nocase
        $cert2 = "-urlcache" ascii wide nocase
        $bits1 = "bitsadmin" ascii wide nocase
        $bits2 = "/transfer" ascii wide nocase
        $pipe_sh = /(curl|wget)\s+[^\r\n]{4,}\|\s*(sh|bash)/ ascii nocase
        $dev_tcp = /\/dev\/tcp\/[0-9]{1,3}(\.[0-9]{1,3}){3}\/[0-9]{1,5}/ ascii
        $chmod_tmp = /chmod\s+(\+x|777)\s+\/(tmp|dev\/shm)\// ascii
    condition:
        filesize < 10MB and
        (($cert1 and $cert2) or ($bits1 and $bits2) or $pipe_sh or $dev_tcp or $chmod_tmp)
}

rule Embedded_RawIP_C2_With_Persistence_Or_Pipe {
    meta:
        author = "Malware Triage Pipeline"
        description = "Detects embedded raw-IP HTTP(S) C2 URLs paired with persistence keys or named pipes"
        category = "network_c2"
        severity = "high"
        confidence = "high"
        mitre_attack = "T1071.001,T1547.001"
        false_positive_risk = "low"
    strings:
        $ip_url = /https?:\/\/([0-9]{1,3}\.){3}[0-9]{1,3}(:[0-9]{1,5})?\/[A-Za-z0-9_\/\.\-\?=&]{2,}/ ascii wide
        $run_key = /Software\\Microsoft\\Windows\\CurrentVersion\\Run/ ascii wide nocase
        $pipe = /\\\\\.\\pipe\\[A-Za-z0-9_.\-]{3,}/ ascii wide
        $mutex = /(Global|Local)\\[A-Za-z0-9_.\-{}]{5,}/ ascii wide
    condition:
        filesize < 30MB and
        $ip_url and
        1 of ($run_key, $pipe, $mutex)
}
