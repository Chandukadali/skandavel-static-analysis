/*
 * Tuned Credential Dumping, Keylogging/Spyware, and Ransomware Sabotage Rules
 */

rule Win_LSASS_Credential_Dumper {
    meta:
        author = "Malware Triage Pipeline"
        description = "Detects credential dumping artifacts targeting LSASS process memory"
        category = "credential_access"
        severity = "critical"
        confidence = "high"
        mitre_attack = "T1003.001"
        false_positive_risk = "low"
    strings:
        $lsass = "lsass.exe" ascii wide nocase
        $dump = "MiniDumpWriteDump" ascii wide fullword
        $priv1 = "SeDebugPrivilege" ascii wide
        $priv2 = "AdjustTokenPrivileges" ascii fullword
        $openproc = "OpenProcess" ascii fullword
    condition:
        filesize < 30MB and
        $lsass and
        $dump and
        (1 of ($priv*) or $openproc)
}

rule Win_Keylogger_And_Clipboard_Spy {
    meta:
        author = "Malware Triage Pipeline"
        description = "Detects Windows keylogging and clipboard surveillance API combinations"
        category = "keylogging_spyware"
        severity = "high"
        confidence = "high"
        mitre_attack = "T1056.001,T1115"
        false_positive_risk = "low"
    strings:
        $hook = /SetWindowsHookEx[AW]/ ascii
        $key1 = "GetAsyncKeyState" ascii fullword
        $key2 = "GetKeyboardState" ascii fullword
        $win = "GetForegroundWindow" ascii fullword
        $clip = "GetClipboardData" ascii fullword
    condition:
        filesize < 30MB and
        uint16(0) == 0x5A4D and
        ($hook or $key1) and
        1 of ($key1, $key2) and
        ($win or $clip)
}

rule Ransomware_ShadowCopy_And_Recovery_Inhibit {
    meta:
        author = "Malware Triage Pipeline"
        description = "Detects multi-command ransomware shadow copy deletion and Windows recovery inhibition"
        category = "crypto_ransom"
        severity = "critical"
        confidence = "high"
        mitre_attack = "T1490,T1486"
        false_positive_risk = "low"
    strings:
        $vss = "vssadmin" ascii wide nocase
        $del_shad = "delete shadows" ascii wide nocase
        $wbadmin = "wbadmin delete catalog" ascii wide nocase
        $bcd = "bcdedit" ascii wide nocase
        $rec_off = "recoveryenabled no" ascii wide nocase
        $wmic_shad = "shadowcopy delete" ascii wide nocase
        $crypt1 = "CryptEncrypt" ascii fullword
        $crypt2 = "BCryptEncrypt" ascii fullword
        $note1 = "YOUR FILES HAVE BEEN ENCRYPTED" ascii wide nocase
        $note2 = "README_RESTORE" ascii wide nocase
    condition:
        filesize < 30MB and
        (
            ($vss and $del_shad and ($wbadmin or ($bcd and $rec_off) or $wmic_shad)) or
            (1 of ($crypt*) and 1 of ($note*) and ($vss or $bcd))
        )
}
