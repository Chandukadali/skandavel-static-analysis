/*
 * Ransomware Detection YARA Rules
 */

rule Ransomware_String_Indicators
{
    meta:
        description = "Detects common ransomware strings and messages"
        author = "Malware Triage Tool"
        severity = "critical"
        tags = "ransomware"

    strings:
        $r1  = "your files have been encrypted" nocase wide ascii
        $r2  = "your personal files are encrypted" nocase wide ascii
        $r3  = "bitcoin" nocase wide ascii
        $r4  = "BTC" wide ascii
        $r5  = "ransom" nocase wide ascii
        $r6  = "decrypt" nocase wide ascii
        $r7  = "HOW_TO_DECRYPT" nocase wide ascii
        $r8  = "README_DECRYPT" nocase wide ascii
        $r9  = "HELP_DECRYPT" nocase wide ascii
        $r10 = "pay" nocase wide ascii
        $r11 = ".onion" nocase wide ascii
        $r12 = "tor browser" nocase wide ascii
        $r13 = "CryptoLocker" nocase wide ascii
        $r14 = "WannaCry" nocase wide ascii
        $r15 = "NotPetya" nocase wide ascii
        $r16 = "REvil" nocase wide ascii
        $r17 = "Ryuk" nocase wide ascii
        $r18 = "LockBit" nocase wide ascii

    condition:
        2 of ($r1, $r2, $r5, $r6, $r7, $r8, $r9) or
        any of ($r13, $r14, $r15, $r16, $r17, $r18) or
        ($r3 and $r6) or ($r4 and $r10 and ($r11 or $r12))
}


rule Ransomware_Shadow_Copy_Deletion
{
    meta:
        description = "Detects shadow copy deletion commands used by ransomware"
        author = "Malware Triage Tool"
        severity = "critical"
        tags = "ransomware,defense_evasion"

    strings:
        $vss1 = "vssadmin delete shadows" nocase wide ascii
        $vss2 = "vssadmin.exe Delete Shadows" nocase wide ascii
        $vss3 = "Delete Shadows /All /Quiet" nocase wide ascii
        $wbm  = "wbadmin delete catalog" nocase wide ascii
        $bcd  = "bcdedit /set {default} recoveryenabled No" nocase wide ascii
        $bcd2 = "bcdedit /set {default} bootstatuspolicy ignoreallfailures" nocase wide ascii
        $wmi  = "Win32_ShadowCopy" nocase wide ascii

    condition:
        any of them
}


rule Ransomware_File_Extension_Modification
{
    meta:
        description = "Detects known ransomware file extension strings"
        author = "Malware Triage Tool"
        severity = "high"
        tags = "ransomware"

    strings:
        $ext1 = ".locked" ascii wide
        $ext2 = ".encrypted" ascii wide
        $ext3 = ".crypt" ascii wide
        $ext4 = ".crypto" ascii wide
        $ext5 = ".enc" ascii wide
        $ext6 = ".wcry" ascii wide
        $ext7 = ".wncry" ascii wide
        $ext8 = ".WNCRY" ascii wide
        $ext9 = ".locky" ascii wide
        $ext10 = ".cerber" ascii wide
        $ext11 = ".zepto" ascii wide
        $ext12 = ".thor" ascii wide
        $ext13 = ".aaa" ascii wide
        $ext14 = ".RYK" ascii wide

    condition:
        2 of them
}
