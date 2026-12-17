/*
 * Packer, Crypter & Obfuscation Detection Rules
 */

rule Known_Packer_UPX
{
    meta:
        description = "Detects UPX packed binary"
        author = "Malware Triage Tool"
        severity = "low"
        tags = "packer,upx"

    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx2 = "UPX2" ascii
        $upx3 = "UPX!" ascii

    condition:
        2 of them
}


rule Suspicious_High_Entropy_Section
{
    meta:
        description = "PE with unusual section names suggesting packing"
        author = "Malware Triage Tool"
        severity = "medium"
        tags = "packer,obfuscation"

    strings:
        $s1 = ".packed" ascii
        $s2 = ".crypted" ascii
        $s3 = ".armorpe" ascii
        $s4 = ".themida" ascii
        $s5 = "Themida" ascii
        $s6 = ".vmp0" ascii
        $s7 = ".vmp1" ascii
        $s8 = "VMProtect" ascii
        $s9 = ".enigma" ascii
        $s10 = "MPRESS" ascii
        $s11 = "ASPack" ascii

    condition:
        any of them
}


rule Obfuscated_VBScript
{
    meta:
        description = "Detects obfuscated VBScript patterns"
        author = "Malware Triage Tool"
        severity = "medium"
        tags = "script,obfuscation,vbscript"

    strings:
        $chr  = "Chr(" nocase ascii
        $asc  = "Asc(" nocase ascii
        $exec = "Execute(" nocase ascii
        $eval = "Eval(" nocase ascii
        $wsh  = "WScript.Shell" nocase ascii
        $xor  = "XOR" nocase ascii

    condition:
        3 of them
}


rule Obfuscated_JavaScript
{
    meta:
        description = "Detects obfuscated/malicious JavaScript"
        author = "Malware Triage Tool"
        severity = "medium"
        tags = "script,obfuscation,javascript"

    strings:
        $eval = "eval(" ascii
        $fn   = "Function(" ascii
        $us   = "unescape(" ascii
        $fce  = "fromCharCode(" ascii
        $b64  = "atob(" ascii
        $wsh  = "WScript" ascii
        $act  = "ActiveXObject" ascii
        $sh   = "Shell" ascii

    condition:
        ($eval or $fn) and 2 of ($us, $fce, $b64, $wsh, $act, $sh)
}
