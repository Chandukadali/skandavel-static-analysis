/*
 * RAT (Remote Access Trojan) & Backdoor Detection Rules
 */

rule RAT_Common_Indicators
{
    meta:
        description = "Detects common RAT/backdoor behavioral indicators"
        author = "Malware Triage Tool"
        severity = "high"
        tags = "rat,backdoor"

    strings:
        $cmd1 = "cmd.exe /c" nocase ascii wide
        $cmd2 = "cmd /c" nocase ascii wide
        $rc   = "RemoteControl" nocase ascii wide
        $rv   = "RemoteView" ascii wide
        $rsh  = "reverse shell" nocase ascii wide
        $bc   = "bind shell" nocase ascii wide
        $nc   = "netcat" nocase ascii wide
        $sf   = "msfvenom" nocase ascii wide
        $co   = "cobalt strike" nocase ascii wide
        $cs   = "CobaltStrike" ascii wide
        $met  = "meterpreter" nocase ascii wide
        $emp  = "Empire" ascii wide
        $slv  = "Sliver" ascii wide

    condition:
        2 of them
}


rule Backdoor_Persistence_Scheduled_Task
{
    meta:
        description = "Detects scheduled task creation for persistence"
        author = "Malware Triage Tool"
        severity = "high"
        tags = "rat,persistence"

    strings:
        $st1 = "schtasks /create" nocase ascii wide
        $st2 = "SchTasks.exe" nocase ascii wide
        $st3 = "ITaskScheduler" nocase ascii wide
        $st4 = "TaskScheduler" nocase ascii wide
        $at   = "at.exe" nocase ascii wide

    condition:
        any of them
}


rule Stealer_Credential_Harvesting
{
    meta:
        description = "Detects credential harvesting patterns"
        author = "Malware Triage Tool"
        severity = "critical"
        tags = "stealer,credential"

    strings:
        $mm   = "MiniDumpWriteDump" ascii wide
        $lsa  = "LsaEnumerateLogonSessions" ascii wide
        $cr1  = "CryptUnprotectData" ascii wide
        $logon = "logon" nocase ascii wide
        $pass  = "password" nocase ascii wide
        $cred  = "credential" nocase ascii wide
        $vault = "Windows Vault" nocase ascii wide
        $sam   = "SAM" ascii wide
        $secu  = "SECURITY" ascii wide
        $sys   = "SYSTEM" ascii wide
        $dip   = "dpapi" nocase ascii wide
        $mimik = "mimikatz" nocase ascii wide
        $sekur = "sekurlsa" nocase ascii wide

    condition:
        $mimik or $sekur or ($mm and 2 of ($lsa, $cr1, $sam, $secu, $sys)) or
        (3 of ($pass, $cred, $vault, $dip, $logon) and $cr1)
}
