/*
 * Malware Triage & IOC Generator — YARA Rules
 * General suspicious string patterns
 */

rule Suspicious_PowerShell_Encoded
{
    meta:
        description = "Detects encoded PowerShell commands"
        author = "Malware Triage Tool"
        severity = "medium"
        tags = "powershell,evasion"

    strings:
        $enc1 = "EncodedCommand" nocase
        $enc2 = "-enc " nocase
        $enc3 = "-e " nocase
        $b64  = /[A-Za-z0-9+\/]{40,}={0,2}/ wide ascii
        $ps   = "powershell" nocase wide ascii
        $iex  = "Invoke-Expression" nocase wide ascii
        $iex2 = "IEX" wide ascii
        $down = "DownloadString" nocase wide ascii
        $down2= "WebClient" nocase wide ascii

    condition:
        ($ps or $iex or $iex2) and ($enc1 or $enc2 or $down or $down2 or ($enc3 and $b64))
}


rule Suspicious_Process_Injection
{
    meta:
        description = "Detects common process injection API patterns"
        author = "Malware Triage Tool"
        severity = "high"
        tags = "injection,process"

    strings:
        $vax  = "VirtualAllocEx" ascii wide
        $wpm  = "WriteProcessMemory" ascii wide
        $crt  = "CreateRemoteThread" ascii wide
        $op   = "OpenProcess" ascii wide
        $nt   = "NtUnmapViewOfSection" ascii wide
        $zw   = "ZwUnmapViewOfSection" ascii wide
        $qip  = "NtQueryInformationProcess" ascii wide

    condition:
        2 of them
}


rule AntiDebug_Techniques
{
    meta:
        description = "Detects anti-debugging techniques"
        author = "Malware Triage Tool"
        severity = "medium"
        tags = "antidebug,evasion"

    strings:
        $d1 = "IsDebuggerPresent" ascii wide
        $d2 = "CheckRemoteDebuggerPresent" ascii wide
        $d3 = "NtQueryInformationProcess" ascii wide
        $d4 = "OutputDebugString" ascii wide
        $d5 = "FindWindow" ascii wide
        $d6 = "GetTickCount" ascii wide
        $d7 = "QueryPerformanceCounter" ascii wide
        $d8 = "CloseHandle" ascii wide
        $d9 = "UnhandledExceptionFilter" ascii wide

    condition:
        3 of them
}


rule Suspicious_Network_Activity
{
    meta:
        description = "Detects suspicious network connectivity patterns"
        author = "Malware Triage Tool"
        severity = "medium"
        tags = "network,c2"

    strings:
        $ws  = "WSAStartup" ascii wide
        $s1  = "socket" ascii wide
        $c1  = "connect" ascii wide
        $r1  = "recv" ascii wide
        $sd  = "send" ascii wide
        $io  = "InternetOpen" ascii wide
        $ic  = "InternetConnect" ascii wide
        $hr  = "HttpSendRequest" ascii wide
        $wc  = "WinHttpOpen" ascii wide
        $dl  = "URLDownloadToFile" ascii wide

    condition:
        3 of them
}


rule Suspicious_Registry_Persistence
{
    meta:
        description = "Detects registry persistence mechanisms"
        author = "Malware Triage Tool"
        severity = "high"
        tags = "persistence,registry"

    strings:
        $r1 = "RegCreateKey" ascii wide
        $r2 = "RegSetValue" ascii wide
        $r3 = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" nocase ascii wide
        $r4 = "HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" nocase ascii wide
        $r5 = "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon" nocase ascii wide

    condition:
        any of ($r3, $r4, $r5) or ($r1 and $r2)
}


rule Keylogger_Indicators
{
    meta:
        description = "Detects keylogging API usage"
        author = "Malware Triage Tool"
        severity = "high"
        tags = "keylogger,spyware"

    strings:
        $k1 = "SetWindowsHookEx" ascii wide
        $k2 = "GetAsyncKeyState" ascii wide
        $k3 = "GetKeyState" ascii wide
        $k4 = "keybd_event" ascii wide
        $k5 = "mouse_event" ascii wide
        $k6 = "MapVirtualKey" ascii wide

    condition:
        2 of them
}
