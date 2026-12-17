/*
 * Tuned ELF Threat, Rootkit, Anti-Debug, and Persistence Rules
 */

import "elf"

private rule IsValidELF {
    condition:
        filesize >= 64 and
        filesize < 50MB and
        uint32(0) == 0x464C457F
}

rule ELF_LD_PRELOAD_Rootkit_Hooks {
    meta:
        author = "Malware Triage Pipeline"
        description = "Detects ELF shared object or binary implementing LD_PRELOAD userland rootkit symbol interposition"
        category = "rootkit_hooking"
        severity = "critical"
        confidence = "high"
        mitre_attack = "T1014,T1574.006"
        false_positive_risk = "low"
    strings:
        $preload1 = "/etc/ld.so.preload" ascii
        $preload2 = "LD_PRELOAD" ascii fullword
        $dlsym = "dlsym" ascii fullword
        $rtld = "RTLD_NEXT" ascii fullword
        $hook1 = "readdir" ascii fullword
        $hook2 = "readdir64" ascii fullword
        $hook3 = "getdents" ascii fullword
        $hook4 = "fopen" ascii fullword
    condition:
        IsValidELF and
        1 of ($preload*) and
        $dlsym and
        ($rtld or 2 of ($hook*))
}

rule ELF_Ptrace_AntiDebug_And_Proc_Check {
    meta:
        author = "Malware Triage Pipeline"
        description = "Detects ELF binary using ptrace anti-debugging or process inspection combined with /proc checks"
        category = "anti_debug_evasion"
        severity = "high"
        confidence = "medium"
        mitre_attack = "T1622,T1055.008"
        false_positive_risk = "low"
    strings:
        $ptrace = "ptrace" ascii fullword
        $traceme = "PTRACE_TRACEME" ascii
        $poketext = "PTRACE_POKETEXT" ascii
        $proc_status = "/proc/self/status" ascii
        $tracerpid = "TracerPid" ascii
        $proc_maps = "/proc/self/maps" ascii
    condition:
        IsValidELF and
        $ptrace and
        (1 of ($traceme, $poketext) or 2 of ($proc_status, $tracerpid, $proc_maps))
}

rule ELF_Reverse_Shell_And_Persistence {
    meta:
        author = "Malware Triage Pipeline"
        description = "Detects ELF binary combining socket reverse shell primitives with Linux persistence paths"
        category = "network_c2"
        severity = "critical"
        confidence = "high"
        mitre_attack = "T1059.004,T1053.003"
        false_positive_risk = "low"
    strings:
        $sock = "socket" ascii fullword
        $conn = "connect" ascii fullword
        $dup2 = "dup2" ascii fullword
        $sh1 = "/bin/sh" ascii
        $sh2 = "/bin/bash" ascii
        $devtcp = "/dev/tcp/" ascii
        $pers1 = "/etc/cron" ascii
        $pers2 = "/etc/systemd/system" ascii
        $pers3 = "/etc/rc.local" ascii
        $pers4 = "/dev/shm/" ascii
    condition:
        IsValidELF and
        (($sock and $conn and $dup2) or $devtcp) and
        1 of ($sh*) and
        1 of ($pers*)
}

rule ELF_Executable_Stack_Anomaly {
    meta:
        author = "Malware Triage Pipeline"
        description = "Detects ELF binary with an executable PT_GNU_STACK segment and suspicious shell execution"
        category = "execution_and_dynamic_loading"
        severity = "medium"
        confidence = "medium"
        mitre_attack = "T1059.004"
        false_positive_risk = "low"
    strings:
        $exec1 = "execve" ascii fullword
        $exec2 = "popen" ascii fullword
        $sh = "/bin/sh" ascii
        $tmp = "/tmp/" ascii
    condition:
        IsValidELF and
        for any i in (0..elf.number_of_segments - 1): (
            elf.segments[i].type == elf.PT_GNU_STACK and
            (elf.segments[i].flags & elf.PF_X) != 0
        ) and
        1 of ($exec1, $exec2) and
        ($sh or $tmp)
}
