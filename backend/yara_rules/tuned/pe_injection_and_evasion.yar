/*
 * Tuned PE Injection, Process Hollowing, Packer, and Anti-Analysis Rules
 */

import "pe"
import "math"

private rule IsValidPE {
    condition:
        filesize >= 256 and
        filesize < 50MB and
        uint16(0) == 0x5A4D and
        uint32(0x3C) < filesize - 4 and
        uint32(uint32(0x3C)) == 0x00004550
}

rule PE_Process_Injection_Classic {
    meta:
        author = "Malware Triage Pipeline"
        description = "Detects classic cross-process injection API sequence in PE binaries"
        category = "process_injection"
        severity = "high"
        confidence = "high"
        mitre_attack = "T1055,T1055.001"
        false_positive_risk = "low"
    strings:
        $alloc1 = "VirtualAllocEx" ascii fullword
        $alloc2 = "NtAllocateVirtualMemory" ascii fullword
        $write1 = "WriteProcessMemory" ascii fullword
        $write2 = "NtWriteVirtualMemory" ascii fullword
        $exec1 = "CreateRemoteThread" ascii fullword
        $exec2 = "CreateRemoteThreadEx" ascii fullword
        $exec3 = "NtCreateThreadEx" ascii fullword
        $exec4 = "QueueUserAPC" ascii fullword
        $exec5 = "RtlCreateUserThread" ascii fullword
    condition:
        IsValidPE and
        1 of ($alloc*) and
        1 of ($write*) and
        1 of ($exec*)
}

rule PE_Process_Hollowing_Indicators {
    meta:
        author = "Malware Triage Pipeline"
        description = "Detects PE process hollowing API sequence (unmap section + context hijack + resume)"
        category = "process_hollowing"
        severity = "critical"
        confidence = "high"
        mitre_attack = "T1055.012"
        false_positive_risk = "low"
    strings:
        $unmap1 = "NtUnmapViewOfSection" ascii fullword
        $unmap2 = "ZwUnmapViewOfSection" ascii fullword
        $ctx1 = "SetThreadContext" ascii fullword
        $ctx2 = "GetThreadContext" ascii fullword
        $resume = "ResumeThread" ascii fullword
        $create = /CreateProcess[AW]/ ascii
    condition:
        IsValidPE and
        1 of ($unmap*) and
        1 of ($ctx*) and
        $resume and
        $create
}

rule PE_Anti_Analysis_And_Sandbox_Evasion {
    meta:
        author = "Malware Triage Pipeline"
        description = "Detects PE binaries combining advanced anti-debugging with multiple sandbox/VM probes"
        category = "anti_debug_evasion"
        severity = "medium"
        confidence = "medium"
        mitre_attack = "T1622,T1497.001"
        false_positive_risk = "low"
    strings:
        $dbg1 = "CheckRemoteDebuggerPresent" ascii fullword
        $dbg2 = "NtQueryInformationProcess" ascii fullword
        $vm1 = "SbieDll.dll" ascii wide nocase
        $vm2 = "VBoxService" ascii wide nocase
        $vm3 = "VBoxGuest" ascii wide nocase
        $vm4 = "vmtoolsd" ascii wide nocase
        $vm5 = "VMware" ascii wide nocase
        $vm6 = "QEMU" ascii wide nocase
        $tool1 = "x64dbg" ascii wide nocase
        $tool2 = "ollydbg" ascii wide nocase
        $tool3 = "wireshark" ascii wide nocase
    condition:
        IsValidPE and
        1 of ($dbg*) and
        (2 of ($vm*) or 2 of ($tool*) or (1 of ($vm*) and 1 of ($tool*)))
}

rule PE_Packer_Section_Markers {
    meta:
        author = "Malware Triage Pipeline"
        description = "Detects common PE packer section names (UPX, Themida, VMProtect, ASPack, Enigma)"
        category = "packer"
        severity = "medium"
        confidence = "high"
        mitre_attack = "T1027.002"
        false_positive_risk = "low"
    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upxsig = "UPX!" ascii
        $vmp0 = ".vmp0" ascii
        $vmp1 = ".vmp1" ascii
        $themida = ".themida" ascii
        $aspack = ".aspack" ascii
        $enigma = ".enigma1" ascii
    condition:
        IsValidPE and
        (($upx0 and $upx1) or ($upx0 and $upxsig) or $vmp0 or $vmp1 or $themida or $aspack or $enigma)
}

rule PE_High_Entropy_Writable_Code_And_TLS {
    meta:
        author = "Malware Triage Pipeline"
        description = "Detects PE binaries with TLS callbacks and writable+executable or high-entropy sections"
        category = "evasion_packing"
        severity = "high"
        confidence = "medium"
        mitre_attack = "T1027,T1055"
        false_positive_risk = "low"
    condition:
        IsValidPE and
        pe.data_directories[pe.IMAGE_DIRECTORY_ENTRY_TLS].virtual_address != 0 and
        for any i in (0..pe.number_of_sections - 1): (
            (pe.sections[i].characteristics & pe.SECTION_MEM_WRITE) != 0 and
            (pe.sections[i].characteristics & pe.SECTION_MEM_EXECUTE) != 0
        )
}

rule PE_High_Entropy_Packed_Section {
    meta:
        author = "Malware Triage Pipeline"
        description = "Detects PE binary containing a high-entropy section (>= 7.3) with minimal imports"
        category = "packer"
        severity = "medium"
        confidence = "medium"
        mitre_attack = "T1027.002"
        false_positive_risk = "low"
    condition:
        IsValidPE and
        pe.number_of_imported_functions <= 8 and
        for any i in (0..pe.number_of_sections - 1): (
            pe.sections[i].raw_data_size >= 1024 and
            math.entropy(pe.sections[i].raw_data_offset, pe.sections[i].raw_data_size) >= 7.3
        )
}
