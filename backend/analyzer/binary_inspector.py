"""Static PE and ELF binary header, section, import, capability, and fallback inspection."""

from __future__ import annotations

import datetime as dt
import io
import struct
from pathlib import Path
from typing import Any

import pefile
from elftools.common.exceptions import ELFError
from elftools.elf.constants import P_FLAGS, SH_FLAGS
from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import NoteSection, SymbolTableSection

try:
    import lief  # type: ignore
except ImportError:
    lief = None

from .file_detector import entropy_flag, shannon_entropy
from .hashing import compute_bytes_md5, compute_bytes_sha256
from .models import CapabilityMatch, HeaderInspection, ImportLibrary, SectionInfo

_PACKER_SECTION_MARKERS = (
    "upx",
    ".vmp",
    ".themida",
    ".aspack",
    ".adata",
    ".enigma",
    ".mpress",
    ".petite",
    ".nsp",
    ".pecompact",
    ".yoda",
)

# Unified capability knowledge base shared by PE API imports and ELF symbols.
CAPABILITY_SPECS: dict[str, dict[str, Any]] = {
    "process_injection": {
        "mitre": ["T1055", "T1055.001"],
        "severity": "high",
        "description": "Remote memory allocation, cross-process write, or remote thread injection",
        "apis": {
            "virtualallocex", "writeprocessmemory", "createremotethread",
            "createremotethreadex", "ntcreatethreadex", "rtlcreateuserthread",
            "queueuserapc", "ntqueueapcthread", "openprocess", "ptrace",
            "process_vm_writev", "process_vm_readv",
        },
    },
    "process_hollowing": {
        "mitre": ["T1055.012"],
        "severity": "high",
        "description": "Unmapping and replacing memory sections in a suspended process",
        "apis": {
            "ntunmapviewofsection", "zwunmapviewofsection", "setthreadcontext",
            "getthreadcontext", "resumethread", "ntresumethread",
        },
    },
    "anti_debug_evasion": {
        "mitre": ["T1622", "T1497"],
        "severity": "medium",
        "description": "Debugger presence checks, timing evasion, or environment probing",
        "apis": {
            "isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess",
            "outputdebugstringa", "outputdebugstringw", "gettickcount", "queryperformancecounter",
            "ptrace", "prctl",
        },
    },
    "persistence": {
        "mitre": ["T1547.001", "T1543.003"],
        "severity": "medium",
        "description": "Registry modification, service installation, or autostart persistence",
        "apis": {
            "regsetvalueex", "regsetvalueexa", "regsetvalueexw", "regcreatekeyex",
            "regcreatekeyexa", "regcreatekeyexw", "createservicea", "createservicew",
            "startservicea", "startservicew", "changeserviceconfig",
        },
    },
    "network_c2": {
        "mitre": ["T1071", "T1105"],
        "severity": "medium",
        "description": "Raw sockets, HTTP/WinINet/WinHTTP network communications, or downloaders",
        "apis": {
            "internetopena", "internetopenw", "internetopenurla", "internetopenurlw",
            "httpopenrequesta", "httpopenrequestw", "httpsendrequesta", "httpsendrequestw",
            "winhttpopen", "winhttpconnect", "winhttpsendrequest", "urldownloadtofilea",
            "urldownloadtofilew", "wsastartup", "wsasocket", "socket", "connect",
            "bind", "listen", "accept", "send", "recv", "sendto", "recvfrom",
            "getaddrinfo", "gethostbyname",
        },
    },
    "crypto_ransom": {
        "mitre": ["T1486", "T1027"],
        "severity": "medium",
        "description": "Cryptographic key generation, encryption, or data transformation APIs",
        "apis": {
            "cryptencrypt", "cryptdecrypt", "cryptgenkey", "cryptacquirecontexta",
            "cryptacquirecontextw", "bcryptencrypt", "bcryptdecrypt",
            "bcryptgeneratekeypair", "evp_encryptinit", "evp_cipherinit",
        },
    },
    "credential_access": {
        "mitre": ["T1003.001", "T1555"],
        "severity": "high",
        "description": "Process memory minidumping, privilege escalation, or credential store access",
        "apis": {
            "minidumpwritedump", "adjusttokenprivileges", "lookupprivilegevaluea",
            "lookupprivilegevaluew", "openprocesstoken", "credenumeratea", "credenumeratew",
            "samiconnect", "getspnam",
        },
    },
    "keylogging_spyware": {
        "mitre": ["T1056.001", "T1113"],
        "severity": "high",
        "description": "Keyboard hooking, key-state polling, clipboard capture, or screen capture",
        "apis": {
            "setwindowshookexa", "setwindowshookexw", "getasynckeystate", "getkeystate",
            "getkeyboardstate", "getforegroundwindow", "getclipboarddata", "bitblt",
        },
    },
    "execution_and_dynamic_loading": {
        "mitre": ["T1059", "T1106", "T1129"],
        "severity": "medium",
        "description": "Command/process execution or dynamic runtime symbol resolution",
        "apis": {
            "createprocessa", "createprocessw", "shellexecutea", "shellexecutew",
            "winexec", "loadlibrarya", "loadlibraryw", "loadlibraryexa",
            "getprocaddress", "virtualprotect", "virtualalloc", "execve",
            "execl", "execvp", "system", "popen", "dlopen", "dlsym", "mprotect",
        },
    },
    "rootkit_hooking": {
        "mitre": ["T1014", "T1574.006"],
        "severity": "high",
        "description": "Shared library interposition or directory/syscall symbol hooking",
        "apis": {
            "dlsym", "dlopen", "readdir", "readdir64", "fopen", "fopen64",
            "openat", "unlink", "unlinkat", "getdents", "getdents64",
        },
    },
}

_SUSPICIOUS_PE_APIS = {
    "CreateRemoteThread", "CreateRemoteThreadEx", "VirtualAllocEx", "WriteProcessMemory",
    "OpenProcess", "NtUnmapViewOfSection", "ZwUnmapViewOfSection", "SetThreadContext",
    "ResumeThread", "SetWindowsHookEx", "SetWindowsHookExA", "SetWindowsHookExW",
    "GetAsyncKeyState", "InternetOpen", "InternetOpenA", "InternetOpenW",
    "InternetConnect", "HttpSendRequest", "HttpSendRequestA", "HttpSendRequestW",
    "URLDownloadToFileA", "URLDownloadToFileW", "WSAStartup", "socket", "connect",
    "CryptEncrypt", "CryptDecrypt", "BCryptEncrypt", "ShellExecute", "ShellExecuteA",
    "ShellExecuteW", "WinExec", "CreateProcess", "CreateProcessA", "CreateProcessW",
    "RegSetValue", "RegSetValueExA", "RegCreateKey", "RegCreateKeyExA",
    "MiniDumpWriteDump", "AdjustTokenPrivileges", "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
}

_SUSPICIOUS_ELF_SYMS = {
    "ptrace", "mprotect", "mmap", "munmap", "dlopen", "dlsym",
    "system", "popen", "execve", "fork", "getenv", "setenv",
    "socket", "connect", "bind", "listen", "recv", "send", "dup2",
    "inet_addr", "gethostbyname", "getaddrinfo",
    "fopen", "fwrite", "fread", "rename", "unlink", "readdir", "readdir64",
    "chmod", "chown", "setuid", "setgid", "getpwuid", "getspnam",
}

_PE_MACHINE_MAP = {
    0x014C: ("x86", 32),
    0x8664: ("x64", 64),
    0x01C0: ("ARM", 32),
    0xAA64: ("ARM64", 64),
    0x01C4: ("ARMNT", 32),
}

_ELF_MACHINE_MAP = {
    3: "x86",
    62: "x86_64",
    40: "ARM",
    183: "AArch64",
    8: "MIPS",
    20: "PowerPC",
    21: "PowerPC64",
    243: "RISC-V",
}

_PE_CHAR_MAP = {
    0x0001: "RELOCS_STRIPPED",
    0x0002: "EXECUTABLE_IMAGE",
    0x0004: "LINE_NUMS_STRIPPED",
    0x0008: "LOCAL_SYMS_STRIPPED",
    0x0020: "LARGE_ADDRESS_AWARE",
    0x0100: "32BIT_MACHINE",
    0x0200: "DEBUG_STRIPPED",
    0x1000: "SYSTEM",
    0x2000: "DLL",
    0x4000: "UP_SYSTEM_ONLY",
}


def analyze_capabilities(imports: list[ImportLibrary]) -> list[CapabilityMatch]:
    """Map imported functions/symbols against unified behavioral capability specs."""
    all_apis: dict[str, str] = {}
    for lib in imports:
        for fn in lib.functions:
            clean = fn.split("@")[0].strip()
            if clean:
                all_apis[clean.lower()] = clean

    matches: list[CapabilityMatch] = []
    for cap_name, spec in CAPABILITY_SPECS.items():
        matched = sorted({orig for low, orig in all_apis.items() if low in spec["apis"]})
        if not matched:
            continue
        # Suppress single generic CRT / benign API false positives.
        if cap_name == "rootkit_hooking" and "dlsym" not in {m.lower() for m in matched}:
            continue
        if cap_name == "process_injection" and matched == ["OpenProcess"]:
            continue
        if cap_name == "anti_debug_evasion":
            low_matched = {m.lower() for m in matched}
            strong_evasion = {"checkremotedebuggerpresent", "ntqueryinformationprocess", "ptrace", "prctl"}
            if not (low_matched & strong_evasion):
                continue
        matches.append(
            CapabilityMatch(
                capability=cap_name,
                mitre_attack=list(spec["mitre"]),
                severity=spec["severity"],
                matched_apis=matched,
                description=spec["description"],
            )
        )
    return matches


def _evaluate_section_anomalies(
    name: str,
    virtual_size: int,
    raw_size: int,
    entropy: float,
    permissions: str,
) -> list[str]:
    anomalies: list[str] = []
    if "W" in permissions and "X" in permissions:
        anomalies.append("writable_and_executable")
    if entropy >= 7.0 and raw_size >= 256:
        anomalies.append("high_entropy_packed_or_encrypted")
    if raw_size == 0 and virtual_size > 0:
        anomalies.append("zero_raw_nonzero_virtual")
    if raw_size > 0 and virtual_size > raw_size * 4 and virtual_size - raw_size > 4096:
        anomalies.append("large_virtual_expansion")
    low_name = name.lower()
    if any(marker in low_name for marker in _PACKER_SECTION_MARKERS):
        anomalies.append(f"known_packer_section:{name}")
    return anomalies


def _format_pe_timestamp(ts: int) -> tuple[str, str | None]:
    if ts == 0:
        return "1970-01-01T00:00:00Z", "zeroed_compile_timestamp"
    try:
        parsed = dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc)
    except (OverflowError, OSError, ValueError):
        return f"invalid(0x{ts:08x})", "invalid_compile_timestamp"
    now_year = dt.datetime.now(tz=dt.timezone.utc).year
    anomaly: str | None = None
    if parsed.year < 1995 or parsed.year > now_year + 1:
        anomaly = f"anomalous_compile_timestamp:{parsed.strftime('%Y-%m-%d')}"
    return parsed.strftime("%Y-%m-%dT%H:%M:%SZ"), anomaly


def _inspect_pe_pure_fallback(data: bytes, warnings: list[str]) -> HeaderInspection:
    """Minimal pure-Python PE parser fallback when pefile cannot load a malformed sample."""
    inspection = HeaderInspection(format_type="PE", parse_warnings=warnings)
    if len(data) < 0x40 or data[:2] != b"MZ":
        inspection.anomalies.append("invalid_dos_header")
        return inspection
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        inspection.anomalies.append("invalid_pe_signature")
        return inspection
    machine, _, timestamp, _, _, _, characteristics = struct.unpack_from(
        "<HHIIIHH", data, e_lfanew + 4
    )
    arch, bits = _PE_MACHINE_MAP.get(machine, (f"0x{machine:04x}", 32))
    inspection.architecture = arch
    inspection.bitness = bits
    inspection.endianness = "little"
    ts_str, ts_anom = _format_pe_timestamp(timestamp)
    inspection.compile_timestamp = ts_str
    if ts_anom:
        inspection.anomalies.append(ts_anom)
    if characteristics & 0x2000:
        inspection.binary_subtype = "DLL"
    elif characteristics & 0x1000:
        inspection.binary_subtype = "SYS"
    else:
        inspection.binary_subtype = "EXE"
    inspection.anomalies.append("malformed_pe_headers_fallback_used")
    return inspection


def inspect_pe_detailed(data: bytes) -> tuple[HeaderInspection, str | None, str | None, dict[str, Any]]:
    """Inspect a PE binary returning (HeaderInspection, imphash, rich_hash, legacy_extra_details)."""
    warnings: list[str] = []
    overall_entropy = shannon_entropy(data)

    try:
        pe = pefile.PE(data=data, fast_load=False)
    except Exception as exc:
        warnings.append(f"pefile_parse_error: {exc}")
        fallback = _inspect_pe_pure_fallback(data, warnings)
        return fallback, None, None, {
            "error": str(exc),
            "overall_entropy": overall_entropy,
            "entropy_assessment": entropy_flag(overall_entropy),
            "fallback_used": True,
        }

    try:
        machine = pe.FILE_HEADER.Machine
        arch, bits = _PE_MACHINE_MAP.get(machine, (f"0x{machine:04x}", 32))
        chars = pe.FILE_HEADER.Characteristics
        if chars & 0x2000:
            subtype = "DLL"
        elif chars & 0x1000:
            subtype = "SYS"
        else:
            subtype = "EXE"

        ts_raw = pe.FILE_HEADER.TimeDateStamp
        ts_str, ts_anom = _format_pe_timestamp(ts_raw)
        anomalies: list[str] = []
        if ts_anom:
            anomalies.append(ts_anom)

        opt = pe.OPTIONAL_HEADER
        dll_chars = getattr(opt, "DllCharacteristics", 0)
        mitigations = {
            "ASLR": bool(dll_chars & 0x0040),
            "HIGH_ENTROPY_VA": bool(dll_chars & 0x0020),
            "DEP_NX": bool(dll_chars & 0x0100),
            "NO_SEH": bool(dll_chars & 0x0400),
            "GUARD_CF": bool(dll_chars & 0x4000),
        }
        subsystem_val = getattr(opt, "Subsystem", 0)
        subsystem = pefile.SUBSYSTEM_TYPE.get(subsystem_val, f"0x{subsystem_val:x}")
        ep_rva = getattr(opt, "AddressOfEntryPoint", 0)
        image_base = getattr(opt, "ImageBase", 0)

        sections: list[SectionInfo] = []
        ep_section: str | None = None
        max_raw_end = 0
        for sec in pe.sections:
            sec_name = sec.Name.rstrip(b"\x00").decode("ascii", errors="replace") or "<unnamed>"
            sec_bytes = sec.get_data()
            sec_ent = shannon_entropy(sec_bytes)
            sec_hash = compute_bytes_sha256(sec_bytes)
            sec_md5 = compute_bytes_md5(sec_bytes)
            sc = sec.Characteristics
            perms = (
                ("R" if sc & 0x40000000 else "-")
                + ("W" if sc & 0x80000000 else "-")
                + ("X" if sc & 0x20000000 else "-")
            )
            sec_anoms = _evaluate_section_anomalies(
                sec_name, sec.Misc_VirtualSize, sec.SizeOfRawData, sec_ent, perms
            )
            for a in sec_anoms:
                anomalies.append(f"section:{sec_name}:{a}")

            if sec.VirtualAddress <= ep_rva < sec.VirtualAddress + max(sec.Misc_VirtualSize, sec.SizeOfRawData):
                ep_section = sec_name
                if "W" in perms:
                    anomalies.append(f"entry_point_in_writable_section:{sec_name}")

            raw_end = sec.PointerToRawData + sec.SizeOfRawData
            if raw_end > max_raw_end:
                max_raw_end = raw_end

            sections.append(
                SectionInfo(
                    name=sec_name,
                    virtual_address=hex(sec.VirtualAddress),
                    virtual_size=sec.Misc_VirtualSize,
                    raw_size=sec.SizeOfRawData,
                    entropy=sec_ent,
                    sha256=sec_hash,
                    permissions=perms,
                    anomalies=sec_anoms,
                    raw_offset=sec.PointerToRawData,
                    md5=sec_md5,
                )
            )

        if ep_rva == 0 and subtype == "EXE":
            anomalies.append("zero_entry_point_exe")
        elif ep_section and ep_section not in {".text", "CODE", ".code"}:
            anomalies.append(f"unusual_entry_point_section:{ep_section}")

        # Imports & suspicious APIs
        imports: list[ImportLibrary] = []
        suspicious_imports: list[dict[str, str]] = []
        total_funcs = 0
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
            dll_name = entry.dll.decode("ascii", errors="replace") if entry.dll else "<unknown>"
            funcs: list[str] = []
            for imp in entry.imports:
                if imp.name:
                    fn_name = imp.name.decode("ascii", errors="replace")
                elif imp.ordinal is not None:
                    fn_name = f"ordinal_{imp.ordinal}"
                else:
                    continue
                funcs.append(fn_name)
                if fn_name in _SUSPICIOUS_PE_APIS:
                    suspicious_imports.append({"dll": dll_name, "function": fn_name})
            total_funcs += len(funcs)
            imports.append(ImportLibrary(library=dll_name, functions=funcs))

        if total_funcs <= 5 and subtype == "EXE":
            anomalies.append(f"suspiciously_low_import_count:{total_funcs}")

        # Exports
        exports: list[str] = []
        export_details: list[dict[str, Any]] = []
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                exp_name = exp.name.decode("ascii", errors="replace") if exp.name else None
                exports.append(exp_name or f"ordinal_{exp.ordinal}")
                export_details.append({
                    "name": exp_name,
                    "ordinal": exp.ordinal,
                    "address": hex(exp.address),
                })

        # TLS Callbacks
        tls_callbacks: list[str] = []
        if hasattr(pe, "DIRECTORY_ENTRY_TLS") and pe.DIRECTORY_ENTRY_TLS:
            cb_va = pe.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks
            if cb_va:
                tls_callbacks.append(hex(cb_va))
                anomalies.append("tls_callbacks_present")

        # Debug PDB paths
        pdb_paths: list[str] = []
        for dbg in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []):
            dbg_entry = getattr(dbg, "entry", None)
            if dbg_entry and hasattr(dbg_entry, "PdbFileName"):
                pdb_raw = dbg_entry.PdbFileName
                pdb = pdb_raw.rstrip(b"\x00").decode("utf-8", errors="replace") if isinstance(pdb_raw, bytes) else str(pdb_raw)
                if pdb:
                    pdb_paths.append(pdb)

        # Authenticode directory & optional LIEF signer enrichment
        sec_dir_idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
        has_auth = False
        auth_info: dict[str, Any] = {}
        if sec_dir_idx < len(opt.DATA_DIRECTORY):
            sec_dir = opt.DATA_DIRECTORY[sec_dir_idx]
            if sec_dir.VirtualAddress and sec_dir.Size:
                has_auth = True
                auth_info["security_dir_size"] = sec_dir.Size
        if lief is not None:
            try:
                lief_pe = lief.PE.parse(list(data))
                if lief_pe and getattr(lief_pe, "has_signatures", False):
                    has_auth = True
                    certs = []
                    for sig in lief_pe.signatures:
                        for cert in sig.certificates:
                            certs.append(str(cert.subject))
                    if certs:
                        auth_info["certificates"] = certs[:4]
            except Exception:
                pass

        # Resources
        resources: list[dict[str, Any]] = []
        try:
            if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
                for res_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                    type_name = str(res_type.id)
                    if hasattr(res_type, "directory"):
                        for res_id in res_type.directory.entries:
                            if hasattr(res_id, "directory"):
                                for res_lang in res_id.directory.entries:
                                    res_data = pe.get_data(
                                        res_lang.data.struct.OffsetToData,
                                        res_lang.data.struct.Size,
                                    )
                                    resources.append({
                                        "type": type_name,
                                        "size": res_lang.data.struct.Size,
                                        "entropy": shannon_entropy(res_data),
                                    })
        except Exception:
            pass

        # Version Info
        version_info: dict[str, str] = {}
        try:
            if hasattr(pe, "FileInfo"):
                for fi in pe.FileInfo:
                    entries = fi if isinstance(fi, list) else [fi]
                    for entry in entries:
                        if hasattr(entry, "StringTable"):
                            for st in entry.StringTable:
                                for k, v in st.entries.items():
                                    dk = k.decode("utf-8", errors="replace") if isinstance(k, bytes) else str(k)
                                    dv = v.decode("utf-8", errors="replace") if isinstance(v, bytes) else str(v)
                                    version_info[dk] = dv
        except Exception:
            pass

        # Overlay
        overlay_size = max(0, len(data) - max_raw_end) if max_raw_end > 0 else 0
        overlay_entropy = shannon_entropy(data[max_raw_end:]) if overlay_size > 0 else 0.0
        if overlay_size > 4096 and overlay_entropy >= 7.0:
            anomalies.append("high_entropy_overlay")

        imphash = pe.get_imphash() or None
        rich = pe.parse_rich_header()
        rich_hash = compute_bytes_sha256(rich["clear_data"]) if rich and "clear_data" in rich else None

        capabilities = analyze_capabilities(imports)

        inspection = HeaderInspection(
            format_type="PE",
            architecture=arch,
            bitness=bits,
            endianness="little",
            binary_subtype=subtype,
            subsystem=subsystem,
            entry_point=hex(ep_rva),
            entry_point_section=ep_section,
            compile_timestamp=ts_str,
            image_base=hex(image_base),
            is_pie=mitigations["ASLR"],
            security_mitigations=mitigations,
            sections=sections,
            imports=imports,
            total_imported_functions=total_funcs,
            exports=exports[:200],
            tls_callbacks=tls_callbacks,
            debug_pdb_paths=pdb_paths,
            has_authenticode=has_auth,
            authenticode_info=auth_info,
            overlay_size=overlay_size,
            overlay_entropy=overlay_entropy,
            capabilities=capabilities,
            anomalies=sorted(set(anomalies)),
            parse_warnings=warnings,
        )

        extra = {
            "file_header": {
                "machine": hex(machine),
                "machine_type": pefile.MACHINE_TYPE.get(machine, arch),
                "timestamp": ts_raw,
                "timestamp_human": ts_str,
                "number_of_sections": pe.FILE_HEADER.NumberOfSections,
                "characteristics": hex(chars),
                "characteristics_flags": [name for bit, name in _PE_CHAR_MAP.items() if chars & bit],
            },
            "optional_header": {
                "magic": hex(getattr(opt, "Magic", 0)),
                "subsystem": subsystem_val,
                "subsystem_name": subsystem,
                "image_base": hex(image_base),
                "entry_point": hex(ep_rva),
                "entry_point_section": ep_section,
                "linker_version": f"{getattr(opt, 'MajorLinkerVersion', 0)}.{getattr(opt, 'MinorLinkerVersion', 0)}",
                "os_version": f"{getattr(opt, 'MajorOperatingSystemVersion', 0)}.{getattr(opt, 'MinorOperatingSystemVersion', 0)}",
                "dll_characteristics": hex(dll_chars),
                "aslr": mitigations["ASLR"],
                "high_entropy_va": mitigations["HIGH_ENTROPY_VA"],
                "dep_nx": mitigations["DEP_NX"],
                "seh": not mitigations["NO_SEH"],
                "guard_cf": mitigations["GUARD_CF"],
                "code_integrity": bool(dll_chars & 0x0080),
            },
            "suspicious_imports": suspicious_imports,
            "export_details": export_details[:200],
            "resources": resources,
            "version_info": version_info,
            "overall_entropy": overall_entropy,
            "entropy_assessment": entropy_flag(overall_entropy),
        }
        return inspection, imphash, rich_hash, extra
    finally:
        pe.close()


def inspect_pe(data: bytes) -> tuple[HeaderInspection, str | None, str | None]:
    """Deeply inspect a PE binary, returning (HeaderInspection, imphash, rich_hash)."""
    inspection, imphash, rich_hash, _ = inspect_pe_detailed(data)
    return inspection, imphash, rich_hash


def _inspect_elf_pure_fallback(data: bytes, warnings: list[str]) -> HeaderInspection:
    """Minimal pure-Python ELF header parser fallback when pyelftools rejects malformed input."""
    inspection = HeaderInspection(format_type="ELF", parse_warnings=warnings)
    if len(data) < 52 or not data.startswith(b"\x7fELF"):
        inspection.anomalies.append("invalid_elf_header")
        return inspection
    ei_class = data[4]
    ei_data = data[5]
    bits = 64 if ei_class == 2 else 32
    endian = "little" if ei_data == 1 else "big"
    endian_prefix = "<" if ei_data == 1 else ">"
    e_type, e_machine = struct.unpack_from(f"{endian_prefix}HH", data, 16)
    inspection.bitness = bits
    inspection.endianness = endian
    inspection.architecture = _ELF_MACHINE_MAP.get(e_machine, f"0x{e_machine:x}")
    inspection.binary_subtype = {1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN", 4: "ET_CORE"}.get(
        e_type, f"0x{e_type:x}"
    )
    inspection.anomalies.append("malformed_elf_headers_fallback_used")
    return inspection


def inspect_elf_detailed(data: bytes) -> tuple[HeaderInspection, dict[str, Any]]:
    """Deeply inspect an ELF binary using pyelftools, returning (HeaderInspection, legacy_extra_details)."""
    warnings: list[str] = []
    overall_entropy = shannon_entropy(data)

    try:
        elf = ELFFile(io.BytesIO(data))
    except (ELFError, Exception) as exc:
        warnings.append(f"pyelftools_parse_error: {exc}")
        fallback = _inspect_elf_pure_fallback(data, warnings)
        return fallback, {
            "error": str(exc),
            "overall_entropy": overall_entropy,
            "entropy_assessment": entropy_flag(overall_entropy),
            "fallback_used": True,
        }

    hdr = elf.header
    bits = elf.elfclass
    endian = "little" if elf.little_endian else "big"
    e_type = str(hdr["e_type"])
    e_machine = str(hdr["e_machine"])
    ep_addr = int(hdr["e_entry"])
    anomalies: list[str] = []

    if hdr["e_shnum"] == 0:
        anomalies.append("stripped_section_headers")

    # Segments
    segments: list[dict[str, Any]] = []
    interpreter: str | None = None
    nx_stack = True
    has_gnu_stack = False
    for seg in elf.iter_segments():
        p_type = str(seg["p_type"])
        p_flags = int(seg["p_flags"])
        perms = (
            ("R" if p_flags & P_FLAGS.PF_R else "-")
            + ("W" if p_flags & P_FLAGS.PF_W else "-")
            + ("X" if p_flags & P_FLAGS.PF_X else "-")
        )
        segments.append(
            {
                "type": p_type,
                "offset": hex(seg["p_offset"]),
                "vaddr": hex(seg["p_vaddr"]),
                "virtual_address": hex(seg["p_vaddr"]),
                "filesz": seg["p_filesz"],
                "file_size": seg["p_filesz"],
                "memsz": seg["p_memsz"],
                "memory_size": seg["p_memsz"],
                "flags": hex(p_flags),
                "permissions": perms,
                "is_executable": bool(p_flags & P_FLAGS.PF_X),
                "is_writable": bool(p_flags & P_FLAGS.PF_W),
            }
        )
        if p_type == "PT_INTERP":
            raw_interp = seg.data().rstrip(b"\x00")
            interpreter = raw_interp.decode("utf-8", errors="replace")
        elif p_type == "PT_GNU_STACK":
            has_gnu_stack = True
            if p_flags & P_FLAGS.PF_X:
                nx_stack = False
                anomalies.append("executable_stack_pt_gnu_stack")
        elif p_type == "PT_LOAD" and "W" in perms and "X" in perms:
            anomalies.append("writable_executable_pt_load_segment")

    # Sections
    sections: list[SectionInfo] = []
    ep_section: str | None = None
    needed_libs: list[str] = []
    rpath_runpath: list[str] = []
    imported_syms: list[str] = []
    exported_syms: list[str] = []
    all_symbols: list[str] = []
    suspicious_symbols: list[str] = []
    build_id: str | None = None

    for sec in elf.iter_sections():
        sec_name = sec.name or "<unnamed>"
        sh_type = str(sec["sh_type"])
        sh_flags = int(sec["sh_flags"])
        sh_size = int(sec["sh_size"])
        sh_addr = int(sec["sh_addr"])
        sh_offset = int(sec["sh_offset"])

        perms = (
            ("A" if sh_flags & SH_FLAGS.SHF_ALLOC else "-")
            + ("W" if sh_flags & SH_FLAGS.SHF_WRITE else "-")
            + ("X" if sh_flags & SH_FLAGS.SHF_EXECINSTR else "-")
        )
        sec_bytes = b""
        if sh_type != "SHT_NOBITS" and sh_size > 0 and sh_offset + sh_size <= len(data):
            sec_bytes = data[sh_offset : sh_offset + sh_size]
        sec_ent = shannon_entropy(sec_bytes)
        sec_hash = compute_bytes_sha256(sec_bytes)
        sec_anoms = _evaluate_section_anomalies(sec_name, sh_size, len(sec_bytes), sec_ent, perms)
        for a in sec_anoms:
            anomalies.append(f"section:{sec_name}:{a}")

        if sh_addr and sh_addr <= ep_addr < sh_addr + sh_size:
            ep_section = sec_name

        sections.append(
            SectionInfo(
                name=sec_name,
                virtual_address=hex(sh_addr),
                virtual_size=sh_size,
                raw_size=len(sec_bytes),
                entropy=sec_ent,
                sha256=sec_hash,
                permissions=perms,
                section_type=sh_type,
                anomalies=sec_anoms,
                raw_offset=sh_offset,
            )
        )

        if isinstance(sec, DynamicSection):
            for tag in sec.iter_tags():
                if tag.entry.d_tag == "DT_NEEDED":
                    needed_libs.append(str(tag.needed))
                elif tag.entry.d_tag in {"DT_RPATH", "DT_RUNPATH"}:
                    val = str(getattr(tag, "rpath", getattr(tag, "runpath", "")))
                    rpath_runpath.append(val)
                    if any(p in val for p in ("/tmp", "/dev/shm", ".")):
                        anomalies.append(f"suspicious_rpath:{val}")
        elif isinstance(sec, SymbolTableSection):
            for sym in sec.iter_symbols():
                if not sym.name:
                    continue
                all_symbols.append(sym.name)
                if sym.name in _SUSPICIOUS_ELF_SYMS:
                    suspicious_symbols.append(sym.name)
                shndx = sym["st_shndx"]
                if shndx == "SHN_UNDEF":
                    imported_syms.append(sym.name)
                elif sym["st_info"]["bind"] in {"STB_GLOBAL", "STB_WEAK"} and sec_name == ".dynsym":
                    exported_syms.append(sym.name)
        elif isinstance(sec, NoteSection):
            for note in sec.iter_notes():
                if note["n_type"] == "NT_GNU_BUILD_ID":
                    desc = note["n_desc"]
                    build_id = desc if isinstance(desc, str) else bytes(desc).hex()

    imports: list[ImportLibrary] = []
    if needed_libs or imported_syms:
        imports.append(
            ImportLibrary(
                library=", ".join(needed_libs) if needed_libs else "ELF_DYNAMIC_SYMBOLS",
                functions=sorted(set(imported_syms)),
            )
        )
    if not needed_libs and e_type in {"ET_EXEC", "ET_DYN"} and not imported_syms:
        anomalies.append("statically_linked_or_no_dynamic_imports")

    is_pie = e_type == "ET_DYN" and interpreter is not None
    mitigations = {
        "PIE": is_pie,
        "NX_STACK": nx_stack if has_gnu_stack else False,
    }
    capabilities = analyze_capabilities(imports)

    inspection = HeaderInspection(
        format_type="ELF",
        architecture=e_machine,
        bitness=bits,
        endianness=endian,
        binary_subtype=e_type,
        entry_point=hex(ep_addr),
        entry_point_section=ep_section,
        is_pie=is_pie,
        interpreter=interpreter,
        security_mitigations=mitigations,
        sections=sections,
        segments=segments,
        imports=imports,
        total_imported_functions=len(set(imported_syms)),
        exports=sorted(set(exported_syms))[:200],
        rpath_runpath=rpath_runpath,
        build_id=build_id,
        capabilities=capabilities,
        anomalies=sorted(set(anomalies)),
        parse_warnings=warnings,
    )

    extra = {
        "elf_header": {
            "class": bits,
            "data_encoding": hdr["e_ident"]["EI_DATA"],
            "type": e_type,
            "machine": e_machine,
            "entry_point": hex(ep_addr),
            "entry_point_section": ep_section,
            "num_sections": elf.num_sections(),
            "num_segments": elf.num_segments(),
            "interpreter": interpreter,
            "build_id": build_id,
        },
        "dynamic_libraries": needed_libs,
        "symbols_count": len(all_symbols),
        "symbols_sample": all_symbols[:100],
        "suspicious_symbols": sorted(set(suspicious_symbols)),
        "overall_entropy": overall_entropy,
        "entropy_assessment": entropy_flag(overall_entropy),
    }
    return inspection, extra


def inspect_elf(data: bytes) -> HeaderInspection:
    """Deeply inspect an ELF binary using pyelftools."""
    inspection, _ = inspect_elf_detailed(data)
    return inspection


def inspect_binary_headers(data: bytes, file_type: str) -> tuple[HeaderInspection, str | None, str | None]:
    """Dispatch binary inspection by detected magic format."""
    if file_type in {"PE", "DOS/MZ"} and data[:2] == b"MZ":
        return inspect_pe(data)
    if file_type == "ELF" or data.startswith(b"\x7fELF"):
        return inspect_elf(data), None, None
    return HeaderInspection(format_type="OTHER"), None, None


def inspect_binary_headers_from_file(file_path: str | Path) -> tuple[HeaderInspection, str | None, str | None]:
    """Convenience helper to inspect a file path directly."""
    data = Path(file_path).read_bytes()
    if data[:2] == b"MZ":
        return inspect_pe(data)
    if data.startswith(b"\x7fELF"):
        return inspect_elf(data), None, None
    return HeaderInspection(format_type="OTHER"), None, None
