"""Advanced static forensics: Capstone disassembly, hex dump, crypto/compiler ID,
entropy curves, archive/PDF/OLE2/script inspectors, attack surface vectors, and YARA rule synthesis.
"""

from __future__ import annotations

import io
import re
import struct
import zipfile
from pathlib import Path
from typing import Any

try:
    import capstone  # type: ignore

    HAS_CAPSTONE = True
except Exception:
    capstone = None
    HAS_CAPSTONE = False

import pefile
from elftools.elf.elffile import ELFFile

from .file_detector import shannon_entropy
from .models import HeaderInspection, IoCEntry, StringFinding, YaraMatch

# Known cryptographic constants (little/big-endian signatures)
_CRYPTO_SIGNATURES: list[tuple[str, str, bytes, str]] = [
    (
        "AES S-Box",
        "Symmetric Block Cipher (AES/Rijndael)",
        bytes.fromhex("637c777bf26b6fc53001672bfed7ab76"),
        "T1027 / T1486",
    ),
    (
        "AES Inverse S-Box",
        "Symmetric Block Cipher Decryption",
        bytes.fromhex("52096ad53036a538bf40a39e81f3d7fb"),
        "T1027 / T1486",
    ),
    (
        "SHA-256 Constants (LE)",
        "Cryptographic Hash (SHA-256)",
        struct.pack("<4I", 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A),
        "T1027",
    ),
    (
        "SHA-256 Constants (BE)",
        "Cryptographic Hash (SHA-256)",
        struct.pack(">4I", 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A),
        "T1027",
    ),
    (
        "MD5 Init State (LE)",
        "Cryptographic Hash (MD5)",
        struct.pack("<4I", 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476),
        "T1027",
    ),
    (
        "CRC32 Polynomial (LE)",
        "Checksum / API Hashing (CRC32 IEEE)",
        struct.pack("<I", 0xEDB88320),
        "T1027.007",
    ),
    (
        "Base64 Alphabet",
        "Encoding / Obfuscation Table",
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
        "T1132.001",
    ),
]


def compute_entropy_profile(
    data: bytes,
    sections: list[dict[str, Any]] | None = None,
    bins: int = 64,
) -> list[dict[str, Any]]:
    """Compute evenly spaced entropy bins across file bytes for visualization."""
    if not data:
        return []
    n = len(data)
    bucket_count = min(bins, max(1, n // 64)) if n > 64 else 1
    step = max(1, n // bucket_count)

    sec_ranges: list[tuple[int, int, str]] = []
    for s in sections or []:
        raw_off = int(s.get("raw_offset", 0) or 0)
        raw_sz = int(s.get("raw_size", 0) or 0)
        if raw_sz > 0:
            sec_ranges.append((raw_off, raw_off + raw_sz, str(s.get("name", ""))))

    profile: list[dict[str, Any]] = []
    for idx in range(bucket_count):
        start = idx * step
        end = n if idx == bucket_count - 1 else min(n, (idx + 1) * step)
        chunk = data[start:end]
        sec_name = next((name for a, b, name in sec_ranges if a <= start < b), None)
        profile.append(
            {
                "index": idx,
                "offset": start,
                "offset_hex": hex(start),
                "size": len(chunk),
                "entropy": shannon_entropy(chunk),
                "section": sec_name,
            }
        )
    return profile


def format_hex_dump(data: bytes, base_offset: int = 0, length: int = 256) -> list[dict[str, Any]]:
    """Format a structured 16-byte-per-row hex + ASCII dump slice."""
    slice_data = data[:length]
    rows: list[dict[str, Any]] = []
    for off in range(0, len(slice_data), 16):
        chunk = slice_data[off : off + 16]
        hex_str = " ".join(f"{b:02x}" for b in chunk)
        ascii_str = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        rows.append(
            {
                "offset": f"0x{base_offset + off:08x}",
                "hex": hex_str,
                "ascii": ascii_str,
            }
        )
    return rows


def _find_entry_raw_offset(data: bytes, inspection: HeaderInspection) -> tuple[int | None, int]:
    """Resolve raw file offset and virtual address of PE/ELF entry point."""
    if inspection.format_type == "PE" and data[:2] == b"MZ":
        try:
            pe = pefile.PE(data=data, fast_load=True)
            ep_rva = getattr(pe.OPTIONAL_HEADER, "AddressOfEntryPoint", 0)
            image_base = getattr(pe.OPTIONAL_HEADER, "ImageBase", 0)
            raw_off = pe.get_offset_from_rva(ep_rva) if ep_rva else 0
            pe.close()
            if 0 <= raw_off < len(data):
                return raw_off, image_base + ep_rva
        except Exception:
            return None, 0
    if inspection.format_type == "ELF" and data.startswith(b"\x7fELF"):
        try:
            elf = ELFFile(io.BytesIO(data))
            ep = int(elf.header["e_entry"])
            for seg in elf.iter_segments():
                vaddr = int(seg["p_vaddr"])
                filesz = int(seg["p_filesz"])
                off = int(seg["p_offset"])
                if vaddr <= ep < vaddr + filesz:
                    raw_off = off + (ep - vaddr)
                    if 0 <= raw_off < len(data):
                        return raw_off, ep
        except Exception:
            return None, 0
    return None, 0


def disassemble_entry_point(
    data: bytes,
    inspection: HeaderInspection,
    max_bytes: int = 160,
    max_instructions: int = 40,
) -> dict[str, Any]:
    """Disassemble bytes at PE/ELF entry point using Capstone and flag suspicious opcodes."""
    raw_off, va = _find_entry_raw_offset(data, inspection)
    if raw_off is None:
        return {
            "available": False,
            "reason": "Entry point offset unavailable or non-executable format",
            "instructions": [],
            "notes": [],
            "entry_hex_dump": [],
        }

    code_slice = data[raw_off : raw_off + max_bytes]
    entry_hex = format_hex_dump(code_slice, base_offset=raw_off, length=min(128, len(code_slice)))

    if not HAS_CAPSTONE:
        return {
            "available": False,
            "reason": "capstone not installed",
            "raw_offset": hex(raw_off),
            "virtual_address": hex(va),
            "instructions": [],
            "notes": [],
            "entry_hex_dump": entry_hex,
        }

    arch_str = (inspection.architecture or "").lower()
    bits = inspection.bitness or 64
    endian_flag = capstone.CS_MODE_BIG_ENDIAN if inspection.endianness == "big" else capstone.CS_MODE_LITTLE_ENDIAN

    if "arm64" in arch_str or "aarch64" in arch_str:
        cs_arch, cs_mode = capstone.CS_ARCH_ARM64, endian_flag
    elif "arm" in arch_str:
        cs_arch, cs_mode = capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM | endian_flag
    elif bits == 32 or "x86" in arch_str and "64" not in arch_str:
        cs_arch, cs_mode = capstone.CS_ARCH_X86, capstone.CS_MODE_32
    else:
        cs_arch, cs_mode = capstone.CS_ARCH_X86, capstone.CS_MODE_64

    md = capstone.Cs(cs_arch, cs_mode)
    instructions: list[dict[str, Any]] = []
    notes: list[str] = []
    nop_count = 0
    int3_count = 0

    for insn in md.disasm(code_slice, va):
        mnem = insn.mnemonic.lower()
        op_str = insn.op_str
        tag = ""
        if mnem in {"syscall", "sysenter", "svc"} or (mnem == "int" and "0x80" in op_str.lower()):
            tag = "direct_syscall"
        elif mnem in {"call", "jmp"} and any(reg in op_str.lower() for reg in ("rax", "rbx", "rcx", "rdx", "eax", "ebx", "ecx", "edx", "[")):
            tag = "indirect_branch"
        elif "fs:" in op_str.lower() or "gs:" in op_str.lower():
            tag = "teb_peb_access"
        elif mnem == "nop":
            nop_count += 1
        elif mnem == "int3":
            int3_count += 1

        instructions.append(
            {
                "address": hex(insn.address),
                "bytes": insn.bytes.hex(" "),
                "mnemonic": insn.mnemonic,
                "op_str": op_str,
                "tag": tag,
            }
        )
        if len(instructions) >= max_instructions:
            break

    if nop_count >= 12:
        notes.append(f"NOP sled / placeholder padding detected at entry point ({nop_count} consecutive/total NOPs)")
    if int3_count >= 8:
        notes.append(f"INT3 breakpoint padding detected at entry point ({int3_count} INT3 instructions)")
    if any(i["tag"] == "teb_peb_access" for i in instructions):
        notes.append("TEB/PEB segment register access observed near entry point (common in manual API resolution / shellcode)")
    if any(i["tag"] == "direct_syscall" for i in instructions):
        notes.append("Direct syscall instruction observed at entry point")

    return {
        "available": True,
        "engine": f"capstone/{capstone.__version__}",
        "architecture": f"{inspection.architecture or 'x64'} ({bits}-bit)",
        "raw_offset": hex(raw_off),
        "virtual_address": hex(va),
        "instruction_count": len(instructions),
        "instructions": instructions,
        "notes": notes,
        "entry_hex_dump": entry_hex,
    }


def detect_crypto_and_compilers(data: bytes, inspection: HeaderInspection) -> dict[str, Any]:
    """Identify cryptographic constants and compiler/packer/runtime fingerprints."""
    crypto_hits: list[dict[str, Any]] = []
    for name, category, needle, mitre in _CRYPTO_SIGNATURES:
        pos = data.find(needle)
        if pos != -1:
            crypto_hits.append(
                {
                    "algorithm": name,
                    "category": category,
                    "offset": hex(pos),
                    "mitre_attack": mitre,
                }
            )

    fingerprints: list[dict[str, str]] = []
    lower_data = data[: min(len(data), 4 * 1024 * 1024)]

    if inspection.format_type == "PE":
        try:
            pe = pefile.PE(data=data, fast_load=True)
            com_idx = pefile.DIRECTORY_ENTRY.get("IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR", 14)
            if com_idx < len(pe.OPTIONAL_HEADER.DATA_DIRECTORY):
                clr = pe.OPTIONAL_HEADER.DATA_DIRECTORY[com_idx]
                if clr.VirtualAddress and clr.Size:
                    fingerprints.append({"name": ".NET / CLR Assembly", "category": "runtime", "evidence": "COM Descriptor directory present"})
            if pe.parse_rich_header():
                fingerprints.append({"name": "Microsoft Visual C++ (MSVC)", "category": "compiler", "evidence": "Rich Header present"})
            pe.close()
        except Exception:
            pass
        if b"BSJB" in lower_data:
            if not any(f["name"].startswith(".NET") for f in fingerprints):
                fingerprints.append({"name": ".NET CLR Metadata", "category": "runtime", "evidence": "BSJB header signature"})

    if b"Go buildinfo" in lower_data or b"runtime.gopanic" in lower_data or any(s.name == ".gopclntab" for s in inspection.sections):
        fingerprints.append({"name": "Go (Golang)", "category": "compiler", "evidence": "Go runtime/buildinfo symbols"})
    if b"rust_begin_unwind" in lower_data or b"/rustc/" in lower_data:
        fingerprints.append({"name": "Rust", "category": "compiler", "evidence": "Rust panic/rustc markers"})
    if b"MEI\x0c\x0b\x0a\x0b\x0e" in data[-4096:] or b"_MEIPASS" in lower_data:
        fingerprints.append({"name": "PyInstaller Bundle", "category": "packer_bundler", "evidence": "PyInstaller MEI archive cookie"})
    if b"UPX!" in lower_data or any("upx" in s.name.lower() for s in inspection.sections):
        fingerprints.append({"name": "UPX Packer", "category": "packer", "evidence": "UPX section/magic"})
    if b".themida" in lower_data or any("themida" in s.name.lower() for s in inspection.sections):
        fingerprints.append({"name": "Themida / WinLicense", "category": "protector", "evidence": ".themida marker"})
    if b".vmp0" in lower_data or any(".vmp" in s.name.lower() for s in inspection.sections):
        fingerprints.append({"name": "VMProtect", "category": "protector", "evidence": ".vmp section marker"})
    if b"GCC: (" in lower_data:
        fingerprints.append({"name": "GCC", "category": "compiler", "evidence": "GCC .comment string"})
    if b"clang version" in lower_data:
        fingerprints.append({"name": "LLVM / Clang", "category": "compiler", "evidence": "Clang version string"})

    return {
        "crypto_constants": crypto_hits,
        "compiler_packer_fingerprints": fingerprints,
    }


def inspect_non_binary_artifact(data: bytes, file_type: str, filename: str = "") -> dict[str, Any] | None:
    """Deep static inspection for ZIP/OOXML archives, PDFs, OLE2 docs, and scripts."""
    ext = Path(filename).suffix.lower()

    # 1. ZIP / OOXML / JAR / APK
    if file_type == "ZIP" or ext in {".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk"}:
        try:
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                entries: list[dict[str, Any]] = []
                suspicious_members: list[str] = []
                has_macros = False
                encrypted_count = 0
                total_uncompressed = 0
                for info in zf.infolist()[:250]:
                    is_enc = bool(info.flag_bits & 0x1)
                    if is_enc:
                        encrypted_count += 1
                    total_uncompressed += info.file_size
                    low = info.filename.lower()
                    flags: list[str] = []
                    if is_enc:
                        flags.append("encrypted")
                    if "vbaproject.bin" in low:
                        has_macros = True
                        flags.append("vba_macro_project")
                    if low.endswith((".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".elf", ".so")):
                        flags.append("embedded_executable_or_script")
                        suspicious_members.append(info.filename)
                    if re.search(r"\.[a-z0-9]{2,4}\.(exe|scr|bat|ps1|vbs|js|cmd)$", low):
                        flags.append("double_extension")
                    entries.append(
                        {
                            "name": info.filename,
                            "compressed_size": info.compress_size,
                            "uncompressed_size": info.file_size,
                            "encrypted": is_enc,
                            "flags": flags,
                        }
                    )
                ratio = round(total_uncompressed / max(1, len(data)), 2)
                anomalies: list[str] = []
                if has_macros:
                    anomalies.append("ooxml_vba_macro_present")
                if encrypted_count:
                    anomalies.append(f"encrypted_entries:{encrypted_count}")
                if suspicious_members:
                    anomalies.append(f"nested_executables_or_scripts:{len(suspicious_members)}")
                if ratio > 50 and total_uncompressed > 10 * 1024 * 1024:
                    anomalies.append(f"high_compression_ratio:{ratio}x")
                return {
                    "artifact_kind": "Archive / OOXML",
                    "total_entries": len(zf.infolist()),
                    "encrypted_entries": encrypted_count,
                    "has_vba_macros": has_macros,
                    "compression_ratio": ratio,
                    "anomalies": anomalies,
                    "entries": entries[:100],
                }
        except Exception as exc:
            return {"artifact_kind": "Archive / OOXML", "error": str(exc), "anomalies": ["malformed_zip_container"]}

    # 2. PDF Document
    if file_type == "PDF" or ext == ".pdf":
        text = data.decode("latin1", errors="ignore")
        keywords = [
            "/JavaScript", "/JS", "/OpenAction", "/AA", "/Launch",
            "/EmbeddedFile", "/RichMedia", "/URI", "/ObjStm", "/XFA", "/AcroForm",
        ]
        counts = {kw: len(re.findall(re.escape(kw) + r"\b", text)) for kw in keywords}
        uris = sorted(set(re.findall(r"/URI\s*\(([^)]{4,256})\)", text)))[:50]
        anomalies: list[str] = []
        if counts["/JavaScript"] or counts["/JS"]:
            anomalies.append("pdf_embedded_javascript")
        if counts["/OpenAction"] or counts["/AA"]:
            anomalies.append("pdf_automatic_action_trigger")
        if counts["/Launch"]:
            anomalies.append("pdf_launch_action")
        if counts["/EmbeddedFile"]:
            anomalies.append("pdf_embedded_file")
        return {
            "artifact_kind": "PDF Document",
            "keyword_counts": {k: v for k, v in counts.items() if v > 0},
            "extracted_uris": uris,
            "anomalies": anomalies,
        }

    # 3. OLE2 Compound Document (.doc/.xls/.ppt)
    if file_type == "OLE2" or ext in {".doc", ".xls", ".ppt"}:
        lower = data.lower()
        macro_markers = [
            "vba", "_vba_project", "autoopen", "autoexec", "document_open",
            "workbook_open", "createobject", "wscript.shell", "powershell",
            "urldownloadtofile", "shellexecute",
        ]
        found = [m for m in macro_markers if m.encode("ascii") in lower or m.encode("utf-16le") in lower]
        anomalies = ["ole2_macro_execution_indicators"] if found else []
        return {
            "artifact_kind": "OLE2 Office Document",
            "macro_markers_detected": found,
            "anomalies": anomalies,
        }

    # 4. Script Analysis (PowerShell, VBS, JS, Batch, Shell)
    if file_type.startswith("Script") or ext in {".ps1", ".vbs", ".js", ".jse", ".bat", ".cmd", ".sh", ".hta"}:
        src = data.decode("utf-8", errors="replace")
        low = src.lower()
        indicators: list[str] = []
        deobf_preview: list[str] = []

        backtick_count = src.count("`")
        if backtick_count >= 5:
            indicators.append(f"powershell_backtick_obfuscation ({backtick_count} backticks)")
            cleaned_bt = re.sub(r"`([A-Za-z])", r"\1", src)
            deobf_preview.append(cleaned_bt[:600])

        if any(tok in low for tok in ("amsiutils", "amsiinitfailed", "amsicontext")):
            indicators.append("amsi_bypass_attempt")
        if re.search(r"(?i)(?:-e(?:nc|ncodedcommand)?|frombase64string)", src):
            indicators.append("base64_encoded_execution")
        if re.search(r"(?i)(?:invoke-expression|\biex\b|eval\(|execute\(|wscript\.shell)", src):
            indicators.append("dynamic_code_evaluation")
        if re.search(r"(?i)(?:downloadstring|downloadfile|net\.webclient|curl\s+|wget\s+|certutil|bitsadmin)", src):
            indicators.append("network_payload_staging")
        if re.search(r"(?i)(?:chr\(|fromcharcode|\[char\])", src):
            indicators.append("charcode_string_construction")

        return {
            "artifact_kind": file_type,
            "line_count": len(src.splitlines()),
            "char_count": len(src),
            "script_indicators": indicators,
            "deobfuscated_script_preview": deobf_preview,
            "anomalies": indicators,
        }

    return None


def compute_attack_surface_vectors(
    inspection: HeaderInspection,
    yara_matches: list[YaraMatch],
    iocs: list[IoCEntry],
    strings: list[StringFinding],
    non_binary: dict[str, Any] | None = None,
) -> dict[str, int]:
    """Compute 6 normalized 0-100 tactical vector scores for the Attack Surface Radar Map."""
    scores = {
        "execution_injection": 0,
        "persistence": 0,
        "evasion_packing": 0,
        "credential_spyware": 0,
        "network_c2": 0,
        "impact_sabotage": 0,
    }

    cap_map = {
        "process_injection": ("execution_injection", 55),
        "process_hollowing": ("execution_injection", 65),
        "execution_and_dynamic_loading": ("execution_injection", 35),
        "persistence": ("persistence", 55),
        "anti_debug_evasion": ("evasion_packing", 45),
        "rootkit_hooking": ("evasion_packing", 65),
        "credential_access": ("credential_spyware", 65),
        "keylogging_spyware": ("credential_spyware", 60),
        "network_c2": ("network_c2", 45),
        "crypto_ransom": ("impact_sabotage", 55),
    }
    for cap in inspection.capabilities:
        if cap.capability in cap_map:
            axis, pts = cap_map[cap.capability]
            scores[axis] += pts

    for ym in yara_matches:
        cat = str(ym.meta.get("category", "")).lower()
        mitre = str(ym.meta.get("mitre_attack", "")).upper()
        rule_low = ym.rule.lower()
        if cat in cap_map:
            axis, pts = cap_map[cat]
            scores[axis] += pts
        elif "ransom" in rule_low or "T1486" in mitre or "T1490" in mitre:
            scores["impact_sabotage"] += 60
        elif "packer" in cat or "evasion" in cat or "T1027" in mitre:
            scores["evasion_packing"] += 45
        elif "c2" in rule_low or "dropper" in rule_low:
            scores["network_c2"] += 45

    for anom in inspection.anomalies:
        if any(k in anom for k in ("writable_and_executable", "high_entropy", "packer", "tls_callbacks", "executable_stack")):
            scores["evasion_packing"] += 25
        elif "rpath" in anom:
            scores["persistence"] += 25

    for ioc in iocs:
        if ioc.ioc_type in {"url", "domain", "ipv4", "ipv6"} and "benign_infra" not in ioc.tags:
            scores["network_c2"] += 15
        elif ioc.ioc_type == "registry_key":
            scores["persistence"] += 30
        elif ioc.ioc_type == "suspicious_command":
            if any(t in ioc.tags for t in ("ransomware_recovery_inhibit",)):
                scores["impact_sabotage"] += 45
            elif any(t in ioc.tags for t in ("persistence_command",)):
                scores["persistence"] += 35
            else:
                scores["execution_injection"] += 35
        elif ioc.ioc_type == "file_path" and "linux_suspicious_path" in ioc.tags:
            scores["persistence"] += 25
        elif ioc.ioc_type == "crypto_wallet":
            scores["impact_sabotage"] += 25

    if any(s.encoding == "base64-decoded" or s.encoding.startswith("xor-") or s.encoding.startswith("hex-") for s in strings):
        scores["evasion_packing"] += 35

    if non_binary and non_binary.get("anomalies"):
        scores["execution_injection"] += min(45, len(non_binary["anomalies"]) * 20)

    return {k: min(100, v) for k, v in scores.items()}


def synthesize_yara_rule(
    filename: str,
    file_type: str,
    sha256: str,
    imphash: str | None,
    iocs: list[IoCEntry],
    strings: list[StringFinding],
) -> str:
    """Synthesize a candidate YARA detection rule from observed high-signal indicators."""
    safe_ident = re.sub(r"[^A-Za-z0-9_]", "_", Path(filename).stem)[:36] or "Artifact"
    if safe_ident[0].isdigit():
        safe_ident = f"Sample_{safe_ident}"
    rule_name = f"Candidate_{safe_ident}_{sha256[:6]}"

    candidate_strings: list[str] = []
    seen: set[str] = set()
    for ioc in iocs:
        if ioc.ioc_type in {"url", "domain", "registry_key", "mutex_or_pipe", "suspicious_command"}:
            val = ioc.value.replace("\\", "\\\\").replace('"', '\\"')
            if 6 <= len(val) <= 120 and val not in seen:
                seen.add(val)
                candidate_strings.append(val)
        if len(candidate_strings) >= 4:
            break

    if len(candidate_strings) < 3:
        for s in strings:
            if len(s.value) >= 10 and s.value.isascii() and not s.value.startswith(("http", "C:\\")):
                escaped = s.value.replace("\\", "\\\\").replace('"', '\\"')
                if len(escaped) <= 96 and escaped not in seen:
                    seen.add(escaped)
                    candidate_strings.append(escaped)
            if len(candidate_strings) >= 4:
                break

    header_cond = ["filesize < 25MB"]
    if file_type == "PE":
        header_cond.insert(0, "uint16(0) == 0x5A4D")
    elif file_type == "ELF":
        header_cond.insert(0, "uint32(0) == 0x464C457F")

    lines = [
        f"rule {rule_name} {{",
        "    meta:",
        f'        description = "Auto-generated static triage candidate for {Path(filename).name}"',
        f'        reference_sha256 = "{sha256}"',
    ]
    if imphash:
        lines.append(f'        pe_imphash = "{imphash}"')
    lines.extend(
        [
            '        severity = "medium"',
            '        author = "Maltriage Auto-Rule Generator"',
        ]
    )

    if candidate_strings:
        lines.append("    strings:")
        for idx, s in enumerate(candidate_strings, start=1):
            lines.append(f'        $s{idx} = "{s}" ascii wide')
        min_req = min(2, len(candidate_strings))
        str_cond = f"{min_req} of ($s*)" if len(candidate_strings) > 1 else "$s1"
        lines.extend(
            [
                "    condition:",
                f"        {' and '.join(header_cond)} and {str_cond}",
                "}",
            ]
        )
    else:
        lines.extend(
            [
                "    strings:",
                f'        $sha_note = "{sha256[:16]}" ascii',
                "    condition:",
                f"        {' and '.join(header_cond)} and $sha_note",
                "}",
            ]
        )

    return "\n".join(lines)
