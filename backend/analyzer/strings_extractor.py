"""Static string extraction, multi-technique deobfuscation, and IoC extraction + defanging."""

from __future__ import annotations

import base64
import gzip
import ipaddress
import re
import zlib
from collections import Counter
from dataclasses import asdict
from typing import Any, Iterable
from urllib.parse import urlparse

from .models import IoCEntry, StringFinding

_URL_RE = re.compile(
    r"\b(?:hxxps?|https?|fxp|ftp|wss?)://[^\s\"'<>\]\)}]{4,}",
    re.IGNORECASE,
)
_IPV4_RE = re.compile(r"(?<![A-Za-z0-9._])(?:\d{1,3}\.){3}\d{1,3}(?![A-Za-z0-9._])")
_IPV6_RE = re.compile(
    r"(?<![A-Fa-f0-9:])(?:[A-Fa-f0-9]{1,4}:){2,7}[A-Fa-f0-9]{0,4}(?![A-Fa-f0-9:])"
)
_DOMAIN_RE = re.compile(
    r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b")
_WIN_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\|%(?:APPDATA|LOCALAPPDATA|TEMP|TMP|USERPROFILE|PROGRAMDATA|SYSTEMROOT|WINDIR|PUBLIC)%\\)[^\r\n\t\"'<>|*?\x00-\x1f]{3,}",
    re.IGNORECASE,
)
_LINUX_PATH_RE = re.compile(
    r"(?:/tmp/|/dev/shm/|/var/tmp/|/etc/cron[^/\s\"']*/|/etc/systemd/[^\s\"']+|/etc/ld\.so\.preload|/root/\.ssh/[^\s\"']*)[A-Za-z0-9._/\-]*",
)
_REGISTRY_RE = re.compile(
    r"\b(?:HKLM|HKCU|HKCR|HKU|HKCC|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS)\\[^\r\n\"'\x00-\x1f]{4,}",
    re.IGNORECASE,
)
_MUTEX_PIPE_RE = re.compile(
    r"(?:\\\\\.\\pipe\\[^\s\"'<>]{2,}|(?:Global|Local)\\[A-Za-z0-9_.\-{}\[\]]{4,})"
)
_BTC_RE = re.compile(r"\b(?:bc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
_ETH_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
_XMR_RE = re.compile(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b")
_B64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/])(?<!==)[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
_HEX_ESC_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){6,}")
_HEX_RAW_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){8,256}\b")
_CHARCODE_CALL_RE = re.compile(
    r"(?:String\.fromCharCode\s*\(\s*([0-9,\s]{7,512})\s*\)|\[char\[\]\]\s*\(\s*([0-9,\s]{7,512})\s*\))",
    re.IGNORECASE,
)
_CHR_CHAIN_RE = re.compile(r"(?:(?:\[char\]\s*|chr\s*\()\s*\d{2,3}\s*\)?\s*[+&.,]?\s*){5,}", re.IGNORECASE)

_SUSPICIOUS_CMD_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)powershell(?:\.exe)?[^\r\n]{0,80}(?:-enc|-encodedcommand|iex|invoke-expression|downloadstring|net\.webclient)"), "powershell_execution"),
    (re.compile(r"(?i)\b(?:certutil(?:\.exe)?\s+-urlcache|bitsadmin(?:\.exe)?\s+/transfer)"), "lolbin_download"),
    (re.compile(r"(?i)\b(?:vssadmin(?:\.exe)?\s+delete\s+shadows|wbadmin\s+delete\s+catalog|bcdedit(?:\.exe)?\s+/set[^\r\n]*recoveryenabled)"), "ransomware_recovery_inhibit"),
    (re.compile(r"(?i)\b(?:schtasks(?:\.exe)?\s+/create|reg(?:\.exe)?\s+add\s+[^\r\n]*\\run)"), "persistence_command"),
    (re.compile(r"(?i)\b(?:cmd(?:\.exe)?\s+/c\s+[^\r\n]{4,})"), "cmd_execution"),
    (re.compile(r"(?:curl|wget)\s+[^\r\n]{4,}\|\s*(?:sh|bash)\b"), "shell_pipe_download"),
    (re.compile(r"/dev/tcp/[A-Za-z0-9.\-]+/\d{1,5}"), "bash_dev_tcp_socket"),
    (re.compile(r"(?i)\bchmod\s+(?:\+x|777)\s+/"), "chmod_executable_payload"),
]

_NON_DOMAIN_EXTENSIONS = {
    "dll", "exe", "sys", "ocx", "drv", "cpl", "scr", "pdb", "obj", "lib",
    "so", "dylib", "elf", "bin", "dat", "tmp", "log", "txt", "xml", "json",
    "yml", "yaml", "ini", "cfg", "conf", "png", "jpg", "jpeg", "gif", "svg",
    "ico", "h", "c", "cpp", "hpp", "py", "ps1", "bat", "cmd", "sh", "vbs",
    "js", "yar", "yara", "md", "html", "css", "csv", "zip", "tar", "gz",
    "msi", "cab", "ax", "mui", "tlb", "olb", "nls", "winmd", "manifest",
}

_VALID_TLDS = {
    "com", "net", "org", "io", "info", "biz", "co", "ru", "cn", "tk", "xyz",
    "top", "cc", "pw", "su", "onion", "de", "uk", "fr", "nl", "jp", "kr",
    "br", "in", "au", "ca", "us", "eu", "me", "tv", "ai", "app", "dev",
    "club", "online", "site", "cloud", "tech", "pro", "ws", "to",
    "gov", "edu", "mil", "int", "icu", "vip", "live", "store", "shop",
    "work", "click", "link", "space", "world", "gg", "sh", "ly", "it",
    "es", "pl", "se", "ch", "at", "be", "dk", "no", "fi", "cz", "ro",
    "ua", "kz", "by", "ir", "vn", "th", "id", "my", "sg", "hk", "tw",
    "za", "mx", "ar", "cl",
}

_BENIGN_INFRA_DOMAINS = {
    "schemas.microsoft.com",
    "www.w3.org",
    "schemas.openxmlformats.org",
    "purl.org",
    "xmlns.com",
    "crl.microsoft.com",
    "www.microsoft.com",
    "ocsp.digicert.com",
    "crl3.digicert.com",
    "crl4.digicert.com",
    "timestamp.digicert.com",
    "example.com",
    "example.org",
    "example.net",
    "localhost.localdomain",
}

_RFC5737_NETS = (
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)

_XOR_CRIBS = (
    b"http://",
    b"https://",
    b"\\\\.\\pipe\\",
    b"/bin/sh",
    b"powershell",
)

SUSPICIOUS_KEYWORDS = [
    "cmd.exe", "powershell", "wscript", "cscript", "regsvr32",
    "mshta", "rundll32", "CreateRemoteThread", "VirtualAlloc",
    "WriteProcessMemory", "OpenProcess", "NtUnmapViewOfSection",
    "ZwUnmapViewOfSection", "SetWindowsHookEx", "GetAsyncKeyState",
    "keylog", "ransom", "encrypt", "decrypt", "bitcoin", "tor",
    "shellcode", "payload", "inject", "bypass", "disable",
    "DeleteShadowCopy", "vssadmin", "bcdedit", "wbadmin",
    "netsh", "attrib", "icacls", "taskkill", "net user",
    "wget", "curl", "invoke-expression", "iex", "downloadstring",
    "base64", "xor", "rc4", "aes", "RSA", "socket", "connect",
    "bind", "listen", "recv", "send", "WSAStartup", "amsiInitFailed",
]


def defang_ioc(ioc_type: str, value: str) -> str:
    """Return a SOC-safe defanged representation of network/email indicators."""
    if ioc_type == "url":
        defanged = re.sub(r"^https://", "hxxps://", value, flags=re.IGNORECASE)
        defanged = re.sub(r"^http://", "hxxp://", defanged, flags=re.IGNORECASE)
        defanged = re.sub(r"^ftp://", "fxp://", defanged, flags=re.IGNORECASE)
        defanged = re.sub(r"^wss://", "wxss://", defanged, flags=re.IGNORECASE)
        defanged = re.sub(r"^ws://", "wxs://", defanged, flags=re.IGNORECASE)
        parsed = urlparse(value)
        if parsed.hostname:
            safe_host = parsed.hostname.replace(".", "[.]")
            defanged = defanged.replace(parsed.hostname, safe_host, 1)
        return defanged
    if ioc_type in {"domain", "ipv4"}:
        return value.replace(".", "[.]")
    if ioc_type == "ipv6":
        return value.replace(":", "[:]")
    if ioc_type == "email":
        local, _, dom = value.partition("@")
        return f"{local}[@]{dom.replace('.', '[.]')}"
    if ioc_type == "suspicious_command":
        safe = _URL_RE.sub(lambda m: defang_ioc("url", m.group(0)), value)
        safe = _IPV4_RE.sub(lambda m: m.group(0).replace(".", "[.]"), safe)
        return safe
    return value


def _lookup_section(offset: int, section_ranges: list[tuple[int, int, str]] | None) -> str | None:
    if not section_ranges:
        return None
    for start, end, name in section_ranges:
        if start <= offset < end:
            return name
    return None


def _decode_printable_bytes(raw: bytes) -> str | None:
    """Attempt UTF-16LE then ASCII/UTF-8 printable string decoding."""
    if len(raw) < 6:
        return None
    if len(raw) % 2 == 0 and raw[1::2].count(0) > len(raw) // 4:
        try:
            candidate = raw.decode("utf-16le", errors="strict")
            printable = sum(1 for ch in candidate if 32 <= ord(ch) <= 126 or ch in "\r\n\t")
            if candidate and printable / len(candidate) >= 0.85:
                return candidate.strip()
        except UnicodeDecodeError:
            pass
    printable = sum(1 for b in raw if 32 <= b <= 126 or b in (9, 10, 13))
    if printable / len(raw) >= 0.88:
        return raw.decode("ascii", errors="ignore").strip()
    return None


def _try_decode_base64_candidates(
    findings: list[StringFinding],
    seen_decoded: set[str],
    max_decoded: int = 128,
) -> list[StringFinding]:
    """Safely decode candidate Base64 tokens (including gzip/zlib-wrapped payloads) in memory."""
    decoded_results: list[StringFinding] = []
    for item in findings:
        if len(decoded_results) >= max_decoded:
            break
        for match in _B64_TOKEN_RE.finditer(item.value):
            token = match.group(0)
            padded = token + ("=" * ((4 - len(token) % 4) % 4))
            try:
                raw = base64.b64decode(padded, validate=True)
            except Exception:
                continue
            if len(raw) < 6:
                continue

            # Check compressed Base64 payloads (zlib/gzip) safely bounded to 256 KiB.
            if raw.startswith((b"\x78\x9c", b"\x78\xda", b"\x1f\x8b")):
                try:
                    decomp = gzip.decompress(raw)[:262144] if raw.startswith(b"\x1f\x8b") else zlib.decompress(raw)[:262144]
                    z_text = _decode_printable_bytes(decomp)
                    if z_text and len(z_text) >= 6 and z_text not in seen_decoded:
                        seen_decoded.add(z_text)
                        decoded_results.append(
                            StringFinding(
                                value=z_text[:2048],
                                encoding="base64-zlib-decoded",
                                offset=item.offset,
                                section=item.section,
                                decoded_from=token[:64],
                            )
                        )
                        continue
                except Exception:
                    pass

            text = _decode_printable_bytes(raw)
            if text and len(text) >= 6 and any(c.isalpha() for c in text) and text not in seen_decoded:
                seen_decoded.add(text)
                decoded_results.append(
                    StringFinding(
                        value=text[:2048],
                        encoding="base64-decoded",
                        offset=item.offset,
                        section=item.section,
                        decoded_from=token[:64],
                    )
                )
    return decoded_results


def _try_decode_obfuscated_strings(
    findings: list[StringFinding],
    seen_decoded: set[str],
    max_decoded: int = 96,
) -> list[StringFinding]:
    """Decode hex-encoded strings, charcode arrays, and PowerShell backtick obfuscation."""
    decoded: list[StringFinding] = []

    def _emit(val: str, enc: str, src: StringFinding) -> None:
        if len(decoded) >= max_decoded or not val or len(val) < 6:
            return
        if not any(c.isalpha() for c in val) or val in seen_decoded:
            return
        seen_decoded.add(val)
        decoded.append(
            StringFinding(
                value=val[:2048],
                encoding=enc,
                offset=src.offset,
                section=src.section,
                decoded_from=src.value[:64],
            )
        )

    for item in findings:
        if len(decoded) >= max_decoded:
            break
        val = item.value

        # 1. Escaped hex \x68\x74\x74\x70...
        for m in _HEX_ESC_RE.finditer(val):
            raw = bytes.fromhex(m.group(0).replace("\\x", ""))
            txt = _decode_printable_bytes(raw)
            if txt:
                _emit(txt, "hex-decoded", item)

        # 2. Raw hex blobs (excluding common digest lengths 32/40/64/128)
        for m in _HEX_RAW_RE.finditer(val):
            tok = m.group(0)
            if len(tok) in {32, 40, 64, 128}:
                continue
            try:
                raw = bytes.fromhex(tok)
            except ValueError:
                continue
            if all(32 <= b <= 126 for b in raw) and any(c in raw for c in b":/\\. "):
                _emit(raw.decode("ascii"), "hex-decoded", item)

        # 3. CharCode calls: String.fromCharCode(104,116,...) / [char[]](...)
        for m in _CHARCODE_CALL_RE.finditer(val):
            nums_raw = m.group(1) or m.group(2) or ""
            nums = [int(n) for n in re.findall(r"\d+", nums_raw)]
            if len(nums) >= 5 and all(9 <= n <= 126 for n in nums):
                _emit("".join(chr(n) for n in nums), "charcode-decoded", item)

        # 4. Chr(104)+Chr(116)... or [char]104+[char]116...
        for m in _CHR_CHAIN_RE.finditer(val):
            nums = [int(n) for n in re.findall(r"\d{2,3}", m.group(0))]
            if len(nums) >= 5 and all(9 <= n <= 126 for n in nums):
                _emit("".join(chr(n) for n in nums), "charcode-decoded", item)

        # 5. PowerShell backtick obfuscation
        if val.count("`") >= 4 and ("`" in val):
            unbt = re.sub(r"`([A-Za-z])", r"\1", val)
            if unbt != val:
                _emit(unbt, "backtick-decoded", item)

    return decoded


def _xor_crib_scan(
    data: bytes,
    section_ranges: list[tuple[int, int, str]] | None = None,
    max_hits: int = 64,
) -> list[StringFinding]:
    """Bounded single-byte XOR crib sweep to surface statically obfuscated URLs/shells."""
    if not data or len(data) > 2 * 1024 * 1024:
        return []

    hits: list[StringFinding] = []
    seen_vals: set[str] = set()

    for key in range(1, 256):
        if len(hits) >= max_hits:
            break
        for crib in _XOR_CRIBS:
            encoded_crib = bytes(b ^ key for b in crib)
            start = 0
            while len(hits) < max_hits:
                pos = data.find(encoded_crib, start)
                if pos == -1:
                    break
                start = pos + len(encoded_crib)
                win_start = max(0, pos - 8)
                win_end = min(len(data), pos + 192)
                decoded_win = bytes(b ^ key for b in data[win_start:win_end])
                local_idx = pos - win_start
                left = local_idx
                right = local_idx + len(crib)
                while right < len(decoded_win) and 32 <= decoded_win[right] <= 126:
                    right += 1
                text = decoded_win[left:right].decode("ascii", errors="ignore").strip()
                if len(text) >= len(crib) + 2 and text not in seen_vals:
                    seen_vals.add(text)
                    hits.append(
                        StringFinding(
                            value=text,
                            encoding=f"xor-0x{key:02x}",
                            offset=win_start + left,
                            section=_lookup_section(win_start + left, section_ranges),
                            decoded_from=f"single-byte-xor:0x{key:02x}",
                        )
                    )
    return hits


def extract_strings(
    data: bytes,
    min_len: int = 4,
    section_ranges: list[tuple[int, int, str]] | None = None,
    enable_xor_scan: bool = True,
    max_stored: int = 5000,
) -> tuple[list[StringFinding], dict[str, int]]:
    """Extract ASCII, UTF-16LE/BE, Base64/zlib, Hex/CharCode/Backtick, and single-byte XOR strings."""
    ascii_pat = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    utf16le_pat = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)
    utf16be_pat = re.compile(rb"(?:\x00[\x20-\x7e]){%d,}" % min_len)

    findings: list[StringFinding] = []
    seen: set[tuple[str, str]] = set()
    counts = Counter()

    def _add(val: str, enc: str, offset: int) -> None:
        counts[enc] += 1
        if (val, enc) in seen:
            return
        seen.add((val, enc))
        if len(findings) < max_stored:
            findings.append(
                StringFinding(
                    value=val[:2048],
                    encoding=enc,
                    offset=offset,
                    section=_lookup_section(offset, section_ranges),
                )
            )

    for m in ascii_pat.finditer(data):
        _add(m.group(0).decode("ascii", errors="ignore"), "ascii", m.start())

    for m in utf16le_pat.finditer(data):
        _add(m.group(0).decode("utf-16le", errors="ignore"), "utf-16le", m.start())

    for m in utf16be_pat.finditer(data):
        _add(m.group(0).decode("utf-16be", errors="ignore"), "utf-16be", m.start())

    seen_decoded: set[str] = set()
    b64_findings = _try_decode_base64_candidates(findings, seen_decoded)
    for item in b64_findings:
        counts[item.encoding] += 1
        if len(findings) < max_stored:
            findings.append(item)

    extra_deobf = _try_decode_obfuscated_strings(findings, seen_decoded)
    for item in extra_deobf:
        counts[item.encoding] += 1
        if len(findings) < max_stored:
            findings.append(item)

    if enable_xor_scan:
        xor_findings = _xor_crib_scan(data, section_ranges=section_ranges)
        for item in xor_findings:
            counts["xor-decoded"] += 1
            if len(findings) < max_stored:
                findings.append(item)

    summary = {
        "total_ascii": counts["ascii"],
        "total_utf16le": counts["utf-16le"],
        "total_utf16be": counts["utf-16be"],
        "decoded_base64_count": counts["base64-decoded"] + counts["base64-zlib-decoded"],
        "decoded_hex_charcode_count": counts["hex-decoded"] + counts["charcode-decoded"] + counts["backtick-decoded"],
        "xor_decoded_count": counts["xor-decoded"],
        "unique_stored_strings": len(findings),
    }
    return findings, summary


def _normalize_url(raw_url: str) -> str:
    cleaned = raw_url.rstrip(".,;:'\")]}]>\\")
    cleaned = re.sub(r"^hxxps://", "https://", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"^hxxp://", "http://", cleaned, flags=re.IGNORECASE)
    return cleaned


def _is_valid_domain(domain: str) -> tuple[bool, bool]:
    """Return (is_valid_domain, is_known_benign_infra)."""
    low = domain.lower().strip(".")
    if len(low) < 4 or len(low) > 253 or ".." in low:
        return False, False
    parts = low.split(".")
    if len(parts) < 2:
        return False, False
    tld = parts[-1]
    if tld in _NON_DOMAIN_EXTENSIONS or tld not in _VALID_TLDS:
        return False, False
    if not any(ch.isalpha() for ch in parts[-2]):
        return False, False
    if low in _BENIGN_INFRA_DOMAINS:
        return True, True
    return True, False


def _classify_ipv4_tags(ip_obj: ipaddress.IPv4Address) -> tuple[str, float, list[str]]:
    if str(ip_obj) == "169.254.169.254":
        return "high", 0.85, ["cloud_metadata"]
    if any(ip_obj in net for net in _RFC5737_NETS):
        return "high", 0.80, ["rfc5737_documentation"]
    if ip_obj.is_private or ip_obj.is_link_local:
        return "medium", 0.55, ["private_ip"]
    return "high", 0.80, ["public_ip"]


def _context_for_finding(finding: StringFinding) -> str:
    if finding.encoding in {"base64-decoded", "base64-zlib-decoded", "hex-decoded", "charcode-decoded", "backtick-decoded"}:
        return f"decoded_{finding.encoding.replace('-decoded', '')}"
    if finding.encoding.startswith("xor-"):
        return f"decoded_{finding.encoding}"
    return "static_string"


def extract_iocs(
    strings: Iterable[StringFinding],
    include_benign_infra: bool = False,
) -> list[IoCEntry]:
    """Extract, validate, deduplicate, and classify IoCs from extracted strings."""
    dedup: dict[tuple[str, str], IoCEntry] = {}

    def _register(
        ioc_type: str,
        value: str,
        confidence: float,
        finding: StringFinding,
        severity: str,
        mitre: list[str] | None = None,
        tags: list[str] | None = None,
    ) -> None:
        key = (ioc_type, value.lower() if ioc_type in {"domain", "url", "email"} else value)
        ctx = _context_for_finding(finding)
        existing = dedup.get(key)
        if existing is not None:
            if confidence > existing.confidence:
                existing.confidence = confidence
            if ctx not in existing.context:
                existing.context = f"{existing.context},{ctx}"
            for t in tags or []:
                if t not in existing.tags:
                    existing.tags.append(t)
            return

        dedup[key] = IoCEntry(
            ioc_type=ioc_type,
            value=value,
            defanged=defang_ioc(ioc_type, value),
            confidence=round(confidence, 2),
            context=ctx,
            source_encoding=finding.encoding,
            offset=finding.offset,
            validation_status="unverified",
            severity=severity,
            mitre_attack=list(mitre or []),
            tags=list(tags or []),
        )

    for item in strings:
        text = item.value

        # 1. URLs (and host extraction from URLs)
        for m in _URL_RE.finditer(text):
            url = _normalize_url(m.group(0))
            parsed = urlparse(url)
            host = (parsed.hostname or "").lower()
            is_benign = host in _BENIGN_INFRA_DOMAINS
            if is_benign and not include_benign_infra:
                continue
            conf = 0.25 if is_benign else (0.9 if item.encoding != "ascii" or "decoded" in item.encoding else 0.85)
            sev = "info" if is_benign else "high"
            url_tags = ["benign_infra"] if is_benign else ["network_c2"]
            if host.endswith(".onion"):
                url_tags.append("tor_hidden_service")
            _register("url", url, conf, item, sev, mitre=["T1071.001", "T1105"], tags=url_tags)

            if host:
                try:
                    ip_obj = ipaddress.ip_address(host)
                    ip_type = "ipv6" if ip_obj.version == 6 else "ipv4"
                    _register(ip_type, str(ip_obj), conf, item, sev, ["T1071.001"], ["url_host"])
                except ValueError:
                    valid_dom, benign_dom = _is_valid_domain(host)
                    if valid_dom and (not benign_dom or include_benign_infra):
                        d_tags = ["url_host"]
                        if host.endswith(".onion"):
                            d_tags.append("tor_hidden_service")
                        if "xn--" in host:
                            d_tags.append("punycode_idn")
                        _register(
                            "domain",
                            host,
                            0.25 if benign_dom else conf,
                            item,
                            "info" if benign_dom else "high",
                            ["T1071.001"],
                            d_tags,
                        )

        # 2. IPv4 addresses
        for m in _IPV4_RE.finditer(text):
            ip_str = m.group(0)
            prefix = text[max(0, m.start() - 8) : m.start()].lower()
            if re.search(r"(?:ver|version|v|build|release)\s*$", prefix):
                continue
            try:
                ip_obj = ipaddress.IPv4Address(ip_str)
            except ipaddress.AddressValueError:
                continue
            if ip_obj.is_unspecified or ip_str == "255.255.255.255" or ip_obj.is_multicast or ip_obj.is_loopback:
                continue
            sev, conf, tags = _classify_ipv4_tags(ip_obj)
            mitre = ["T1021", "T1071"] if "private_ip" in tags else ["T1071"]
            _register("ipv4", ip_str, conf, item, sev, mitre, tags)

        # 3. IPv6 addresses
        for m in _IPV6_RE.finditer(text):
            candidate = m.group(0)
            if candidate.count(":") < 2 or ":::" in candidate:
                continue
            try:
                ip_obj = ipaddress.IPv6Address(candidate)
            except ipaddress.AddressValueError:
                continue
            if ip_obj.is_unspecified or ip_obj.is_loopback or ip_obj.is_multicast:
                continue
            _register("ipv6", str(ip_obj), 0.70, item, "medium", ["T1071"], ["ipv6"])

        # 4. Emails
        for m in _EMAIL_RE.finditer(text):
            email = m.group(0)
            _, _, dom = email.partition("@")
            valid_dom, benign_dom = _is_valid_domain(dom)
            if valid_dom and not benign_dom:
                _register("email", email, 0.70, item, "medium", ["T1566"], ["contact_or_c2"])

        # 5. Domains
        for m in _DOMAIN_RE.finditer(text):
            dom = m.group(0).lower()
            valid_dom, benign_dom = _is_valid_domain(dom)
            if not valid_dom or (benign_dom and not include_benign_infra):
                continue
            conf = 0.2 if benign_dom else 0.72
            sev = "info" if benign_dom else ("high" if dom.endswith(".onion") else "medium")
            d_tags = ["dns_indicator"]
            if dom.endswith(".onion"):
                d_tags.append("tor_hidden_service")
            if "xn--" in dom:
                d_tags.append("punycode_idn")
            _register("domain", dom, conf, item, sev, ["T1071.001"], d_tags)

        # 6. Registry Keys
        for m in _REGISTRY_RE.finditer(text):
            reg = m.group(0).rstrip(".,;'\"")
            low_reg = reg.lower()
            is_persist = any(k in low_reg for k in ("\\run", "\\runonce", "\\services\\", "\\winlogon"))
            _register(
                "registry_key",
                reg,
                0.90 if is_persist else 0.65,
                item,
                "high" if is_persist else "low",
                ["T1547.001"] if is_persist else ["T1112"],
                ["persistence"] if is_persist else ["registry"],
            )

        # 7. Mutexes and Named Pipes
        for m in _MUTEX_PIPE_RE.finditer(text):
            val = m.group(0).rstrip(".,;'\"")
            _register("mutex_or_pipe", val, 0.80, item, "medium", ["T1480", "T1559"], ["ipc_sync"])

        # 8. File Paths & PDB Paths
        for m in _WIN_PATH_RE.finditer(text):
            path_val = m.group(0).rstrip(".,;'\"")
            is_pdb = path_val.lower().endswith(".pdb")
            _register(
                "pdb_path" if is_pdb else "file_path",
                path_val,
                0.75 if is_pdb else 0.60,
                item,
                "low",
                ["T1027"] if is_pdb else ["T1036"],
                ["debug_pdb"] if is_pdb else ["windows_path"],
            )
        for m in _LINUX_PATH_RE.finditer(text):
            path_val = m.group(0).rstrip(".,;'\"")
            is_preload = "ld.so.preload" in path_val or "cron" in path_val or "systemd" in path_val
            _register(
                "file_path",
                path_val,
                0.85 if is_preload else 0.65,
                item,
                "high" if is_preload else "medium",
                ["T1574.006", "T1053.003"] if is_preload else ["T1105"],
                ["linux_suspicious_path"],
            )

        # 9. Crypto Wallets
        for m in _BTC_RE.finditer(text):
            _register("crypto_wallet", m.group(0), 0.70, item, "medium", ["T1486", "T1496"], ["btc"])
        for m in _ETH_RE.finditer(text):
            _register("crypto_wallet", m.group(0), 0.65, item, "medium", ["T1486", "T1496"], ["eth"])
        for m in _XMR_RE.finditer(text):
            _register("crypto_wallet", m.group(0), 0.75, item, "medium", ["T1496"], ["xmr"])

        # 10. Suspicious Commands
        for pat, tag in _SUSPICIOUS_CMD_PATTERNS:
            for m in pat.finditer(text):
                cmd_val = m.group(0).strip()
                _register("suspicious_command", cmd_val[:512], 0.88, item, "high", ["T1059"], [tag])

    severity_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    return sorted(
        dedup.values(),
        key=lambda e: (-severity_rank.get(e.severity, 0), -e.confidence, e.ioc_type, e.value),
    )


def find_suspicious_keywords(strings: Iterable[StringFinding]) -> list[str]:
    """Identify matching suspicious keyword indicators across extracted strings."""
    lowered = [s.value.lower() for s in strings]
    found: list[str] = []
    for kw in SUSPICIOUS_KEYWORDS:
        kw_low = kw.lower()
        if any(kw_low in s for s in lowered):
            found.append(kw)
    return found


def build_web_strings_payload(
    findings: list[StringFinding],
    summary: dict[str, int],
    iocs: list[IoCEntry],
    sample_limit: int = 300,
) -> dict[str, Any]:
    """Convert StringFinding + IoCEntry objects into the rich Web API strings payload."""
    grouped: dict[str, list[str]] = {
        "ipv4": [], "ipv6": [], "domain": [], "url": [], "email": [],
        "registry_key": [], "file_path_win": [], "file_path_unix": [],
        "mutex": [], "bitcoin_address": [], "suspicious_command": [], "pdb_path": [],
    }
    for ioc in iocs:
        if ioc.ioc_type == "ipv4":
            grouped["ipv4"].append(ioc.defanged)
        elif ioc.ioc_type == "ipv6":
            grouped["ipv6"].append(ioc.defanged)
        elif ioc.ioc_type == "domain":
            grouped["domain"].append(ioc.defanged)
        elif ioc.ioc_type == "url":
            grouped["url"].append(ioc.defanged)
        elif ioc.ioc_type == "email":
            grouped["email"].append(ioc.defanged)
        elif ioc.ioc_type == "registry_key":
            grouped["registry_key"].append(ioc.value)
        elif ioc.ioc_type == "mutex_or_pipe":
            grouped["mutex"].append(ioc.value)
        elif ioc.ioc_type == "crypto_wallet":
            grouped["bitcoin_address"].append(ioc.value)
        elif ioc.ioc_type == "suspicious_command":
            grouped["suspicious_command"].append(ioc.defanged)
        elif ioc.ioc_type == "pdb_path":
            grouped["pdb_path"].append(ioc.value)
        elif ioc.ioc_type == "file_path":
            if "linux_suspicious_path" in ioc.tags or ioc.value.startswith("/"):
                grouped["file_path_unix"].append(ioc.value)
            else:
                grouped["file_path_win"].append(ioc.value)

    deobf_encs = {"base64-decoded", "base64-zlib-decoded", "hex-decoded", "charcode-decoded", "backtick-decoded"}
    deobfuscated = [
        asdict(s) for s in findings if s.encoding in deobf_encs or s.encoding.startswith("xor-")
    ]

    return {
        "total_strings": summary.get("unique_stored_strings", len(findings)),
        "ascii_count": summary.get("total_ascii", 0),
        "unicode_count": summary.get("total_utf16le", 0) + summary.get("total_utf16be", 0),
        "utf16le_count": summary.get("total_utf16le", 0),
        "utf16be_count": summary.get("total_utf16be", 0),
        "decoded_base64_count": summary.get("decoded_base64_count", 0),
        "decoded_hex_charcode_count": summary.get("decoded_hex_charcode_count", 0),
        "xor_decoded_count": summary.get("xor_decoded_count", 0),
        "strings_sample": [s.value for s in findings[:sample_limit]],
        "strings_detailed": [asdict(s) for s in findings[:sample_limit]],
        "deobfuscated_strings": deobfuscated[:100],
        "iocs": {k: v[:100] for k, v in grouped.items()},
        "suspicious_keywords": find_suspicious_keywords(findings),
    }
