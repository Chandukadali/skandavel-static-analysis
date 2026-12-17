# Tuned YARA Rule Repository

This repository contains static triage YARA rules engineered for **high signal-to-noise ratio** and **low false-positive rates**.

## Rule Categories
- `pe_injection_and_evasion.yar`: PE process injection, process hollowing, multi-signal anti-debug/VM evasion, packer section signatures, TLS + RWX anomalies, and high-entropy sparse-import binaries.
- `elf_threats_and_rootkits.yar`: ELF `LD_PRELOAD` userland rootkit symbol hooking, `ptrace` anti-debug + `/proc` inspection, reverse shell + persistence combinations, and executable `PT_GNU_STACK` anomalies.
- `credential_theft_and_ransomware.yar`: LSASS minidump credential access, keylogger/clipboard API combinations, and multi-stage shadow copy / recovery inhibition indicators.
- `network_c2_and_scripts.yar`: Encoded PowerShell download cradles, LOLBin (`certutil`/`bitsadmin`) and UNIX shell pipe droppers, and raw-IP C2 URLs paired with persistence or named pipes.

## False-Positive Tuning Principles
1. **Format Gating & Size Bounds:** Binary rules check valid PE (`MZ` + `PE\0\0`) or ELF (`\x7fELF`) magic headers and bounded `filesize` limits via `private` helper rules.
2. **Multi-Signal Conjunctions:** Common MSVC CRT APIs (`IsDebuggerPresent`, `VirtualAlloc`, `socket`) never trigger alone; rules require complementary behavioral combinations (e.g., `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread`, or `vssadmin delete shadows` + `wbadmin`/`bcdedit`).
3. **Fullword & Contextual Anchors:** API symbol matches use `fullword` and bounded regex patterns to avoid accidental substring hits inside unrelated strings.
4. **Validation Command:**
   ```bash
   python triage.py validate-rules --rules rules/
   ```
