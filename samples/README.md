# Synthetic Static Analysis Test Artifacts

> **SAFETY NOTICE:** Every file inside `samples/` is an **inert, non-functional synthetic test fixture** generated programmatically by `samples/generate_samples.py` solely to test PE/ELF binary header parsing, IoC extraction, YARA signature matching, and false-positive resistance.
>
> - Binary fixtures contain `0x90` / `0xCC` / zeroed placeholder bytes or deterministic pseudo-random data in `.text` — **no functional shellcode or live malware exists in this repository**.
> - All network indicators use RFC 5737 / RFC 2606 documentation/synthetic IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and non-existent test domains.

## Contents
- `samples/suspicious/`: Synthetic PE32+, PE32, ELF64, and PowerShell/Shell script fixtures exercising detection coverage.
- `samples/benign/`: Synthetic benign PE32+, ELF64, and administrative PowerShell control files exercising false-positive suppression.
