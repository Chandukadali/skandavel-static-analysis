# Skandavel · Static Analysis Workbench (v2.1)

**Skandavel** is a 100% read-only static malware triage, YARA detection, disassembly, sandbox correlation, and STIX 2.1 IoC workbench designed to inspect suspicious binaries, scripts, documents, and archives without executing payloads.

It provides both:
1. A luxury browser UI (**FastAPI + SPA** in Obsidian Gold & Ivory themes with animated opening splash, live KPIs, SVG visualizations, Case History, YARA Tuning Lab, Sandbox Comparator, and Investigation Dossiers), and
2. A cross-platform batch CLI (**`triage.py`**) and REST/OpenAPI backend (`/api/docs`).

> [!IMPORTANT]
> **Static-only security posture:** Artifacts are opened strictly in `rb` read-only mode after `lstat`/`stat` regular-file verification. Neither the API nor the CLI executes uploaded binaries or scripts.

---

## Key Capabilities

| Area | Implemented Modules & Highlights |
|---|---|
| **Read-Only Intake & Entropy** | [`backend/analyzer/file_detector.py`](backend/analyzer/file_detector.py) — Magic-byte + optional `libmagic` identification (PE, ELF, Mach-O, PDF, ZIP, scripts), Shannon entropy + 256-byte sliding-window entropy spikes |
| **Cryptographic Hashing** | [`backend/analyzer/hashing.py`](backend/analyzer/hashing.py) — Streaming MD5, SHA-1, SHA-256, SHA-512, PE `imphash`, Rich Header SHA-256, and optional `ssdeep` |
| **Deep Binary & Format Inspection** | [`backend/analyzer/binary_inspector.py`](backend/analyzer/binary_inspector.py), [`pe_analyzer.py`](backend/analyzer/pe_analyzer.py), [`elf_analyzer.py`](backend/analyzer/elf_analyzer.py), [`deep_inspector.py`](backend/analyzer/deep_inspector.py) — PE/ELF sections, TLS callbacks, security mitigations (`ASLR`/`DEP`/`CFG`/`NX`/`PIE`/`RELRO`/`Canary`), Win32 capability mapping, Capstone entry-point disassembly, AES/ChaCha20/SHA-256/RC4 crypto signature detection, compiler/packer fingerprints, ZIP/PDF/script deep inspection, and auto-synthesized candidate YARA rules |
| **Strings & Multi-Layer Deobfuscation** | [`backend/analyzer/strings_extractor.py`](backend/analyzer/strings_extractor.py) — ASCII/UTF-16LE extraction plus recursive Base64, Base64+Zlib/Gzip, `\x` hex, `String.fromCharCode`, PowerShell backtick, and single-byte XOR (`0x01–0xFF`) decoding with IP/URL/domain/email/registry/wallet extraction & defanging |
| **Dual-Engine YARA & Benchmarking** | [`backend/analyzer/yara_scanner.py`](backend/analyzer/yara_scanner.py) — High-speed `yara-python` (`libyara`) scanning plus an automatic **pure-Python fallback engine**, `validate-rules`, custom rule workbench, and False-Positive/Recall benchmarking against `samples/suspicious` & `samples/benign` |
| **Sandbox Correlation & Risk Scoring** | [`backend/analyzer/sandbox_correlator.py`](backend/analyzer/sandbox_correlator.py), [`scoring.py`](backend/analyzer/scoring.py) — Normalized ingestion of custom & Cuckoo/CAPE dynamic JSON reports, 0–100 explainable risk scoring (`CLEAN`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), and MITRE ATT&CK mapping |
| **IoC Exports & Case Store** | [`backend/analyzer/ioc_extractor.py`](backend/analyzer/ioc_extractor.py), [`report_generator.py`](backend/analyzer/report_generator.py), [`storage.py`](backend/analyzer/storage.py) — JSON Schema IoC manifest, STIX 2.1 bundle, CSV, Markdown, styled HTML dossier, SQLite persistence (`triage_cases.db`), and shared-indicator campaign clustering |

---

## Python & Package Profiles (Works Across Python 3.9 – 3.14+)

Skandavel ships two dependency profiles so it installs cleanly across every operating system and Python release:

| Profile | File | What It Installs | When To Use |
|---|---|---|---|
| **Standard (Recommended)** | `backend/requirements.txt` | FastAPI, pure-Python Uvicorn, PE/ELF parsers, OS-appropriate `python-magic` / `python-magic-bin`, `yara-python`, `capstone`, and `httpx` | Standard Windows x64, Windows Cloud VMs, macOS, and Linux (Python 3.9–3.14+) |
| **Pure-Python Minimal** | `backend/requirements-minimal.txt` | `fastapi`, `uvicorn`, `python-multipart`, `aiofiles`, `pefile`, `pyelftools`, `jsonschema`, `httpx` (zero C/Rust compilers required!) | Windows ARM64, restricted cloud containers, or brand-new Python builds lacking native `yara-python`/`capstone` wheels |

In **Minimal** mode (or when using the cross-OS `python install_deps.py` installer), Skandavel automatically falls back to its built-in pure-Python YARA scanner and pure-Python magic-byte detector if any optional native accelerator wheel is missing for your OS or Python build, keeping all API routes, UI visualizations, deobfuscation, and STIX 2.1 / CSV / HTML reports functional.

---

## How to Download, Install & Run on Every Operating System

Follow the three stages (**Download → Installation → Execution**) below for your platform.

---

### Quick Start Overview (By OS)

| Operating System | Download | Install & Launch Script | Browser URL |
|---|---|---|---|
| **Windows 10 / 11 (Local)** | `git clone https://github.com/Chandukadali/skandavel-static-analysis.git` | `powershell -ExecutionPolicy Bypass -File .\run_windows.ps1` (or `run_windows.bat`) | `http://127.0.0.1:8000` |
| **Windows Cloud (EC2 / Azure / GCP)** | `git clone https://github.com/Chandukadali/skandavel-static-analysis.git` | `powershell -ExecutionPolicy Bypass -File .\run_windows.ps1 -OpenFirewall` | `http://<VM_PUBLIC_IP>:8000` |
| **macOS (Apple Silicon & Intel)** | `git clone https://github.com/Chandukadali/skandavel-static-analysis.git` | `chmod +x run.sh && ./run.sh` | `http://localhost:8000` |
| **Linux (Ubuntu/Debian/Kali/Fedora)** | `git clone https://github.com/Chandukadali/skandavel-static-analysis.git` | `chmod +x run.sh && ./run.sh` | `http://localhost:8000` |

---

### 1. Windows 10 / 11 (Local Desktop)

#### Step A — Download
* **Option 1 (Git):**
  ```powershell
  git clone https://github.com/Chandukadali/skandavel-static-analysis.git
  cd skandavel-static-analysis
  ```
* **Option 2 (ZIP):** Click **Code → Download ZIP** on GitHub, extract the archive, and open **PowerShell** (or **Command Prompt**) inside the extracted `skandavel-static-analysis` folder.

#### Step B — Installation
> **One-Command Installer & Launcher:** Run `powershell -ExecutionPolicy Bypass -File .\run_windows.ps1` (or double-click `run_windows.bat`) to automatically create `backend\venv`, install dependencies (with `requirements-minimal.txt` fallback), and start the server — then skip directly to **Step C**.

For manual installation:
1. Install **Python 3.9–3.14** from [python.org](https://www.python.org/downloads/windows/) (check **"Add python.exe to PATH"**) or via `winget`:
   ```powershell
   winget install Python.Python.3.12
   ```
2. Create and activate a virtual environment inside the project root:
   ```powershell
   py -3 -m venv backend\venv
   .\backend\venv\Scripts\Activate.ps1
   ```
   *(If PowerShell blocks `Activate.ps1`, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` or invoke `.\backend\venv\Scripts\python.exe` directly — no activation needed. In `cmd.exe`, run `backend\venv\Scripts\activate.bat`.)*
3. Install dependencies (resilient across every Python 3.9–3.14+ version):
   ```powershell
   python install_deps.py
   ```
   *(Or install directly via `pip install -r backend\requirements.txt` — or `pip install -r backend\requirements-minimal.txt` on systems without native wheels.)*

#### Step C — Execution
1. Start the web workbench:
   ```powershell
   python backend\main.py --host 127.0.0.1 --port 8000
   ```
2. Open **`http://127.0.0.1:8000`** (or **`http://localhost:8000`**) in Edge/Chrome (API docs at `http://127.0.0.1:8000/api/docs`).
   > **Note:** On Windows, do **not** browse to `http://0.0.0.0:8000` in your web browser — Windows rejects `0.0.0.0` as a browser destination even when the server listens on `0.0.0.0`. Always type `http://127.0.0.1:8000` locally.
3. Optional CLI / Unit Test execution:
   ```powershell
   .\backend\venv\Scripts\python.exe triage.py scan -t samples\ --sandbox-dir sandbox_data\ -o outputs\
   .\backend\venv\Scripts\python.exe -m unittest tests\test_suite.py
   ```

---

### 2. Windows Cloud Server (AWS EC2 Windows, Azure VM, GCP Windows, Windows VPS)

Windows Cloud deployments commonly fail because of pinned Linux-only packages (`python-magic`, unused `reportlab`), `--reload` subprocess port locks, or blocked TCP port `8000`. All package & Python fixes are already built into Skandavel; follow these steps on your Windows Cloud VM:

#### Step A — Download
```powershell
# Or download & extract the repository ZIP directly into C:\skandavel-static-analysis
git clone https://github.com/Chandukadali/skandavel-static-analysis.git
cd skandavel-static-analysis
```

#### Step B — Installation & Firewall Setup
1. **Install Python & verify PATH** (PowerShell on the VM):
   ```powershell
   winget install Python.Python.3.12
   # Reopen PowerShell, then verify:
   python --version
   ```
2. **Create `venv` and install dependencies** (inside the repo root):
   ```powershell
   python -m venv backend\venv
   .\backend\venv\Scripts\python.exe install_deps.py
   ```
   *(You can also run `pip install -r backend\requirements.txt`, or `backend\requirements-minimal.txt` on Windows Server Core / ARM64 without Visual C++ Redistributables.)*
3. **Open Port `8000` in Windows Defender Firewall** (Run PowerShell **as Administrator**):
   ```powershell
   New-NetFirewallRule -DisplayName "Skandavel Workbench TCP 8000" -Direction Inbound -Protocol TCP -LocalPort 8000 -Action Allow
   ```
   Or using `netsh` in Command Prompt (Admin):
   ```bat
   netsh advfirewall firewall add rule name="Skandavel Workbench TCP 8000" dir=in action=allow protocol=TCP localport=8000
   ```
4. **Open TCP Port `8000` in your Cloud Console Network Firewall**:
   - **AWS EC2**: Security Groups -> Inbound rules -> Add `Custom TCP`, Port `8000`, Source `Your IP/32` (recommended).
   - **Azure VM**: Networking -> Inbound port rules -> Add TCP Port `8000`.
   - **GCP Compute Engine**: VPC Network -> Firewall -> Allow ingress `tcp:8000`.

#### Step C — Execution
1. **One-command launch (includes firewall helper)** or **manual launch WITHOUT `--reload`** (avoid `--reload` on Windows Cloud to prevent subprocess port locks):
   ```powershell
   # One-command option (run PowerShell as Admin to auto-create the firewall rule):
   powershell -ExecutionPolicy Bypass -File .\run_windows.ps1 -OpenFirewall

   # Or manual launch:
   .\backend\venv\Scripts\python.exe backend\main.py --host 0.0.0.0 --port 8000
   ```
   *(Equivalent Uvicorn command from `backend/`: `..\backend\venv\Scripts\python.exe -m uvicorn main:app --host 0.0.0.0 --port 8000`)*
2. **Connect**:
   - Inside the VM (RDP browser): `http://127.0.0.1:8000`
   - From your laptop browser: `http://<CLOUD_VM_PUBLIC_IP>:8000`
   - *(Most secure cloud option if you keep port `8000` closed externally: connect via SSH port forwarding `ssh -L 8000:127.0.0.1:8000 user@<CLOUD_IP>` and open `http://127.0.0.1:8000` on your laptop.)*

---

### 3. macOS (Apple Silicon M1–M4 & Intel)

#### Step A — Download
```bash
git clone https://github.com/Chandukadali/skandavel-static-analysis.git
cd skandavel-static-analysis
```

#### Step B — Installation
> **One-Command Option:** Run `chmod +x run.sh && ./run.sh` to auto-install into `backend/venv` and start the server.

For manual installation:
1. Install Python 3.9+ and `libmagic` (recommended for extended MIME inspection via Homebrew):
   ```bash
   brew install python libmagic
   ```
2. Create a virtual environment and install dependencies:
   ```bash
   python3 -m venv backend/venv
   source backend/venv/bin/activate
   python install_deps.py
   ```
   *(Or `pip install -r backend/requirements.txt`.)*

#### Step C — Execution
```bash
python backend/main.py --host 127.0.0.1 --port 8000
```
*(Or using Uvicorn directly from `backend/`: `cd backend && uvicorn main:app --host 127.0.0.1 --port 8000 --reload`)*

Open **`http://localhost:8000`** (API docs at **`http://localhost:8000/api/docs`**).

---

### 4. Linux (Ubuntu / Debian / Kali / Fedora / Arch & Cloud Linux)

#### Step A — Download
```bash
git clone https://github.com/Chandukadali/skandavel-static-analysis.git
cd skandavel-static-analysis
```

#### Step B — Installation
> **One-Command Option:** Run `chmod +x run.sh && ./run.sh` after installing system Python `venv` below.

1. Install Python `venv` and `libmagic`:
   - **Ubuntu / Debian / Kali**:
     ```bash
     sudo apt update && sudo apt install -y python3 python3-venv python3-pip libmagic1
     ```
   - **Fedora / RHEL / Rocky**:
     ```bash
     sudo dnf install -y python3 python3-pip file-libs
     ```
   - **Arch Linux**:
     ```bash
     sudo pacman -S --needed python python-pip file
     ```
2. Create a virtual environment and install dependencies:
   ```bash
   python3 -m venv backend/venv
   source backend/venv/bin/activate
   python install_deps.py
   ```
   *(Or `pip install -r backend/requirements.txt`.)*

#### Step C — Execution
```bash
python backend/main.py --host 0.0.0.0 --port 8000
```
*(If deploying on a remote Linux cloud VM with `ufw` enabled, allow TCP port 8000 or proxy behind Nginx/SSH tunnel: `sudo ufw allow 8000/tcp`.)*

Open **`http://localhost:8000`** (or **`http://<SERVER_IP>:8000`**).

---

## Running the CLI (`triage.py`)

**macOS / Linux:**
```bash
backend/venv/bin/python triage.py validate-rules
backend/venv/bin/python triage.py benchmark-yara --positives samples/suspicious --negatives samples/benign
backend/venv/bin/python triage.py scan -t samples/ --sandbox-dir sandbox_data/ -o outputs/
```

**Windows (PowerShell / CMD):**
```powershell
.\backend\venv\Scripts\python.exe triage.py validate-rules
.\backend\venv\Scripts\python.exe triage.py benchmark-yara --positives samples\suspicious --negatives samples\benign
.\backend\venv\Scripts\python.exe triage.py scan -t samples\ --sandbox-dir sandbox_data\ -o outputs\
```

---

## Running the Verification Test Suite

```bash
# macOS / Linux
backend/venv/bin/python -m unittest tests/test_suite.py

# Windows PowerShell / CMD
.\backend\venv\Scripts\python.exe -m unittest tests\test_suite.py
```

---

## Project Documentation & Project Layout

Full beginner-friendly project reports explaining every phase, technology choice, Uvicorn internals, multi-OS setup, and UI walkthrough screenshots are included in `docs/`:
- [`docs/Skandavel_Project_Documentation.pdf`](docs/Skandavel_Project_Documentation.pdf)
- [`docs/Skandavel_Project_Documentation.docx`](docs/Skandavel_Project_Documentation.docx)

```text
.
├── backend/
│   ├── analyzer/              # Core static analysis engines (PE/ELF, YARA, strings, scoring, STIX, SQLite)
│   ├── yara_rules/            # Tuned, legacy, and user custom YARA repositories
│   ├── main.py                # FastAPI ASGI application + cross-OS python runner
│   ├── requirements.txt       # Cross-platform dependency spec (Python 3.9 - 3.14+)
│   └── requirements-minimal.txt # Pure-Python fallback spec (zero native compilers)
├── docs/                      # Complete PDF & Word project documentation
├── frontend/                  # Luxury Obsidian Gold & Ivory SPA UI (HTML/CSS/JS)
├── samples/                   # Safe synthetic PE, ELF, PDF, ZIP, and PS1 test corpus
├── sandbox_data/              # Matching synthetic Cuckoo/CAPE & generic sandbox JSON reports
├── tests/                     # 11-test unit & FastAPI integration suite
├── install_deps.py            # Resilient cross-OS / cross-Python dependency installer & --check
├── pyproject.toml             # PEP 621 project metadata & CLI script entry points
├── run_windows.ps1            # Windows & Windows Cloud 1-click PowerShell launcher
├── run_windows.bat            # Windows CMD launcher
├── run.sh                     # macOS & Linux bash launcher
└── triage.py                  # Standalone batch CLI entrypoint
```
