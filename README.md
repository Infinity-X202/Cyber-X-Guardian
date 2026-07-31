# Cyber X Guardian

**Educational Endpoint Detection & Response (EDR)** for Windows and Linux — real-time monitoring, behavioral analysis, emergency scan, Auto Pilot remediation, and a modern PyQt6 dashboard.

> Transparent mini-EDR / HIDS: you see what is analyzed, what is found, and which actions are taken.

![Python](https://img.shields.io/badge/Python-3.12%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-lightgrey)

---

## Features

| Module | Description |
|--------|-------------|
| **Live Monitor** | Processes, CPU/RAM, startup, PowerShell, registry, services |
| **Malware Engine** | YARA, SHA-256 IOC, heuristics, optional ML score |
| **Ransomware Guard** | Mass rename / encryption-like activity detection |
| **Network Monitor** | Connections, suspicious ports, optional threat intel |
| **Emergency Scan** | Full PC audit (malware, process, startup, browser) |
| **AUTO PILOT** | Scan + quarantine + startup disable + temp cleanup |
| **Quarantine** | Encrypted isolation + restore (no silent deletes) |
| **AI Remediation** | Explains alerts and guided recovery steps |
| **Cleanup Wizard** | Preview temp/cache files before delete |
| **Hardening** | Firewall, AV, updates, password policy, ports |
| **Reports** | JSON + PDF security reports |

---

## Quick start

### 1. Clone

```bash
git clone https://github.com/Infinity-X202/Cyber-X-Guardian.git
cd Cyber-X-Guardian
```

### 2. Create virtual environment

**Windows (PowerShell):**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**Windows (CMD):**

```bat
python -m venv .venv
.venv\Scripts\activate.bat
pip install -r requirements.txt
```

Or double-click `run.bat` after Python is installed.

**Linux / macOS:**

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 3. Run

```bash
# GUI (recommended)
python main.py

# Fully automatic remediation
python main.py --autopilot

# Real-time protection (headless)
python main.py --cli

# Emergency scan only
python main.py --emergency-scan

# Folder scan
python main.py --scan ~/Downloads

# Hardening report
python main.py --harden
```

---

## CLI reference

| Command | Description |
|---------|-------------|
| `python main.py` | Open PyQt6 dashboard |
| `python main.py --autopilot` | Auto scan + quarantine + cleanup |
| `python main.py --emergency-scan` | Full emergency audit |
| `python main.py --emergency-scan --quarantine --yes` | Scan + quarantine HIGH (confirmed) |
| `python main.py --cli` | Headless live protection |
| `python main.py --scan PATH` | On-demand file/folder scan |
| `python main.py --startup-audit` | List startup persistence |
| `python main.py --cleanup-preview` | Preview safe temp cleanup |
| `python main.py --harden` | System hardening checks |
| `python main.py --export-json` | Export events to JSON |
| `python main.py --version` | Print version |

---

## Safety model

Cyber X Guardian is built for **safe remediation**:

- Never auto-deletes Windows / system paths
- Prefers **quarantine + backup** over permanent delete
- Auto Pilot skips bulk Downloads/Desktop installers
- Services are never auto-disabled
- Startup disable always creates a restore backup

Use on machines you own or are authorized to protect.

---

## Project structure

```
Cyber-X-Guardian/
├── main.py
├── config.py
├── requirements.txt
├── run.bat
├── core/                 # Engine, monitor, risk score, events
├── malware_engine/       # YARA, hash IOC, ML heuristics
├── ransomware/           # Behavior monitor
├── network/              # Connection monitor
├── quarantine/           # Encrypted sandbox
├── recovery/             # Emergency scan, Auto Pilot, cleanup
├── response/             # Kill / block / backup actions
├── ai_assistant/         # Explanations + remediation plans
├── hardening/            # System audit
├── dashboard/            # PyQt6 GUI
├── database/             # SQLite (created at runtime)
├── rules/yara/           # YARA rules
├── rules/ioc/            # Local IOC database
└── reports/output/       # Generated JSON/PDF reports
```

---

## Requirements

- **Python 3.12+** (3.14 tested)
- Windows 10/11 or Linux
- Packages in `requirements.txt` (`psutil`, `watchdog`, `PyQt6`, `yara-python`, `cryptography`, …)

> `yara-python` may need a C compiler on some platforms. If install fails, the app still runs with YARA disabled.

For best results (services, firewall, Authenticode), run as Administrator / root.

---

## Configuration

Edit `config.py` for thresholds, Auto Pilot behavior, threat-intel API, and AI remote endpoint.

---

## Disclaimer

This is an **educational / defensive** security tool. It is not a replacement for a commercial antivirus.
Sample YARA/IOC rules are baselines — extend them for real deployments.
The authors are not responsible for misuse or damage caused by incorrect automated actions.

---

## License

MIT — see [LICENSE](LICENSE).

---

## Contributing

Pull requests and issue reports are welcome. Please keep changes modular and do not commit local `data/`, databases, or quarantine keys.
