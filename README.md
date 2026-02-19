```
    ____  _     _                         ____  _ _
   | __ )(_)___| |__  _ __ ___   __ _   |  _ \(_) |_ __ _ _ __ ___   __ _| |__   __ _
   |  _ \| / __| '_ \| '_ ` _ \ / _` |  | |_) | | __/ _` | '_ ` _ \ / _` | '_ \ / _` |
   | |_) | \__ \ | | | | | | | | (_| |  |  __/| | || (_| | | | | | | (_| | | | | (_| |
   |____/|_|___/_| |_|_| |_| |_|\__,_|  |_|   |_|\__\__,_|_| |_| |_|\__,_|_| |_|\__,_|
```

# 🏹 Bishma Pitamaha — Multi-Agent APT Emulation System

**A LangGraph-orchestrated multi-agent system that emulates Advanced Persistent Threats for IR training.**

Bishma simulates real-world APT actors (Cozy Bear, Fancy Bear, APT41, Lazarus) using AI-driven agents that adapt their attack strategy based on live discoveries. Every action generates CrowdStrike-compatible telemetry and comprehensive IR training reports.

## ⚔️ The Ten Agents of Kurukshetra

| Agent | Code Name | Role | MITRE Phase |
|-------|-----------|------|-------------|
| 🎭 Bhishma | Orchestrator | Campaign commander (LangGraph) | All |
| ⚒️ Parashurama | Arsenal Manager | Tool discovery & installation | — |
| 🔭 Sahadeva | Recon | Network & service scanning | TA0043 |
| 🗝️ Nakula | Initial Access | Exploitation & entry | TA0001 |
| 📜 Yudhishthira | AD Enum | Active Directory mapping | TA0007 |
| ⚡ Arjuna | Cred Harvest | Kerberoast, AS-REP, DCSync | TA0006 |
| 🐍 Bhima | Priv Esc | Delegation abuse, ADCS | TA0004 |
| 🦅 Ashwatthama | Lateral Move | Pass-the-Hash, WMI, WinRM | TA0008 |
| 🔥 Drona | Persistence | Golden Ticket, CrowdStrike evasion | TA0003/TA0005 |
| 📊 Sanjaya | IR Reporter | Kill chain reports & ATT&CK export | — |

## 🚀 Quick Start

```bash
# Clone and install
cd Bishma
pip install -e ".[dev]"

# Set API keys (required)
export BISHMA_CLAUDE_API_KEY="sk-ant-..."
export BISHMA_GROQ_API_KEY="gsk_..."

# List available APT actors
bishma actors

# Scan your Kali arsenal
bishma scan

# Run a campaign (approval-gated by default)
bishma run campaigns/ad_lab_cozy_bear.yaml --actor apt29_cozy_bear

# Dry-run mode (plan only, no execution)
bishma run campaigns/ad_lab_cozy_bear.yaml --dry-run
```

## 🎭 APT Actor Profiles

| Actor | Origin | Noise | Mandiant ID |
|-------|--------|-------|-------------|
| APT29 / Cozy Bear | Russia (SVR) | Low | UNC2452 |
| APT28 / Fancy Bear | Russia (GRU) | Medium | APT28 |
| APT41 / Winnti | China (MSS) | High | APT41 |
| Lazarus Group | North Korea (RGB) | High | UNC577 |

Each profile includes MITRE ATT&CK technique chains, tool preferences, behavioral patterns, and CrowdStrike signature mappings.

## ⚙️ Configuration

All sensitive config via environment variables (`BISHMA_` prefix):

```bash
# Required — at least one LLM
export BISHMA_CLAUDE_API_KEY="sk-ant-..."
export BISHMA_GROQ_API_KEY="gsk_..."

# Optional overrides
export BISHMA_EXECUTION_MODE="plan-only"   # approval | plan-only | autonomous
export BISHMA_CLAUDE_MODEL="claude-sonnet-4-20250514"
export BISHMA_GROQ_MODEL="llama-3.3-70b-versatile"
```

## 📊 Output Reports

After each campaign, Sanjaya generates:

- **CLI Debrief** — Rich terminal report with 7 sections
- **JSON Report** — Full campaign data for SIEM import
- **ATT&CK Navigator** — Color-coded `.json` layer (red=missed, green=detected)
- **CSV Timeline** — Chronological action log

Reports include:
- IR Training Score (A-F grade)
- Accounts Compromised with methods
- Flags/Artifacts captured (Golden Tickets, etc.)
- Defensive Gaps with recommended fixes
- Detection rate and evasion analysis

## 🛡️ Safety Architecture

- **Approval-gated execution** — Every command requires `y/n/edit` approval
- **Command blocklist** — Fork bombs, disk wipes, `rm -rf /` automatically blocked
- **Lab IP validation** — Only private IP ranges (10.x, 172.16-31.x, 192.168.x) allowed
- **High-risk alerts** — DCSync, Golden Ticket, user creation flagged prominently
- **Plan-only mode** — Full campaign planning without any execution

## 📁 Project Structure

```
Bishma/
├── src/bishma/
│   ├── agents/          # 10 Mahabharata-themed agents
│   ├── actors/          # APT actor profiles with Mandiant IDs
│   ├── arsenal/         # Tool scanner, installer, 40+ known tools
│   ├── execution/       # Approval-gated executor + safety guardrails
│   ├── state/           # 20+ Pydantic models (BishmaState)
│   ├── parsers/         # Campaign YAML parser
│   ├── telemetry/       # CrowdStrike telemetry generation
│   ├── reporting/       # Report templates
│   ├── config.py        # Env-var configuration
│   ├── cli.py           # Typer CLI (4 commands)
│   └── utils/           # Rich theming, logging, agent registry
├── campaigns/           # Example campaign YAMLs
├── pyproject.toml       # Dependencies & project config
└── LICENSE              # MIT License
```

## 🔧 Tech Stack

- **LangGraph** — Stateful agent orchestration with conditional routing
- **Claude / Groq** — Dual LLM support for attack planning
- **Pydantic v2** — Type-safe state management (20+ models)
- **Rich** — War-themed console output
- **Typer** — Professional CLI
- **PyYAML** — Campaign and actor profile parsing

## ⚠️ Disclaimer

Bishma is designed for **authorized penetration testing and IR training only**. Always obtain proper authorization before running against any target. The tool includes multiple safety mechanisms, but the operator is responsible for ethical use.

---

*"As the grandsire of the Kuru dynasty commanded the battlefield, so shall this tool command the domain."*
