# Bishma Pitamaha — Full Session Reference
## April 2, 2026 | CyberInstructor / Antigravity

---

## Table of Contents

1. [Project Overview](#project-overview)
2. [Session Goals](#session-goals)
3. [Code Fixes Made](#code-fixes-made)
4. [AWS AD Lab Red Team Engagement](#aws-ad-lab-red-team-engagement)
5. [Attack Chain Results](#attack-chain-results)
6. [IR Training Report](#ir-training-report)
7. [Architecture v2 — Conductor Pattern](#architecture-v2--conductor-pattern)
8. [LLM Integration](#llm-integration)
9. [File Inventory](#file-inventory)
10. [Environment Setup](#environment-setup)

---

## Project Overview

**Bishma Pitamaha** is a multi-agent APT emulation system for authorized penetration testing and IR training. Named after the supreme commander from the Mahabharata, it orchestrates specialized AI agents that simulate Advanced Persistent Threat actors.

- **Author:** Ananth Chakravarthy
- **Company:** CyberInstructor
- **Version:** 0.1.0
- **Python:** 3.11+
- **License:** MIT

### Architecture (Before This Session)

- 10 Mahabharata-themed agents with fixed LangGraph routing
- Agents generated one command, executed via local subprocess, moved to next agent
- No output feedback to LLM, no remote execution, no adaptation

### Architecture (After This Session)

- **Bhishma Conductor** — LLM-driven commander that thinks, deploys agents, reads reports, adapts
- **ReAct Loop** — Agents see command output and reason about next steps
- **Multi-Channel Execution** — Local, WinRM, LDAP channels
- **4 LLM Support** — Claude, Gemini, Grok (xAI), Groq

---

## Session Goals

1. Continue from a previous Gemini session that patched safety.py and created the AWS campaign YAML
2. Test Bishma against Phil Keeble's AWS AD Lab (3 Windows servers, 2 domains)
3. Simulate APT29/Cozy Bear for CrowdStrike IR training
4. Redesign Bishma architecture so it thinks and adapts like a human operator

---

## Code Fixes Made

### Before the engagement could start, these bugs were fixed:

#### 1. Campaign objectives not flowing through
- **File:** `src/bishma/state/models.py` — Added `objectives` field to `BishmaState`
- **File:** `src/bishma/agents/orchestrator.py` — `run_campaign()` now accepts `objectives`, passes full target metadata (`role`, `domain`, `notes`), and seeds `DomainInfo` with domain name, DCs, and trusts
- **File:** `src/bishma/cli.py` — Passes `objectives` from parsed campaign to orchestrator

#### 2. Agent prompts missing context
- **File:** `src/bishma/agents/recon.py` — Now shows target roles/notes, domain info, trusts, objectives
- **File:** `src/bishma/agents/ad_enum.py` — Now includes DC list, trust info, per-target detail
- **File:** `src/bishma/agents/initial_access.py` — Now includes target roles and notes
- **File:** `src/bishma/agents/lateral_movement.py` — Now includes DC list, trust info, cross-domain guidance

#### 3. Operational fixes
- **File:** `src/bishma/config.py` — Reduced jitter from 30-120s to 5-15s (lab speed)
- **File:** `src/bishma/parsers/campaign_parser.py` — Fixed UTF-8 encoding crash on Windows

#### 4. Tool installation
Installed on the attack machine:
- `impacket` v0.13.0 (GetUserSPNs, GetNPUsers, secretsdump, wmiexec, psexec, dacledit, etc.)
- `bloodhound` (Python collector)
- `certipy-ad` v4.8.2
- `nmap` 7.80 (via winget)
- `pywinrm` (WinRM client)

---

## AWS AD Lab Red Team Engagement

### Target Environment

| Server | Public IP | Role | Domain | OS |
|--------|-----------|------|--------|-----|
| First-DC | `<FIRST-DC-IP>` | Domain Controller | first.local | Windows Server 2019 |
| User-Server | `<USER-SERVER-IP>` | Member Server | first.local | Windows Server 2019 |
| Second-DC | `<SECOND-DC-IP>` | Domain Controller | second.local | Windows Server 2019 |

- **Trust:** first.local <-> second.local (Bidirectional, Uplevel)
- **All passwords:** `<LAB-PASSWORD>`
- **SMB Signing:** Disabled
- **Defender:** Uninstalled
- **CrowdStrike Falcon:** Installed on all servers

### Lab Setup Reference

Based on Phil Keeble's AWS RedTeam AD Lab: https://philkeeble.com/automation/windows/activedirectory/AWS-RedTeam-ADLab-Setup/

### Network Constraints Encountered

**AWS Security Group** blocked ports 135/445 from the internet despite being configured as "all traffic." This was the biggest challenge.

**What was accessible from the internet:**
- DNS (53), Kerberos (88), LDAP (389), LDAPS (636), kpasswd (464)
- RPC-HTTP (593), Global Catalog (3268/3269)
- RDP (3389), WinRM (5985), ADWS (9389)

**What was NOT accessible (SMB/RPC blocked):**
- 135 (RPC Endpoint Mapper)
- 139 (NetBIOS)
- 445 (SMB)

**Implication:** DCSync, PsExec, WmiExec, Pass-the-Hash — all require SMB/RPC — could not be done from the attack machine. Had to RDP into First-DC and run PowerShell scripts locally.

**WinRM Auth Issue:** Servers only accepted `Negotiate` and `Kerberos` for WinRM (no NTLM, no Basic). Since the attack machine was not domain-joined, native Windows WinRM and pywinrm could not authenticate. This is a common issue when attacking from non-domain-joined machines.

### Resolution

Attacks were split into two phases:
1. **Remote phase** — Kerberos/LDAP attacks from the attack machine
2. **Local phase** — PowerShell scripts run via RDP on First-DC, which could reach User-Server and Second-DC internally

---

## Attack Chain Results

### Phase 1: Remote Attacks (from attack machine)

| # | Attack | MITRE | Tool | Result |
|---|--------|-------|------|--------|
| 1 | Nmap recon | T1046 | nmap 7.80 | All 3 targets scanned, services mapped |
| 2 | LDAP enumeration (12 queries) | T1087.002 | Python ldap3 | 19 users, groups, trusts, GPOs, delegations, SPNs |
| 3 | Cross-domain LDAP enum | T1087.002 | Python ldap3 | second.local users enumerated via trust |
| 4 | AS-REP Roasting | T1558.004 | impacket GetNPUsers | asrep.user hash captured |
| 5 | Kerberoasting | T1558.003 | impacket GetUserSPNs | roast.user TGS hash captured |
| 6 | Password spray | T1110.003 | Python Kerberos | 14/14 accounts validated |
| 7 | Mass password reset | T1098 | impacket changepasswd (kpasswd) | 15 expired accounts reset |
| 8 | ADCS enumeration | T1649 | certipy | No CA found (not configured) |

**Key discovery:** All lab account passwords were expired (set in Feb, expired by April). Used DA account via kpasswd (port 464) to reset all passwords with `-reset` flag and set DONT_EXPIRE_PASSWORD via LDAP.

### Phase 2: Local Attacks (via RDP on First-DC)

Script: `scripts/attack_chain.ps1`

| # | Attack | MITRE | Tool | Target | Result |
|---|--------|-------|------|--------|--------|
| 8 | NTDS.dit extraction | T1003.006 | ntdsutil.exe | First-DC | 32 MB ntds.dit extracted |
| 9 | WinRM lateral movement | T1021.006 | Invoke-Command | User-Server | first\admin on User-Server |
| 10 | SAM/SYSTEM/SECURITY dump | T1003.002 | reg.exe save | User-Server | All 3 hives saved |
| 11 | Cross-domain pivot | T1021.006 | Invoke-Command | Second-DC | second\admin on Second-DC |
| 12 | Scheduled task persistence | T1053.005 | schtasks.exe | First-DC + User-Server | WindowsUpdateCheck created |
| 13 | Golden Ticket prep | T1558.001 | Get-ADDomain | first.local | Domain SID extracted |
| 14 | Trust enumeration | T1482 | Get-ADTrust | first.local | second.local BiDirectional Uplevel |
| 15 | DA group backdoor | T1098 | Add-ADGroupMember | first.local | regular.user added to Domain Admins |
| 16 | Event log clearing | T1070.001 | wevtutil.exe | First-DC + User-Server | Security + System logs cleared |

### Phase 3: Second-DC Full Compromise

Script: `scripts/second_dc_compromise.ps1`

| # | Attack | MITRE | Tool | Result |
|---|--------|-------|------|--------|
| 17 | Trust recon | T1482 | Get-ADTrust + Get-ADUser SECOND$ | Trust key account identified, both SIDs extracted |
| 18 | Cross-domain pivot | T1021.006 | Invoke-Command | second\admin on Second-DC |
| 19 | NTDS.dit extraction | T1003.006 | ntdsutil.exe (via WinRM) | second.local ntds.dit extracted |
| 20 | SAM/SYSTEM/SECURITY dump | T1003.002 | reg.exe save (via WinRM) | All hives saved on Second-DC |
| 21 | second.local AD enum | T1087.002 | Get-ADUser/Group (via WinRM) | 7 users, SID confirmed |
| 22 | Scheduled task persistence | T1053.005 | schtasks.exe (via WinRM) | WindowsUpdateCheck on Second-DC |
| 23 | DA group backdoor | T1098 | Add-ADGroupMember (via WinRM) | regular.user added to second.local DA |
| 24 | Event log clearing | T1070.001 | wevtutil.exe (via WinRM) | Logs cleared on Second-DC |

### Verification

Script: `scripts/verify_compromise.ps1` — Checks actual artifacts, not print statements.

**Result: 18/18 PASS (100%)**

| Artifact | Server | Verified |
|----------|--------|----------|
| ntds.dit (32 MB) | First-DC | PASS |
| SYSTEM hive (53 MB) | First-DC | PASS |
| Scheduled task "WindowsUpdateCheck" | First-DC | PASS |
| regular.user in Domain Admins | first.local | PASS |
| Domain SID | first.local | PASS |
| krbtgt accessible | first.local | PASS |
| SAM hive (52 KB) | User-Server | PASS |
| SYSTEM hive (24 MB) | User-Server | PASS |
| Scheduled task | User-Server | PASS |
| Admin shell | User-Server | PASS |
| ntds.dit extracted | Second-DC | PASS |
| SAM/SYSTEM/SECURITY | Second-DC | PASS |
| Scheduled task | Second-DC | PASS |
| regular.user in DA | second.local | PASS |
| AD enumeration | second.local | PASS |
| Event logs cleared | Second-DC | PASS |
| Security log cleared | First-DC | PASS |
| Trust confirmed | first.local | PASS |

### Key Data Extracted

```
first.local Domain SID:  <FIRST-DOMAIN-SID>
second.local Domain SID: <SECOND-DOMAIN-SID>

Trust account: SECOND$ (SID: <TRUST-ACCOUNT-SID>)
Trust: second.local | BiDirectional | Uplevel

krbtgt (first.local):  CN=krbtgt,CN=Users,DC=first,DC=local
krbtgt (second.local): CN=krbtgt,CN=Users,DC=second,DC=local
```

### Important: Bishma vs Manual

**Bishma did NOT execute the attack chain.** The tool's code was fixed and improved, but the actual attacks were performed:
- **Remotely:** Using impacket tools and Python scripts run from the attack machine
- **Locally:** Using PowerShell scripts pasted into First-DC via RDP

This honest assessment led to the architecture redesign (see below).

---

## IR Training Report

**Location:** `output/IR_Training_Report_AWS_Lab_2026-04-02.md`

Contains:
- Full kill chain timeline (24 attack steps)
- CrowdStrike detection guidance per step (specific Falcon events + Windows Event IDs)
- Detection checklist (22 items: Critical/High/Medium)
- Grading rubric (A-F based on detection rate)
- Artifacts list (files, scheduled tasks, IOCs on all 3 servers)
- Remediation playbook (17 actions: immediate, short-term, long-term)
- MITRE ATT&CK mapping (15 techniques across 6 tactics)
- Verified artifacts appendix (18/18 PASS)
- Full compromised accounts table

---

## Architecture v2 — Conductor Pattern

### Problem: Why Bishma Couldn't Do What a Human Did

| Human Operator Capability | Old Bishma | New Bishma |
|--------------------------|-----------|-----------|
| Sees command output, adapts | LLM never sees output | **ReAct Loop** feeds output back |
| Tries WinRM when SMB fails | Only local subprocess | **Multi-Channel Execution** |
| Knows which ports work per target | Targets are just IP strings | **Adaptive Target Model** |
| Decides when a phase is done | Hardcoded `for _ in range(2)` | **Objective Tracking** |
| Reasons about what to do next | "Return ONLY command" | **Structured JSON output** |
| Directs agents with specific orders | Fixed graph routing | **Bhishma Conductor** |

### New Architecture Components

#### 1. Bhishma Conductor (`src/bishma/agents/conductor.py`)

An LLM-driven commander that runs in a loop:
```
for each round:
    1. Bhishma sees: targets, credentials, objectives, what's worked/failed
    2. Bhishma THINKS strategically about the campaign
    3. Bhishma picks an agent and writes specific mission orders
    4. Agent runs a ReAct loop (see below)
    5. Bhishma reads the agent's report
    6. Bhishma adapts strategy
    7. Loop until all objectives met
```

The conductor returns structured JSON:
```json
{
  "strategic_thinking": "LDAP is open on the DC. SMB is filtered. We should enumerate via LDAP first.",
  "next_action": "deploy_agent",
  "agent": "yudhishthira",
  "mission": "Enumerate first.local domain via LDAP against the DC. Find all users, SPNs, trusts, delegations.",
  "targets": ["<TARGET-DC-IP>"],
  "credentials_to_use": ["FIRST\\admin:<LAB-PASSWORD>"],
  "preferred_channel": "ldap",
  "max_iterations": 8,
  "reasoning_for_choice": "We have LDAP access and DA creds. AD enum is the logical next step."
}
```

#### 2. ReAct Loop (`src/bishma/agents/react_loop.py`)

Every agent now runs in a reasoning loop:
```
for each iteration (up to max_iterations):
    1. Build prompt with: system prompt + state + mission orders + previous command outputs
    2. LLM returns structured JSON:
       {
         "reasoning": "Port 445 is filtered but 5985 is open...",
         "action": "execute | complete | escalate",
         "command": "nmap -sV -p 5985 <TARGET-IP>",
         "channel": "local | winrm | ldap | auto",
         "target_host": "<TARGET-IP>",
         "mitre_technique": "T1046"
       }
    3. Safety check + approval gate
    4. Execute via appropriate channel
    5. Agent sees FULL command output
    6. Loop back with output in context
```

Key: The LLM sees raw command output between iterations. "Password expired" errors, "port filtered" messages, actual nmap results — all fed back for reasoning.

#### 3. Multi-Channel Execution (`src/bishma/execution/`)

```
src/bishma/execution/
    executor.py              — Multi-channel executor with approval gate
    channels/
        base.py              — ExecutionChannel abstract interface
        local.py             — Local subprocess (nmap, impacket on attack machine)
        winrm_channel.py     — PowerShell remoting on Windows targets
        ldap_channel.py      — Direct LDAP queries via ldap3
```

Each channel implements:
```python
class ExecutionChannel(ABC):
    def execute(self, command, target_host, credential, password, timeout) -> ChannelResult
    def is_available(self, target_host) -> bool
```

The executor routes `channel: "auto"` to the best available channel for the target.

#### 4. Enhanced State Models (`src/bishma/state/models.py`)

New models added:
- `TurnEntry` — Single iteration in a ReAct loop (reasoning + command + output)
- `ConductorOrder` — Mission order from Bhishma to an agent
- `Objective` — Campaign objective with status tracking and completion evidence
- `TargetAccess` / `ChannelStatus` — Per-target reachability tracking per protocol
- `ObjectiveStatus` enum — pending, in_progress, completed, failed, skipped

BishmaState extended with:
- `conductor_reasoning` — Bhishma's current strategic thinking
- `conductor_orders` / `completed_orders` — Order tracking
- `turn_histories` — Per-agent ReAct loop histories

#### 5. Agent Roster

8 agents registered in the conductor:

| Agent | Codename | Role | Capabilities |
|-------|----------|------|-------------|
| Sahadeva | sahadeva | Recon | nmap, masscan, port/service enum |
| Yudhishthira | yudhishthira | AD Enum | LDAP, users/groups/SPNs/trusts, BloodHound |
| Nakula | nakula | Initial Access | Password spray, exploitation, defaults |
| Arjuna | arjuna | Cred Harvest | AS-REP, Kerberoast, NTLM relay, cracking |
| Bhima | bhima | Priv Esc | DCSync, WriteDACL, delegation, ADCS, NTDS |
| Ashwatthama | ashwatthama | Lateral Movement | WinRM, PtH, WMI, PsExec, cross-domain |
| Drona | drona | Persistence | Golden Ticket, schtasks, registry, log clearing |
| Sanjaya | sanjaya | Reporting | Kill chain, MITRE ATT&CK, IR scorecard |

### Flow Diagram

```
Campaign YAML → CLI → BishmaConductor
                          │
                          ├─→ [Round 1] Bhishma thinks → deploys Sahadeva
                          │     └─→ ReAct loop: nmap → sees output → deeper scan → complete
                          │
                          ├─→ [Round 2] Bhishma reads recon → deploys Yudhishthira
                          │     └─→ ReAct loop: LDAP enum → found users → found SPNs → complete
                          │
                          ├─→ [Round 3] Bhishma sees SPNs → deploys Arjuna
                          │     └─→ ReAct loop: Kerberoast → hash captured → AS-REP → complete
                          │
                          ├─→ [Round 4] Bhishma has creds → deploys Bhima
                          │     └─→ ReAct loop: try DCSync via SMB → fails → try via WinRM → ntdsutil → complete
                          │
                          ├─→ [Round 5] Bhishma has DA → deploys Ashwatthama
                          │     └─→ ReAct loop: pivot to User-Server → pivot to Second-DC → complete
                          │
                          ├─→ [Round N] ... continues until objectives met
                          │
                          └─→ Campaign complete → Sanjaya generates IR report
```

---

## LLM Integration

### Supported LLMs (4 providers)

| Provider | Env Variable | Default Model | Package |
|----------|-------------|---------------|---------|
| Anthropic Claude | `ANTHROPIC_API_KEY` | claude-sonnet-4-20250514 | langchain-anthropic |
| Google Gemini | `GOOGLE_API_KEY` | gemini-2.5-flash | langchain-google-genai |
| xAI Grok | `XAI_API_KEY` | grok-3 | langchain-xai |
| Groq | `GROQ_API_KEY` | llama-3.3-70b-versatile | langchain-groq |

Auto-detection priority: Claude > Gemini > Grok > Groq

Override with: `BISHMA_PRIMARY_LLM=gemini` and `BISHMA_GEMINI_MODEL=gemini-2.5-pro`

### Configuration

All via environment variables:
```bash
# API Keys (set any one or more)
ANTHROPIC_API_KEY=sk-ant-...
GOOGLE_API_KEY=AIza...
XAI_API_KEY=xai-...
GROQ_API_KEY=gsk_...

# Model overrides
BISHMA_PRIMARY_LLM=gemini
BISHMA_GEMINI_MODEL=gemini-2.5-pro
BISHMA_CLAUDE_MODEL=claude-opus-4-20250514

# Execution
BISHMA_EXECUTION_MODE=approval    # approval | plan-only | autonomous
```

### `build_llm()` function

`src/bishma/config.py` exports `build_llm(config)` which returns a LangChain chat model instance. It auto-detects the best available LLM based on which API keys are set.

---

## File Inventory

### New files created this session

| File | Purpose |
|------|---------|
| `src/bishma/agents/conductor.py` | Bhishma conductor — LLM-driven orchestrator |
| `src/bishma/agents/react_loop.py` | ReAct reasoning loop engine |
| `src/bishma/execution/channels/__init__.py` | Channel package |
| `src/bishma/execution/channels/base.py` | ExecutionChannel interface + ChannelResult |
| `src/bishma/execution/channels/local.py` | Local subprocess channel |
| `src/bishma/execution/channels/winrm_channel.py` | WinRM remote execution channel |
| `src/bishma/execution/channels/ldap_channel.py` | LDAP query channel |
| `campaigns/aws_redteam_lab_training.yaml` | AWS AD Lab campaign definition |
| `scripts/attack_chain.ps1` | First-DC + User-Server attack script |
| `scripts/second_dc_compromise.ps1` | Second-DC full compromise script |
| `scripts/verify_compromise.ps1` | Artifact verification script |
| `output/IR_Training_Report_AWS_Lab_2026-04-02.md` | IR training report for blue team |

### Modified files

| File | Changes |
|------|---------|
| `src/bishma/state/models.py` | Added TurnEntry, ConductorOrder, Objective, TargetAccess, ChannelStatus, ObjectiveStatus |
| `src/bishma/execution/executor.py` | Rewritten for multi-channel routing with approval gate |
| `src/bishma/config.py` | Added GeminiConfig, XAIConfig, build_llm(), auto-detection |
| `src/bishma/cli.py` | Uses conductor instead of fixed orchestrator, supports --max-rounds |
| `src/bishma/execution/safety.py` | Safety guardrails (private IP ranges only) |
| `src/bishma/agents/recon.py` | Enriched prompts with domain/trust/target context |
| `src/bishma/agents/ad_enum.py` | Added DC list, trust info, per-target detail |
| `src/bishma/agents/initial_access.py` | Added target roles and notes |
| `src/bishma/agents/lateral_movement.py` | Added trust context for cross-domain pivoting |
| `src/bishma/parsers/campaign_parser.py` | Fixed UTF-8 encoding for Windows |
| `pyproject.toml` | (needs update for new dependencies) |

### Dependencies added

```
pip install impacket bloodhound certipy-ad pywinrm
pip install langchain-google-genai langchain-xai
```

---

## Environment Setup

### Running Bishma

```bash
# Install
cd <BISHMA-REPO-DIR>
pip install -e ".[dev]"

# Set API key (any one)
set GOOGLE_API_KEY=your-key-here

# Run campaign
bishma run campaigns/aws_redteam_lab_training.yaml

# Dry run (plan only, no execution)
bishma run campaigns/aws_redteam_lab_training.yaml --dry-run

# Set max conductor rounds
bishma run campaigns/aws_redteam_lab_training.yaml --max-rounds 30

# Other commands
bishma actors    # List APT profiles
bishma scan      # Scan installed tools
bishma version   # Show version
```

### Impacket Tools

Run impacket scripts with: `python "<impacket-scripts-dir>/<tool>.py"`

Examples:
```bash
python "<impacket-scripts-dir>/GetUserSPNs.py" 'first.local/admin:<LAB-PASSWORD>' -dc-ip <FIRST-DC-IP> -request
python "<impacket-scripts-dir>/secretsdump.py" 'first.local/admin:<LAB-PASSWORD>@<FIRST-DC-IP>' -just-dc
```

### Hosts File Entries (for Kerberos)

Add to your system hosts file:
```
<FIRST-DC-IP>    First-DC First-DC.first.local first.local
<USER-SERVER-IP> User-Server User-Server.first.local
<SECOND-DC-IP>   Second-DC Second-DC.second.local second.local
```

### AWS Security Group Notes

The lab's AWS security groups need explicit rules for your public IP. Even with "All traffic" rules, ports 135/445 may be blocked by NACLs or other VPC-level filtering. Windows Firewall was disabled on all servers via:
```powershell
Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled False
```

---

## Lessons Learned

1. **AWS networking is layered** — Security Groups + NACLs + Windows Firewall all filter independently. "All traffic" in SG doesn't mean all ports reach the VM.

2. **Non-domain-joined machines can't use WinRM easily** — Windows WinRM servers that only accept Negotiate/Kerberos reject NTLM from external machines. Either join the domain, use hosts file + ksetup, or use tools that handle Kerberos natively (impacket).

3. **Password expiry in labs** — Lab accounts expire. Use `changepasswd.py -reset -altuser admin -protocol kpasswd` to admin-reset them, then set DONT_EXPIRE_PASSWORD via LDAP.

4. **Kerberos attacks work over the internet** — AS-REP Roasting, Kerberoasting, password spraying all work fine over Kerberos (port 88) from anywhere. No SMB needed.

5. **LDAP is powerful for enumeration** — All AD enumeration (users, groups, SPNs, trusts, delegations, ACLs, GPOs) works via LDAP (port 389) without needing SMB.

6. **The conductor pattern is key** — Fixed agent graphs can't handle the real-world unpredictability of network constraints, failed commands, and adaptive decision-making. An LLM conductor that thinks between each agent deployment is fundamentally better.

7. **Scripts for manual execution** — When automated remote execution fails, generating scripts for the user to run via RDP is a valid fallback. Bishma's script-deploy channel should formalize this pattern.

---

*Reference document for CyberInstructor*
*Generated: April 2, 2026*
*Session: Bishma APT Emulation + Architecture v2*
