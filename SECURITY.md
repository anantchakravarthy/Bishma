# Security Policy — Bishma Pitamaha

## Responsible Use

Bishma is an **offensive security training tool**. It must only be used:
- On systems you own or have explicit written authorization to test
- In isolated lab environments for IR training
- In compliance with all applicable laws and regulations

## Secrets Management

- **No secrets in code** — All API keys loaded from `BISHMA_` environment variables
- **No secrets in YAML** — Campaign files contain only targets and objectives
- **`.gitignore` protection** — `config.yaml`, `.env`, output logs excluded from version control

## Execution Safety

| Mechanism | Description |
|-----------|-------------|
| Approval Gate | Every command requires explicit `y/n/edit` user approval |
| Command Blocklist | Fork bombs, disk wipes, and destructive patterns auto-blocked |
| Lab IP Validation | Commands targeting non-private IPs are rejected |
| High-Risk Alerts | DCSync, Golden Ticket, user creation prominently flagged |
| Plan-Only Mode | Full campaign without any command execution |

## Vulnerability Disclosure

If you discover a security vulnerability:

1. **Do NOT** create a public GitHub issue
2. Email: anantchakravarthy@gmail.com
3. Include steps to reproduce
4. Allow 90 days for remediation before disclosure

## Dependencies

All dependencies are pinned in `pyproject.toml`. Run `pip audit` regularly to check for known vulnerabilities in dependencies.

## Output Security

- Credential hashes are redacted in reports (`[REDACTED]`)
- Output directories contain sensitive campaign data — treat as confidential
- JSON reports may contain command outputs — review before sharing
