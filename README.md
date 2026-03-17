# MacSecAudit

A macOS security configuration audit tool that generates an HTML report with multi-framework compliance mapping.

> **WARNING: This project is in active development. Use at your own risk. No warranty is provided, express or implied. Always review findings manually before acting on recommendations. The authors accept no responsibility for any damage, data loss, or misconfiguration resulting from use of this tool.**

## What It Does

MacSecAudit runs 80+ automated checks across 10 security categories and produces a self-contained HTML report with interactive filtering, framework compliance scoring, and remediation guidance.

### Categories

| Category | Example Checks |
|---|---|
| Identity Management | Password policy, guest account, auto-login, screen lock, admin user count, root user, Touch ID, MDM enrollment |
| Shared Services | SMB file sharing, AirDrop, Bluetooth sharing, Internet sharing, printer sharing, media sharing |
| Remote Management | SSH, Apple Remote Desktop, screen sharing, Remote Apple Events, SSH key auth config |
| Disk Encryption | FileVault status, recovery key escrow, APFS encryption, external storage |
| Patching | Auto update settings, critical security updates, App Store updates, Homebrew outdated packages, OS version |
| OS Security | SIP, Gatekeeper, XProtect, application firewall, stealth mode, secure boot, auditing, firmware/Activation Lock |
| iCloud Configuration | iCloud Drive, Desktop & Documents sync, Keychain, Find My Mac, Advanced Data Protection |
| Network Security | Listening services, Wi-Fi config, VPN, DNS, Bluetooth, Bonjour, PF firewall, saved networks |
| Endpoint Protection | AV/EDR detection (Defender, CrowdStrike, SentinelOne, etc.), XProtect Remediator, real-time protection status |
| Browsers & Extensions | Installed browsers, Safari/Chrome/Firefox/Brave/Edge extensions with names, MDM browser policies |

### Framework Mapping

Every check is mapped to one or more compliance frameworks:

- **Cyber Essentials** (Access Control, Secure Configuration, Firewalls, Patch Management, Data Protection)
- **ISO 27001:2022** (Annex A controls)
- **CMMC Level 2** (practices)
- **NIST SP 800-171 / 800-53**
- **CIS Apple macOS Benchmark**

## Quick Start

```bash
# Clone or download
cd MacSecAudit

# Run with admin privileges (recommended for accurate results)
./run.sh

# Or run directly (some checks may be less accurate without admin)
bash mac_security_audit.sh
```

The report is saved to `./reports/` and opened automatically.

## Requirements

- macOS 12+ (Monterey or later recommended)
- Bash 3.2+ (ships with macOS)
- Python 3 (for browser extension name resolution)
- Admin/sudo access recommended for full accuracy

## Report Features

- Dark-themed HTML report with compliance score gauge
- Per-framework compliance breakdown cards with pass/fail/warn verdicts
- Filter by status, category, framework, or free-text search
- Resizable columns and horizontal scroll
- Click any cell to expand truncated text
- Print / Export to PDF button

## Limitations

- This is a **point-in-time assessment** and not a substitute for continuous monitoring
- Some checks require `sudo` for accurate results — use `./run.sh` for best coverage
- MDM-managed settings may not be fully visible via command-line queries
- Browser extension enumeration covers the default profile only
- Framework mappings are approximate and should be reviewed by a qualified assessor
- Not a penetration test — this tool only audits configuration state

## Disclaimer

This tool is provided "as is" without warranty of any kind. It is intended for authorised security assessments only. Do not run on systems you do not own or have explicit permission to audit. The output should be validated by qualified security professionals before being used for compliance or remediation decisions.

## License

MIT
