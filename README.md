# GateKeeper

AppLocker/WDAC policy analyzer for Active Directory environments. Pulls AppLocker policies from GPOs via LDAP + SYSVOL (SMB), parses XML rules, identifies bypass paths, and generates bypass commands.

## What It Does

1. **Discovers** GPOs with AppLocker CSE GUIDs via LDAP
2. **Pulls** policy XML from SYSVOL via SMB (any authenticated domain user)
3. **Parses** rules per collection (EXE, DLL, Script, MSI, Appx)
4. **Identifies** bypass paths:
   - DLL rules not configured (CRITICAL)
   - Audit-only enforcement (CRITICAL)
   - Writable directories in allowed paths (HIGH)
   - LOLBINs available via default path rules (HIGH)
   - Script rule gaps when interpreters are allowed (MEDIUM)
   - Overly broad publisher wildcards (MEDIUM)
   - Hash-only rules that break on updates (LOW)
5. **Generates** bypass commands for Linux (impacket) and Windows toolsets

## Installation

```bash
cd GateKeeper
pip install -e .
```

### Requirements

- Python >= 3.9
- ldap3, impacket, rich, click

## Usage

```bash
# Password auth
gatekeeper -d corp.local -u admin -p 'Pass123!' --dc 10.10.1.1

# NTLM hash
gatekeeper -d corp.local -u admin -H :a1b2c3d4e5f6 --dc 10.10.1.1

# Kerberos (KRB5CCNAME)
gatekeeper -d corp.local -k --dc 10.10.1.1

# Linux-only commands
gatekeeper -d corp.local -u admin -p pass --dc 10.10.1.1 --toolset linux

# Focus on specific GPO
gatekeeper -d corp.local -u admin -p pass --dc 10.10.1.1 --gpo "Default Domain Policy"

# Skip WDAC check
gatekeeper -d corp.local -u admin -p pass --dc 10.10.1.1 --no-wdac

# LDAPS
gatekeeper -d corp.local -u admin -p pass --dc 10.10.1.1 --ldaps
```

Or run as a module:

```bash
python -m gatekeeper -d corp.local -u admin -p pass --dc 10.10.1.1
```

## Options

| Flag | Description |
|------|-------------|
| `-d, --domain` | Target domain (required) |
| `-u, --username` | Username |
| `-p, --password` | Password |
| `-H, --hashes` | NTLM hash (LM:NT or :NT) |
| `-k, --kerberos` | Use Kerberos auth via KRB5CCNAME |
| `--dc` | Domain controller IP (required) |
| `--ldaps` | Use LDAPS (port 636) |
| `--toolset` | Command output: `linux`, `windows`, or `all` (default: `all`) |
| `--gpo` | Filter to a specific GPO by name or GUID |
| `--no-wdac` | Skip WDAC/Device Guard enumeration |

## Output

### Policy Coverage Map

```
POLICY COVERAGE - Default AppLocker Policy
  Executable Rules      [ENFORCED]        12 rules (8 allow, 4 deny)
  DLL Rules             [NOT CONFIGURED]                          CRITICAL
  Script Rules          [AUDIT ONLY]       5 rules                CRITICAL
  Installer Rules       [ENFORCED]         3 rules (3 allow)
  Packaged App Rules    [NOT CONFIGURED]
```

### Bypass Path Diagram

```
BYPASS PATHS
  Rundll32 + *any DLL*        --[DLL GAP]-->       Arbitrary code          CRITICAL
  All .ps1, .bat, .cmd...     --[AUDIT ONLY]-->    Unrestricted execution  CRITICAL
  Writable dirs in %WINDIR%   --[WRITABLE PATH]--> EXE execution           HIGH
  LOLBINs (MSBuild, MSHTA..)  --[LOLBIN]-->        Code execution          HIGH
```

### Command Generation

Generates ready-to-use commands per bypass path:

**LOLBINs:** MSBuild, InstallUtil, Regsvr32, MSHTA, CMSTP, CertUtil

**PowerShell:** EncodedCommand, download cradles, CLM bypass

**Other:** Rundll32, DLL sideloading, writable path copy, ADS execution

Commands are split by platform — Linux commands use impacket (wmiexec, smbclient), Windows commands are local execution.

## Privilege Requirements

- **LDAP queries:** Any authenticated domain user
- **SYSVOL read:** Any authenticated domain user (default ACL)
- No admin required

## Project Structure

```
gatekeeper/
├── cli.py                  # Click CLI
├── connection.py           # LDAP + SMB connections
├── collector/
│   ├── gpo_enum.py         # GPO discovery via LDAP
│   ├── applocker_rules.py  # XML parsing from SYSVOL
│   └── wdac_policies.py    # Device Guard detection
├── analyser/
│   ├── models.py           # Data models and enums
│   ├── classifier.py       # Rule classification
│   └── paths.py            # Bypass path detection
├── commands/
│   ├── generator.py        # Command dispatcher
│   ├── lolbin_cmds.py      # LOLBIN bypasses
│   ├── powershell_cmds.py  # PowerShell bypasses
│   └── other_cmds.py       # DLL/writable path/ADS
└── output/
    ├── console.py          # Output orchestrator
    ├── diagram.py          # ASCII diagrams
    └── tables.py           # Rich tables and panels
```
