"""Bypass path detection engine for AppLocker policies."""

from __future__ import annotations

from gatekeeper.analyser.models import (
    BypassPath,
    EnforcementMode,
    PolicyFinding,
    RuleCollection,
    RuleType,
    Severity,
)

# Known writable directories under %WINDIR% and %PROGRAMFILES%
WRITABLE_DIRS = [
    "C:\\Windows\\Tasks",
    "C:\\Windows\\Temp",
    "C:\\Windows\\tracing",
    "C:\\Windows\\Registration\\CRMLog",
    "C:\\Windows\\System32\\FxsTmp",
    "C:\\Windows\\System32\\com\\dmp",
    "C:\\Windows\\System32\\Microsoft\\Crypto\\RSA\\MachineKeys",
    "C:\\Windows\\System32\\spool\\drivers\\color",
    "C:\\Windows\\System32\\Tasks",
    "C:\\Windows\\System32\\Tasks_Migrated",
    "C:\\Windows\\SysWOW64\\Tasks",
    "C:\\Windows\\SysWOW64\\com\\dmp",
    "C:\\ProgramData\\Microsoft\\Windows\\WER",
]

# LOLBINs available under default %WINDIR%\* allow rules
LOLBINS = {
    "MSBuild.exe": "Compile and execute inline C# tasks",
    "InstallUtil.exe": "Execute via /logfile= /LogToConsole=false /U",
    "Regsvr32.exe": "Scriptlet execution via /s /n /u /i:URL",
    "MSHTA.exe": "Execute HTA/JavaScript/VBScript payloads",
    "CMSTP.exe": "Profile install with INF-based command execution",
    "CertUtil.exe": "Download, decode, and stage payloads",
    "Rundll32.exe": "Execute DLL exports (when DLL rules missing)",
    "Regasm.exe": ".NET assembly registration and execution",
    "RegSvcs.exe": ".NET COM+ component execution",
}


def analyse_bypass_paths(finding: PolicyFinding):
    """Run all bypass detection checks and populate finding.bypass_paths."""
    finding.bypass_paths = []

    _check_dll_gap(finding)
    _check_audit_only(finding)
    _check_writable_dirs(finding)
    _check_lolbins(finding)
    _check_script_gaps(finding)
    _check_publisher_wildcards(finding)
    _check_hash_only_rules(finding)

    # Sort by severity
    severity_order = {
        Severity.CRITICAL: 0,
        Severity.HIGH: 1,
        Severity.MEDIUM: 2,
        Severity.LOW: 3,
        Severity.INFO: 4,
    }
    finding.bypass_paths.sort(key=lambda bp: severity_order[bp.severity])


def _check_dll_gap(finding: PolicyFinding):
    """CRITICAL: DLL rules not configured means any DLL can be loaded."""
    if finding.dll_enforcement == EnforcementMode.NOT_CONFIGURED:
        # Only relevant if at least one other collection is enforced
        if finding.has_any_enforcement:
            finding.bypass_paths.append(BypassPath(
                name="DLL Rules Not Configured",
                severity=Severity.CRITICAL,
                description=(
                    "DLL rule collection is not configured. Any DLL can be loaded "
                    "via Rundll32, DLL sideloading, or custom DLL injection. "
                    "This completely undermines EXE rules."
                ),
                affected_collection=RuleCollection.DLL,
                prerequisites=["Write access to disk"],
                notes=[
                    "DLL rules are disabled by default due to performance impact",
                    "Custom DLLs can be loaded by any allowed EXE",
                    "Rundll32.exe can execute arbitrary DLL exports",
                ],
                commands_key="dll_gap",
            ))


def _check_audit_only(finding: PolicyFinding):
    """CRITICAL: Audit-only mode logs but does NOT block execution."""
    for col in RuleCollection:
        if finding.get_enforcement(col) == EnforcementMode.AUDIT_ONLY:
            finding.bypass_paths.append(BypassPath(
                name=f"{col.display} - Audit Only",
                severity=Severity.CRITICAL,
                description=(
                    f"{col.display} are in Audit Only mode. Rules are logged "
                    "in Event Viewer but execution is NOT blocked. All "
                    f"{col.file_types} files will execute normally."
                ),
                affected_collection=col,
                prerequisites=[],
                notes=[
                    "Check Event Log for Application/Microsoft-Windows-AppLocker",
                    "Admins may be monitoring audit logs — proceed with caution",
                ],
                commands_key="audit_only",
            ))


def _check_writable_dirs(finding: PolicyFinding):
    """HIGH: Default path rules expose writable subdirectories."""
    if finding.exe_enforcement != EnforcementMode.ENFORCED:
        return

    exe_rules = finding.rules_for(RuleCollection.EXE)
    has_windir_allow = False
    has_progfiles_allow = False

    for rule in exe_rules:
        if not rule.is_allow or rule.rule_type != RuleType.PATH:
            continue
        path_upper = rule.path_condition.upper()
        if "%WINDIR%" in path_upper or "C:\\WINDOWS" in path_upper:
            has_windir_allow = True
        if "%PROGRAMFILES%" in path_upper or "C:\\PROGRAM FILES" in path_upper:
            has_progfiles_allow = True

    if has_windir_allow or has_progfiles_allow:
        applicable_dirs = []
        for d in WRITABLE_DIRS:
            d_upper = d.upper()
            if has_windir_allow and (
                d_upper.startswith("C:\\WINDOWS") or d_upper.startswith("C:\\PROGRAMDATA")
            ):
                applicable_dirs.append(d)
            if has_progfiles_allow and d_upper.startswith("C:\\PROGRAM FILES"):
                applicable_dirs.append(d)

        if applicable_dirs:
            finding.bypass_paths.append(BypassPath(
                name="Writable Directories in Allowed Paths",
                severity=Severity.HIGH,
                description=(
                    "Default path rules allow execution from broad directories "
                    "that contain known writable subdirectories. Copy a payload "
                    "to a writable location and execute."
                ),
                affected_collection=RuleCollection.EXE,
                prerequisites=["Write access to one of the listed directories"],
                notes=[f"Writable: {d}" for d in applicable_dirs],
                commands_key="writable_path",
            ))


def _check_lolbins(finding: PolicyFinding):
    """HIGH: LOLBINs available when default %WINDIR% path rules exist."""
    if finding.exe_enforcement != EnforcementMode.ENFORCED:
        return

    exe_rules = finding.rules_for(RuleCollection.EXE)
    has_windir_allow = any(
        r.is_allow and r.rule_type == RuleType.PATH
        and ("%WINDIR%" in r.path_condition.upper() or "C:\\WINDOWS" in r.path_condition.upper())
        for r in exe_rules
    )

    if not has_windir_allow:
        return

    # Check if any LOLBINs are explicitly denied
    denied_bins = set()
    for rule in exe_rules:
        if rule.action.value == "Deny":
            if rule.rule_type == RuleType.PATH:
                for lolbin in LOLBINS:
                    if lolbin.upper() in rule.path_condition.upper():
                        denied_bins.add(lolbin)
            elif rule.rule_type == RuleType.PUBLISHER:
                if rule.binary_name and rule.binary_name.upper() in (
                    lb.upper() for lb in LOLBINS
                ):
                    denied_bins.add(rule.binary_name)

    available_lolbins = {
        name: desc for name, desc in LOLBINS.items()
        if name not in denied_bins
    }

    # Skip Rundll32 from LOLBIN list if DLL rules are enforced
    if finding.dll_enforcement == EnforcementMode.ENFORCED:
        available_lolbins.pop("Rundll32.exe", None)

    if available_lolbins:
        finding.bypass_paths.append(BypassPath(
            name="LOLBINs Available in Allowed Paths",
            severity=Severity.HIGH,
            description=(
                "Default path rules allow execution from %WINDIR%, which "
                "includes Living-off-the-Land Binaries (LOLBINs) that can "
                "be abused for code execution, download, and persistence."
            ),
            affected_collection=RuleCollection.EXE,
            prerequisites=["No explicit deny rules blocking these binaries"],
            notes=[
                f"{name}: {desc}" for name, desc in available_lolbins.items()
            ],
            commands_key="lolbin",
        ))


def _check_script_gaps(finding: PolicyFinding):
    """MEDIUM: Script rule gaps when PowerShell/cmd.exe is available."""
    if finding.script_enforcement != EnforcementMode.ENFORCED:
        return

    # Check if EXE rules allow powershell.exe or cmd.exe
    exe_rules = finding.rules_for(RuleCollection.EXE)

    ps_allowed = False
    cmd_allowed = False

    for rule in exe_rules:
        if not rule.is_allow:
            continue
        if rule.rule_type == RuleType.PATH:
            path_upper = rule.path_condition.upper()
            if "%WINDIR%" in path_upper or "%SYSTEMROOT%" in path_upper:
                ps_allowed = True
                cmd_allowed = True
        elif rule.rule_type == RuleType.PUBLISHER:
            if rule.binary_name:
                bn = rule.binary_name.upper()
                if "POWERSHELL" in bn:
                    ps_allowed = True
                if "CMD.EXE" in bn:
                    cmd_allowed = True

    gaps = []
    if ps_allowed:
        gaps.append(
            "PowerShell.exe is allowed but .ps1 scripts are blocked -> "
            "use -EncodedCommand, download cradle, or AMSI bypass"
        )
    if cmd_allowed:
        gaps.append(
            "cmd.exe is allowed but .bat/.cmd scripts are blocked -> "
            "pipe commands directly or use cmd /c"
        )

    if gaps:
        finding.bypass_paths.append(BypassPath(
            name="Script Rule Bypass via Interpreter",
            severity=Severity.MEDIUM,
            description=(
                "Script rules block script files but the interpreters "
                "(PowerShell.exe / cmd.exe) are allowed via EXE rules. "
                "Commands can be passed inline without script files."
            ),
            affected_collection=RuleCollection.SCRIPT,
            prerequisites=["EXE rules allow the script interpreter"],
            notes=gaps,
            commands_key="script_gap",
        ))


def _check_publisher_wildcards(finding: PolicyFinding):
    """MEDIUM: Publisher rules with wildcards in product/binary name."""
    for col in RuleCollection:
        if finding.get_enforcement(col) != EnforcementMode.ENFORCED:
            continue

        col_rules = finding.rules_for(col)
        wildcard_rules = []

        for rule in col_rules:
            if rule.rule_type != RuleType.PUBLISHER or not rule.is_allow:
                continue
            # Check for overly broad wildcards
            if rule.product_name == "*" and rule.binary_name == "*":
                wildcard_rules.append(
                    f"Publisher '{rule.publisher_name}' with Product=* Binary=*"
                )

        if wildcard_rules:
            finding.bypass_paths.append(BypassPath(
                name=f"Broad Publisher Rules ({col.display})",
                severity=Severity.MEDIUM,
                description=(
                    f"Publisher rules in {col.display} use wildcards for product "
                    "and binary name. Any binary signed by the specified publisher "
                    "will be allowed, including potentially abusable tools."
                ),
                affected_collection=col,
                prerequisites=["Binary signed by the allowed publisher"],
                notes=wildcard_rules,
                commands_key="",
            ))


def _check_hash_only_rules(finding: PolicyFinding):
    """LOW: Hash-only rules are fragile and break on updates."""
    for col in RuleCollection:
        if finding.get_enforcement(col) != EnforcementMode.ENFORCED:
            continue

        col_rules = finding.rules_for(col)
        hash_count = sum(
            1 for r in col_rules
            if r.rule_type == RuleType.HASH and r.is_allow
        )
        total_allow = sum(1 for r in col_rules if r.is_allow)

        if hash_count > 0 and hash_count == total_allow:
            finding.bypass_paths.append(BypassPath(
                name=f"Hash-Only Allow Rules ({col.display})",
                severity=Severity.LOW,
                description=(
                    f"{col.display} relies entirely on hash-based allow rules. "
                    "Hash rules break on every binary update and are difficult "
                    "to maintain. They often get removed or go stale."
                ),
                affected_collection=col,
                prerequisites=[],
                notes=[
                    f"{hash_count} hash-based allow rules found",
                    "Any Windows Update may invalidate these hashes",
                    "Admins frequently abandon hash-only policies",
                ],
                commands_key="",
            ))
