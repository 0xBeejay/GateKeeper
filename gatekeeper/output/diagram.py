"""ASCII policy coverage map and bypass path diagram."""

from __future__ import annotations

from rich.panel import Panel
from rich.text import Text

from gatekeeper.analyser.models import (
    BypassPath,
    EnforcementMode,
    PolicyFinding,
    RuleAction,
    RuleCollection,
    Severity,
)


def render_policy_coverage(finding: PolicyFinding) -> Panel:
    """Render an ASCII diagram showing policy coverage per collection.

    Example:
      Executable Rules     [ENFORCED]       12 rules (8 allow, 4 deny)
      DLL Rules            [NOT CONFIGURED]                          CRITICAL
      Script Rules         [AUDIT ONLY]      5 rules                 CRITICAL
      Installer Rules      [ENFORCED]        3 rules (3 allow)
      Packaged App Rules   [NOT CONFIGURED]
    """
    content = Text()

    for col in RuleCollection:
        enforcement = finding.get_enforcement(col)
        col_rules = finding.rules_for(col)
        allow_count = sum(1 for r in col_rules if r.action == RuleAction.ALLOW)
        deny_count = sum(1 for r in col_rules if r.action == RuleAction.DENY)

        # Collection name (padded)
        label = col.display.ljust(22)
        content.append(f"  {label}", style="white")

        # Enforcement badge
        badge = f"[{enforcement.display}]"
        content.append(badge.ljust(18), style=enforcement.color)

        # Rule counts
        if col_rules:
            parts = []
            if allow_count:
                parts.append(f"{allow_count} allow")
            if deny_count:
                parts.append(f"{deny_count} deny")
            rule_info = f"{len(col_rules)} rules ({', '.join(parts)})"
            content.append(rule_info.ljust(28), style="dim")
        else:
            content.append("".ljust(28))

        # Flag if not configured or audit only and another collection IS enforced
        if enforcement == EnforcementMode.NOT_CONFIGURED and finding.has_any_enforcement:
            if col in (RuleCollection.EXE, RuleCollection.DLL, RuleCollection.SCRIPT):
                content.append("  CRITICAL", style="bold red")
        elif enforcement == EnforcementMode.AUDIT_ONLY:
            content.append("  CRITICAL", style="bold red")

        content.append("\n")

    # WDAC status
    if finding.wdac_enabled:
        content.append("\n")
        content.append("  WDAC/Device Guard     ", style="white")
        content.append("[DETECTED]        ", style="yellow")
        content.append(finding.wdac_enforcement, style="dim yellow")
        content.append("\n")

    return Panel(
        content,
        title=f"POLICY COVERAGE - {finding.gpo_name}",
        title_align="left",
        border_style="cyan",
        padding=(1, 2),
    )


def render_bypass_map(finding: PolicyFinding) -> Panel | None:
    """Render an ASCII diagram of bypass paths.

    Example:
      C:\\Windows\\Tasks\\           --[WRITABLE PATH]-->  EXE execution      HIGH
      MSBuild.exe                 --[LOLBIN]-->  C# inline compile          HIGH
      Rundll32.exe + *any DLL*    --[DLL GAP]-->  Arbitrary code            CRITICAL
    """
    if not finding.bypass_paths:
        return None

    content = Text()

    for i, bp in enumerate(finding.bypass_paths):
        if i > 0:
            content.append("\n")

        # Source label
        source = _bypass_source_label(bp)
        content.append(f"  {source.ljust(28)}", style="white")

        # Arrow with bypass type
        arrow_label = _bypass_arrow_label(bp)
        content.append(f"--[{arrow_label}]-->", style=bp.severity.color)

        # Target / effect
        target = _bypass_target_label(bp)
        content.append(f"  {target.ljust(24)}", style="dim")

        # Severity
        content.append(f"  {bp.severity.value}", style=bp.severity.color)

    return Panel(
        content,
        title="BYPASS PATHS",
        title_align="left",
        border_style="red",
        padding=(1, 2),
    )


def _bypass_source_label(bp: BypassPath) -> str:
    """Generate the source label for a bypass path."""
    name_lower = bp.name.lower()

    if "writable" in name_lower:
        return "Writable dirs in %WINDIR%"
    if "lolbin" in name_lower:
        return "LOLBINs (MSBuild, MSHTA..)"
    if "dll" in name_lower and "not configured" in name_lower:
        return "Rundll32 + *any DLL*"
    if "audit" in name_lower:
        col = bp.affected_collection
        return f"All {col.file_types}" if col else "All file types"
    if "script" in name_lower:
        return "PowerShell.exe / cmd.exe"
    if "publisher" in name_lower:
        return "Broad publisher cert"
    if "hash" in name_lower:
        return "Hash-only policy"

    return bp.name[:28]


def _bypass_arrow_label(bp: BypassPath) -> str:
    """Generate the arrow label for a bypass path."""
    name_lower = bp.name.lower()

    if "writable" in name_lower:
        return "WRITABLE PATH"
    if "lolbin" in name_lower:
        return "LOLBIN"
    if "dll" in name_lower and "not configured" in name_lower:
        return "DLL GAP"
    if "audit" in name_lower:
        return "AUDIT ONLY"
    if "script" in name_lower:
        return "INTERPRETER"
    if "publisher" in name_lower:
        return "WILDCARD"
    if "hash" in name_lower:
        return "FRAGILE"

    return "BYPASS"


def _bypass_target_label(bp: BypassPath) -> str:
    """Generate the target label for a bypass path."""
    name_lower = bp.name.lower()

    if "writable" in name_lower:
        return "EXE execution"
    if "lolbin" in name_lower:
        return "Code execution"
    if "dll" in name_lower and "not configured" in name_lower:
        return "Arbitrary code"
    if "audit" in name_lower:
        return "Unrestricted execution"
    if "script" in name_lower:
        return "Inline PS commands"
    if "publisher" in name_lower:
        return "Any signed binary"
    if "hash" in name_lower:
        return "Policy may expire"

    return "Execution"
