"""Rich table formatters for GateKeeper output."""

from __future__ import annotations

from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from gatekeeper.analyser.models import (
    BypassPath,
    EnforcementMode,
    PolicyFinding,
    RuleCollection,
    Severity,
)


def policy_summary_table(findings: list[PolicyFinding]) -> Table:
    """Create a summary table of all AppLocker policies found."""
    table = Table(
        title="AppLocker Policy Summary",
        title_style="bold cyan",
        border_style="cyan",
        show_lines=True,
    )

    table.add_column("GPO Name", style="bold white", min_width=20)
    table.add_column("EXE", justify="center", min_width=10)
    table.add_column("DLL", justify="center", min_width=10)
    table.add_column("Script", justify="center", min_width=10)
    table.add_column("MSI", justify="center", min_width=10)
    table.add_column("Rules", justify="center", min_width=6)
    table.add_column("Bypasses", justify="center", min_width=8)
    table.add_column("Severity", justify="center", min_width=10)

    for f in findings:
        bypasses = len(f.bypass_paths)
        sev = f.max_severity

        table.add_row(
            f.gpo_name,
            _enforcement_badge(f.exe_enforcement),
            _enforcement_badge(f.dll_enforcement),
            _enforcement_badge(f.script_enforcement),
            _enforcement_badge(f.msi_enforcement),
            str(len(f.rules)),
            str(bypasses) if bypasses > 0 else "[dim]0[/dim]",
            f"[{sev.color}]{sev.value}[/{sev.color}]" if bypasses > 0 else "[dim]---[/dim]",
        )

    return table


def rule_detail_table(finding: PolicyFinding) -> Table:
    """Create a table showing all rules in a policy."""
    table = Table(
        title=f"Rules: {finding.gpo_name}",
        title_style="bold white",
        border_style="dim",
        show_lines=True,
    )

    table.add_column("Collection", style="cyan", min_width=8)
    table.add_column("Action", justify="center", min_width=6)
    table.add_column("Type", min_width=10)
    table.add_column("Name", min_width=20)
    table.add_column("Condition", min_width=30)
    table.add_column("SID", style="dim", min_width=12)

    for rule in finding.rules:
        action_style = "green" if rule.is_allow else "red"
        action_text = f"[{action_style}]{rule.action.value}[/{action_style}]"

        condition = ""
        if rule.path_condition:
            condition = rule.path_condition
        elif rule.publisher_name:
            parts = [rule.publisher_name]
            if rule.product_name:
                parts.append(f"Product={rule.product_name}")
            if rule.binary_name:
                parts.append(f"Binary={rule.binary_name}")
            condition = " | ".join(parts)
        elif rule.hash_value:
            condition = f"Hash: {rule.file_name or rule.hash_value[:16]}"

        sid_display = rule.sid
        if rule.sid == "S-1-1-0":
            sid_display = "Everyone"
        elif rule.sid == "S-1-5-32-544":
            sid_display = "Administrators"
        elif rule.sid == "S-1-5-32-545":
            sid_display = "Users"

        table.add_row(
            rule.collection.value,
            action_text,
            rule.rule_type.value.replace("File", "").replace("Condition", ""),
            rule.name[:30] if len(rule.name) > 30 else rule.name,
            condition[:50] if len(condition) > 50 else condition,
            sid_display,
        )

    return table


def bypass_paths_panel(finding: PolicyFinding) -> Panel | None:
    """Create a panel listing all identified bypass paths."""
    if not finding.bypass_paths:
        return None

    content = Text()

    for i, bp in enumerate(finding.bypass_paths):
        if i > 0:
            content.append("\n\n")

        # Severity badge
        content.append(f"[{bp.severity.value}]", style=bp.severity.color)
        content.append(f"  {bp.name}\n", style="bold white")
        content.append(f"    {bp.description}\n", style="dim")

        if bp.affected_collection:
            content.append(
                f"    Collection: {bp.affected_collection.display}\n",
                style="dim cyan",
            )

        if bp.prerequisites:
            content.append("    Prerequisites: ", style="dim")
            content.append(", ".join(bp.prerequisites) + "\n", style="dim yellow")

        if bp.notes:
            for note in bp.notes[:5]:
                content.append(f"      - {note}\n", style="dim")

        if bp.commands_key:
            content.append("    [Commands available]", style="dim green")

    return Panel(
        content,
        title=f"Bypass Paths ({len(finding.bypass_paths)})",
        title_align="left",
        border_style=finding.max_severity.color,
        padding=(1, 2),
    )


def command_block_panel(
    bypass_name: str,
    finding: PolicyFinding,
    tool_name: str,
    steps: list[dict],
    platform: str,
) -> Panel:
    """Format a command block as a Rich panel."""
    content = Text()

    for i, step in enumerate(steps):
        if i > 0:
            content.append("\n" + "-" * 60 + "\n\n")

        content.append(f"{step['title']}\n", style="bold white")
        if step.get("description"):
            content.append(f"{step['description']}\n\n", style="dim")

        content.append(step["command"] + "\n", style="bold green")

        if step.get("notes"):
            content.append("\n")
            for note in step["notes"]:
                content.append(f"  * {note}\n", style="dim yellow")

    platform_label = "Linux" if platform == "linux" else "Windows"
    title = f"{tool_name} [{platform_label}] - {bypass_name}"

    return Panel(
        content,
        title=title,
        title_align="left",
        border_style="green" if platform == "linux" else "blue",
        padding=(1, 2),
    )


def wdac_info_panel(wdac_gpos: list[dict]) -> Panel | None:
    """Create an info panel about WDAC/Device Guard detection."""
    if not wdac_gpos:
        return None

    content = Text()
    content.append("WDAC/Device Guard policies detected:\n\n", style="bold yellow")

    for gpo in wdac_gpos:
        content.append(f"  GPO: {gpo['name']}\n", style="bold white")
        content.append(f"  Status: {gpo['status']}\n", style="yellow")
        content.append(f"  DN: {gpo['dn']}\n\n", style="dim")

    content.append(
        "WDAC policies require separate analysis. They enforce at kernel level "
        "and are significantly harder to bypass than AppLocker.",
        style="dim",
    )

    return Panel(
        content,
        title="WDAC / Device Guard",
        title_align="left",
        border_style="yellow",
        padding=(1, 2),
    )


def _enforcement_badge(mode: EnforcementMode) -> str:
    """Format an enforcement mode as a colored badge."""
    return f"[{mode.color}]{mode.display}[/{mode.color}]"
