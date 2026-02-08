"""Main output orchestrator - coordinates diagram, tables, and commands."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.rule import Rule
from rich.text import Text

from gatekeeper.analyser.models import PolicyFinding, Severity
from gatekeeper.commands.generator import BypassCommands, generate_commands
from gatekeeper.output.diagram import render_bypass_map, render_policy_coverage
from gatekeeper.output.tables import (
    bypass_paths_panel,
    command_block_panel,
    policy_summary_table,
    rule_detail_table,
    wdac_info_panel,
)


class GateKeeperOutput:
    """Orchestrates the full output flow: banner -> diagram -> tables -> commands."""

    def __init__(self, console: Console | None = None):
        self.console = console or Console()

    def print_banner(self, domain: str):
        """Print the GateKeeper banner."""
        banner = Text()
        banner.append("GATEKEEPER", style="bold red")
        banner.append(" v1.0", style="dim")
        banner.append("  |  AppLocker/WDAC analysis for ", style="dim")
        banner.append(domain.upper(), style="bold yellow")

        self.console.print()
        self.console.print(Panel(banner, border_style="red", expand=True))
        self.console.print()

    def print_no_findings(self, domain: str):
        """Print message when no AppLocker policies are found."""
        self.console.print(
            f"[yellow]No AppLocker policies found in {domain.upper()}.[/yellow]"
        )
        self.console.print(
            "[dim]No GPOs with the AppLocker CSE GUID were detected.[/dim]"
        )

    def print_results(
        self,
        domain: str,
        findings: list[PolicyFinding],
        wdac_gpos: list[dict] | None = None,
        toolset: str = "all",
        focus_gpo: str | None = None,
    ):
        """Print the full analysis results.

        Args:
            domain: The domain we enumerated
            findings: List of analysed PolicyFinding objects
            wdac_gpos: Standalone WDAC GPO info dicts
            toolset: "linux", "windows", or "all"
            focus_gpo: If set, only show this specific GPO
        """
        if not findings:
            self.print_no_findings(domain)
            return

        display_findings = findings

        # Filter by GPO name
        if focus_gpo:
            display_findings = [
                f for f in display_findings
                if f.gpo_name.upper() == focus_gpo.upper()
                or f.gpo_guid.upper() == focus_gpo.upper()
            ]
            if not display_findings:
                self.console.print(
                    f"[red]GPO '{focus_gpo}' not found in results.[/red]"
                )
                self.console.print("[dim]GPOs found:[/dim]")
                for f in findings:
                    self.console.print(f"  - {f.gpo_name} ({f.gpo_guid})")
                return

        # 1. Summary table
        self.console.print(policy_summary_table(display_findings))
        self.console.print()

        # 2. Per-policy details
        for finding in display_findings:
            self._print_policy_detail(finding, toolset)

        # 3. WDAC info
        if wdac_gpos:
            panel = wdac_info_panel(wdac_gpos)
            if panel:
                self.console.print(panel)
                self.console.print()

    def _print_policy_detail(self, finding: PolicyFinding, toolset: str):
        """Print detailed analysis for a single policy."""
        # Policy coverage diagram
        self.console.print(render_policy_coverage(finding))
        self.console.print()

        # Rule detail table
        if finding.rules:
            self.console.print(rule_detail_table(finding))
            self.console.print()

        # Bypass path diagram
        bypass_map = render_bypass_map(finding)
        if bypass_map:
            self.console.print(bypass_map)
            self.console.print()

        # Bypass paths detail panel
        bp_panel = bypass_paths_panel(finding)
        if bp_panel:
            self.console.print(bp_panel)
            self.console.print()

        # Commands for each bypass path
        if finding.bypass_paths:
            all_commands = generate_commands(finding, toolset=toolset)
            self._print_commands(all_commands, toolset)

    def _print_commands(self, all_commands: list[BypassCommands], toolset: str):
        """Print command blocks for all bypass paths."""
        for bypass_cmds in all_commands:
            path = bypass_cmds.bypass_path
            if not path.commands_key:
                continue

            has_commands = (
                bypass_cmds.linux_commands or bypass_cmds.windows_commands
            )
            if not has_commands:
                continue

            self.console.print(
                Rule(
                    f"Commands: {path.name}",
                    style=path.severity.color,
                )
            )

            if toolset in ("linux", "all") and bypass_cmds.linux_commands:
                for block in bypass_cmds.linux_commands:
                    self.console.print(command_block_panel(
                        bypass_name=path.name,
                        finding=bypass_cmds.finding,
                        tool_name=block.tool_name,
                        steps=block.steps,
                        platform="linux",
                    ))

            if toolset in ("windows", "all") and bypass_cmds.windows_commands:
                for block in bypass_cmds.windows_commands:
                    self.console.print(command_block_panel(
                        bypass_name=path.name,
                        finding=bypass_cmds.finding,
                        tool_name=block.tool_name,
                        steps=block.steps,
                        platform="windows",
                    ))

        self.console.print()

    def print_error(self, message: str):
        """Print an error message."""
        self.console.print(f"[bold red]Error:[/bold red] {message}")

    def print_info(self, message: str):
        """Print an info message."""
        self.console.print(f"[dim]{message}[/dim]")

    def print_section(self, title: str):
        """Print a section header."""
        self.console.print()
        self.console.print(Rule(title, style="cyan"))
        self.console.print()

    def print_collector_status(self, name: str, count: int):
        """Print status for a collector run."""
        if count > 0:
            self.console.print(
                f"  [green]+[/green] {name}: [bold]{count}[/bold] results"
            )
        else:
            self.console.print(
                f"  [dim]-[/dim] {name}: [dim]none found[/dim]"
            )
