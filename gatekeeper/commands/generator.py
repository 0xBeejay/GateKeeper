"""Command generation dispatcher - routes bypass paths to command generators."""

from __future__ import annotations

from dataclasses import dataclass, field

from gatekeeper.analyser.models import BypassPath, PolicyFinding
from gatekeeper.commands.lolbin_cmds import LOLBIN_COMMANDS
from gatekeeper.commands.powershell_cmds import POWERSHELL_COMMANDS
from gatekeeper.commands.other_cmds import OTHER_COMMANDS


@dataclass
class CommandBlock:
    """A block of commands for a specific technique."""
    tool_name: str
    steps: list[dict] = field(default_factory=list)


@dataclass
class BypassCommands:
    """All command variants for a bypass path."""
    bypass_path: BypassPath
    finding: PolicyFinding
    linux_commands: list[CommandBlock] = field(default_factory=list)
    windows_commands: list[CommandBlock] = field(default_factory=list)


# Map commands_key to the right command registry
COMMAND_REGISTRIES = {
    "lolbin": LOLBIN_COMMANDS,
    "dll_gap": OTHER_COMMANDS,
    "writable_path": OTHER_COMMANDS,
    "script_gap": POWERSHELL_COMMANDS,
    "audit_only": {},  # Informational — no specific commands needed
}


def generate_commands(
    finding: PolicyFinding,
    toolset: str = "all",
) -> list[BypassCommands]:
    """Generate commands for all bypass paths on a finding.

    Args:
        finding: PolicyFinding with bypass_paths populated
        toolset: "linux", "windows", or "all"

    Returns:
        List of BypassCommands, one per bypass path
    """
    results = []

    for path in finding.bypass_paths:
        if not path.commands_key:
            results.append(BypassCommands(
                bypass_path=path,
                finding=finding,
            ))
            continue

        cmds = BypassCommands(
            bypass_path=path,
            finding=finding,
        )

        key = path.commands_key

        if toolset in ("linux", "all"):
            cmds.linux_commands = _get_commands(key, finding, "linux")

        if toolset in ("windows", "all"):
            cmds.windows_commands = _get_commands(key, finding, "windows")

        results.append(cmds)

    return results


def _get_commands(
    key: str, finding: PolicyFinding, platform: str
) -> list[CommandBlock]:
    """Get commands for a given key and platform."""
    blocks = []

    # Check each registry for matching commands
    for registry in [LOLBIN_COMMANDS, POWERSHELL_COMMANDS, OTHER_COMMANDS]:
        lookup_key = f"{key}_{platform}"
        if lookup_key in registry:
            steps = registry[lookup_key](finding)
            blocks.append(CommandBlock(
                tool_name=_tool_name_from_key(lookup_key),
                steps=steps,
            ))

        # Also check platform-agnostic key
        if key in registry and lookup_key not in registry:
            steps = registry[key](finding)
            blocks.append(CommandBlock(
                tool_name=_tool_name_from_key(key),
                steps=steps,
            ))

    return blocks


def _tool_name_from_key(key: str) -> str:
    """Derive a display tool name from a command key."""
    name_map = {
        "msbuild": "MSBuild",
        "installutil": "InstallUtil",
        "regsvr32": "Regsvr32",
        "mshta": "MSHTA",
        "cmstp": "CMSTP",
        "certutil": "CertUtil",
        "dll_gap": "DLL Sideloading",
        "dll_gap_linux": "DLL Sideloading",
        "dll_gap_windows": "DLL Sideloading",
        "writable_path": "Writable Path",
        "writable_path_linux": "Writable Path",
        "writable_path_windows": "Writable Path",
        "script_gap": "Script Bypass",
        "script_gap_linux": "PowerShell Bypass",
        "script_gap_windows": "PowerShell Bypass",
        "lolbin": "LOLBIN Execution",
        "lolbin_linux": "LOLBIN (Remote)",
        "lolbin_windows": "LOLBIN (Local)",
    }
    return name_map.get(key, key.replace("_", " ").title())
