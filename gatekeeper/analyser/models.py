"""Data models for GateKeeper AppLocker/WDAC policy analysis."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class RuleCollection(Enum):
    """AppLocker rule collection types."""
    EXE = "Exe"
    DLL = "Dll"
    SCRIPT = "Script"
    MSI = "Msi"
    APPX = "Appx"

    @property
    def display(self) -> str:
        labels = {
            "Exe": "Executable Rules",
            "Dll": "DLL Rules",
            "Script": "Script Rules",
            "Msi": "Installer Rules",
            "Appx": "Packaged App Rules",
        }
        return labels[self.value]

    @property
    def file_types(self) -> str:
        types = {
            "Exe": ".exe, .com",
            "Dll": ".dll, .ocx",
            "Script": ".ps1, .bat, .cmd, .vbs, .js",
            "Msi": ".msi, .msp, .mst",
            "Appx": ".appx",
        }
        return types[self.value]


class EnforcementMode(Enum):
    """AppLocker enforcement mode per rule collection."""
    NOT_CONFIGURED = "NotConfigured"
    AUDIT_ONLY = "AuditOnly"
    ENFORCED = "Enabled"

    @property
    def color(self) -> str:
        colors = {
            "NotConfigured": "red",
            "AuditOnly": "yellow",
            "Enabled": "green",
        }
        return colors[self.value]

    @property
    def display(self) -> str:
        labels = {
            "NotConfigured": "NOT CONFIGURED",
            "AuditOnly": "AUDIT ONLY",
            "Enabled": "ENFORCED",
        }
        return labels[self.value]


class RuleType(Enum):
    """AppLocker rule condition type."""
    PUBLISHER = "FilePublisherCondition"
    PATH = "FilePathCondition"
    HASH = "FileHashCondition"


class RuleAction(Enum):
    """AppLocker rule action."""
    ALLOW = "Allow"
    DENY = "Deny"


class Severity(Enum):
    """Bypass path severity."""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def color(self) -> str:
        colors = {
            "CRITICAL": "bold red",
            "HIGH": "red",
            "MEDIUM": "yellow",
            "LOW": "cyan",
            "INFO": "dim",
        }
        return colors[self.value]


@dataclass
class AppLockerRule:
    """A single parsed AppLocker rule."""
    collection: RuleCollection
    action: RuleAction
    rule_type: RuleType
    name: str
    description: str = ""
    sid: str = ""
    # Path rule fields
    path_condition: str = ""
    # Publisher rule fields
    publisher_name: str = ""
    product_name: str = ""
    binary_name: str = ""
    # Hash rule fields
    hash_value: str = ""
    file_name: str = ""

    @property
    def is_allow(self) -> bool:
        return self.action == RuleAction.ALLOW

    @property
    def is_everyone(self) -> bool:
        return self.sid == "S-1-1-0"

    @property
    def applies_to_users(self) -> bool:
        """Check if rule applies to standard users (Everyone or BUILTIN\\Users)."""
        return self.sid in ("S-1-1-0", "S-1-5-32-545")


@dataclass
class BypassPath:
    """An identified bypass path in the AppLocker policy."""
    name: str
    severity: Severity
    description: str
    affected_collection: RuleCollection | None = None
    prerequisites: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    commands_key: str = ""


@dataclass
class PolicyFinding:
    """Complete analysis of an AppLocker policy from a GPO."""
    gpo_name: str
    gpo_guid: str
    gpo_dn: str
    linked_ous: list[str] = field(default_factory=list)
    domain: str = ""
    # Per-collection enforcement modes
    exe_enforcement: EnforcementMode = EnforcementMode.NOT_CONFIGURED
    dll_enforcement: EnforcementMode = EnforcementMode.NOT_CONFIGURED
    script_enforcement: EnforcementMode = EnforcementMode.NOT_CONFIGURED
    msi_enforcement: EnforcementMode = EnforcementMode.NOT_CONFIGURED
    appx_enforcement: EnforcementMode = EnforcementMode.NOT_CONFIGURED
    # Parsed rules
    rules: list[AppLockerRule] = field(default_factory=list)
    # WDAC info
    wdac_enabled: bool = False
    wdac_enforcement: str = ""
    # Analysis results
    bypass_paths: list[BypassPath] = field(default_factory=list)

    def get_enforcement(self, collection: RuleCollection) -> EnforcementMode:
        """Get enforcement mode for a specific rule collection."""
        mapping = {
            RuleCollection.EXE: self.exe_enforcement,
            RuleCollection.DLL: self.dll_enforcement,
            RuleCollection.SCRIPT: self.script_enforcement,
            RuleCollection.MSI: self.msi_enforcement,
            RuleCollection.APPX: self.appx_enforcement,
        }
        return mapping[collection]

    def set_enforcement(self, collection: RuleCollection, mode: EnforcementMode):
        """Set enforcement mode for a specific rule collection."""
        attr_map = {
            RuleCollection.EXE: "exe_enforcement",
            RuleCollection.DLL: "dll_enforcement",
            RuleCollection.SCRIPT: "script_enforcement",
            RuleCollection.MSI: "msi_enforcement",
            RuleCollection.APPX: "appx_enforcement",
        }
        setattr(self, attr_map[collection], mode)

    def rules_for(self, collection: RuleCollection) -> list[AppLockerRule]:
        """Get all rules for a specific collection."""
        return [r for r in self.rules if r.collection == collection]

    @property
    def allow_rules(self) -> list[AppLockerRule]:
        return [r for r in self.rules if r.is_allow]

    @property
    def deny_rules(self) -> list[AppLockerRule]:
        return [r for r in self.rules if not r.is_allow]

    @property
    def has_any_enforcement(self) -> bool:
        """Check if any collection is enforced (not just audit)."""
        for col in RuleCollection:
            if self.get_enforcement(col) == EnforcementMode.ENFORCED:
                return True
        return False

    @property
    def max_severity(self) -> Severity:
        """Get the highest severity across all bypass paths."""
        if not self.bypass_paths:
            return Severity.INFO
        order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
        for sev in order:
            if any(bp.severity == sev for bp in self.bypass_paths):
                return sev
        return Severity.INFO
