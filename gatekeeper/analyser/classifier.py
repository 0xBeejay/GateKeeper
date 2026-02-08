"""Classify AppLocker rules and summarize enforcement status."""

from __future__ import annotations

from gatekeeper.analyser.models import (
    EnforcementMode,
    PolicyFinding,
    RuleAction,
    RuleCollection,
    RuleType,
)


def classify_finding(finding: PolicyFinding) -> dict:
    """Build a classification summary for a PolicyFinding.

    Returns a dict with per-collection stats:
        {
            RuleCollection.EXE: {
                "enforcement": EnforcementMode,
                "total": int,
                "allow": int,
                "deny": int,
                "path_rules": int,
                "publisher_rules": int,
                "hash_rules": int,
            },
            ...
        }
    """
    summary = {}

    for col in RuleCollection:
        col_rules = finding.rules_for(col)
        summary[col] = {
            "enforcement": finding.get_enforcement(col),
            "total": len(col_rules),
            "allow": sum(1 for r in col_rules if r.action == RuleAction.ALLOW),
            "deny": sum(1 for r in col_rules if r.action == RuleAction.DENY),
            "path_rules": sum(1 for r in col_rules if r.rule_type == RuleType.PATH),
            "publisher_rules": sum(1 for r in col_rules if r.rule_type == RuleType.PUBLISHER),
            "hash_rules": sum(1 for r in col_rules if r.rule_type == RuleType.HASH),
        }

    return summary


def get_enforced_collections(finding: PolicyFinding) -> list[RuleCollection]:
    """Return collections that are actively enforced (not audit or unconfigured)."""
    return [
        col for col in RuleCollection
        if finding.get_enforcement(col) == EnforcementMode.ENFORCED
    ]


def get_audit_collections(finding: PolicyFinding) -> list[RuleCollection]:
    """Return collections in audit-only mode."""
    return [
        col for col in RuleCollection
        if finding.get_enforcement(col) == EnforcementMode.AUDIT_ONLY
    ]


def get_unconfigured_collections(finding: PolicyFinding) -> list[RuleCollection]:
    """Return collections with no rules configured."""
    return [
        col for col in RuleCollection
        if finding.get_enforcement(col) == EnforcementMode.NOT_CONFIGURED
    ]


def has_default_rules(finding: PolicyFinding) -> bool:
    """Check if the policy has default Windows path allow rules.

    Default AppLocker rules allow:
    - %WINDIR%\\*  (Windows directory)
    - %PROGRAMFILES%\\*  (Program Files)
    - %OSDRIVE%\\Users\\*\\AppData\\* (or similar user paths)
    """
    for rule in finding.rules_for(RuleCollection.EXE):
        if (rule.is_allow and rule.rule_type == RuleType.PATH
                and rule.path_condition):
            path_upper = rule.path_condition.upper()
            if "%WINDIR%" in path_upper or "%PROGRAMFILES%" in path_upper:
                return True
    return False
