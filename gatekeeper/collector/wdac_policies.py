"""Check for WDAC/Device Guard settings in GPOs."""

from __future__ import annotations

from gatekeeper.analyser.models import PolicyFinding
from gatekeeper.collector.gpo_enum import enumerate_wdac_gpos
from gatekeeper.connection import LDAPConnection


def check_wdac_status(
    ldap_conn: LDAPConnection,
    findings: list[PolicyFinding],
) -> list[dict]:
    """Check if any GPOs have WDAC/Device Guard CSE configured.

    Updates existing PolicyFinding objects if a WDAC GPO overlaps,
    and returns a list of standalone WDAC GPO info dicts.
    """
    wdac_gpos = enumerate_wdac_gpos(ldap_conn)
    standalone = []

    for wgpo in wdac_gpos:
        matched = False
        for finding in findings:
            if finding.gpo_guid.lower() == wgpo["guid"].lower():
                finding.wdac_enabled = True
                finding.wdac_enforcement = "Device Guard CSE configured"
                matched = True
                break

        if not matched:
            standalone.append({
                "name": wgpo["name"],
                "guid": wgpo["guid"],
                "dn": wgpo["dn"],
                "status": "WDAC/Device Guard CSE detected (separate GPO)",
            })

    return standalone
