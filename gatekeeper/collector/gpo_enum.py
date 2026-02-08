"""GPO enumeration - find GPOs with AppLocker/WDAC CSE GUIDs via LDAP."""

from __future__ import annotations

from gatekeeper.connection import LDAPConnection

# AppLocker Client-Side Extension GUID
APPLOCKER_CSE_GUID = "{D02B1F72-3407-48AE-BA88-E8213C6761F1}"

# Device Guard / WDAC CSE GUID
WDAC_CSE_GUID = "{F312195E-3D9D-447A-A3F5-08DFFA24735E}"


def enumerate_applocker_gpos(ldap_conn: LDAPConnection) -> list[dict]:
    """Find all GPOs that have the AppLocker CSE GUID configured.

    Returns list of dicts with keys:
        name, guid, dn, sysvol_path
    """
    base_dn = ldap_conn.auth.domain_dn
    search_filter = (
        "(&(objectClass=groupPolicyContainer)"
        f"(gPCMachineExtensionNames=*{APPLOCKER_CSE_GUID}*))"
    )

    entries = ldap_conn.search(
        search_base=f"CN=Policies,CN=System,{base_dn}",
        search_filter=search_filter,
        attributes=[
            "displayName",
            "name",
            "distinguishedName",
            "gPCFileSysPath",
            "gPCMachineExtensionNames",
        ],
    )

    results = []
    for entry in entries:
        gpo = {
            "name": str(entry["displayName"]),
            "guid": str(entry["name"]),
            "dn": str(entry["distinguishedName"]),
            "sysvol_path": str(entry["gPCFileSysPath"]),
        }
        results.append(gpo)

    return results


def enumerate_wdac_gpos(ldap_conn: LDAPConnection) -> list[dict]:
    """Find GPOs with Device Guard / WDAC CSE GUID.

    Returns list of dicts with keys:
        name, guid, dn, sysvol_path
    """
    base_dn = ldap_conn.auth.domain_dn
    search_filter = (
        "(&(objectClass=groupPolicyContainer)"
        f"(gPCMachineExtensionNames=*{WDAC_CSE_GUID}*))"
    )

    entries = ldap_conn.search(
        search_base=f"CN=Policies,CN=System,{base_dn}",
        search_filter=search_filter,
        attributes=[
            "displayName",
            "name",
            "distinguishedName",
            "gPCFileSysPath",
        ],
    )

    results = []
    for entry in entries:
        gpo = {
            "name": str(entry["displayName"]),
            "guid": str(entry["name"]),
            "dn": str(entry["distinguishedName"]),
            "sysvol_path": str(entry["gPCFileSysPath"]),
        }
        results.append(gpo)

    return results


def get_gpo_links(ldap_conn: LDAPConnection, gpo_dn: str) -> list[str]:
    """Find OUs/sites/domain that link to a specific GPO.

    Searches for objects with gpLink containing the GPO DN.

    Returns list of linked OU/domain DNs.
    """
    base_dn = ldap_conn.auth.domain_dn
    # gpLink values contain the GPO DN in LDAP://cn=... format
    gpo_cn = gpo_dn.split(",")[0]  # CN={GUID}
    search_filter = f"(gpLink=*{gpo_cn}*)"

    entries = ldap_conn.search(
        search_base=base_dn,
        search_filter=search_filter,
        attributes=["distinguishedName"],
    )

    return [str(entry["distinguishedName"]) for entry in entries]
