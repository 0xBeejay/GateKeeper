"""Click CLI, auth handling, and argument parsing for GateKeeper."""

from __future__ import annotations

import sys

import click
from rich.console import Console

from gatekeeper.analyser.paths import analyse_bypass_paths
from gatekeeper.collector.applocker_rules import build_policy_finding, pull_applocker_policy
from gatekeeper.collector.gpo_enum import enumerate_applocker_gpos, get_gpo_links
from gatekeeper.collector.wdac_policies import check_wdac_status
from gatekeeper.connection import AuthConfig, LDAPConnection, SMBClient
from gatekeeper.output.console import GateKeeperOutput


@click.command()
@click.option("-d", "--domain", required=True, help="Target domain (e.g. corp.local)")
@click.option("-u", "--username", default=None, help="Username for authentication")
@click.option("-p", "--password", default=None, help="Password for authentication")
@click.option("-H", "--hashes", default=None, help="NTLM hash (LM:NT or :NT format)")
@click.option("-k", "--kerberos", is_flag=True, help="Use Kerberos auth (KRB5CCNAME)")
@click.option("--dc", required=True, help="Domain controller IP address")
@click.option("--ldaps", is_flag=True, help="Use LDAPS (port 636)")
@click.option(
    "--toolset",
    type=click.Choice(["linux", "windows", "all"]),
    default="all",
    help="Command toolset to generate (default: all)",
)
@click.option("--gpo", default=None, help="Focus on a specific GPO by name or GUID")
@click.option("--no-wdac", is_flag=True, help="Skip WDAC/Device Guard enumeration")
def main(
    domain: str,
    username: str | None,
    password: str | None,
    hashes: str | None,
    kerberos: bool,
    dc: str,
    ldaps: bool,
    toolset: str,
    gpo: str | None,
    no_wdac: bool,
):
    """GateKeeper - AppLocker/WDAC policy analyzer and bypass path detection.

    Pulls AppLocker policies from GPOs via LDAP + SYSVOL (SMB), parses
    XML rules, identifies bypass paths (writable dirs, DLL gaps, LOLBINs,
    publisher wildcards), and generates bypass commands.
    """
    console = Console()
    output = GateKeeperOutput(console)
    output.print_banner(domain)

    # Validate auth options
    if not kerberos and not username:
        output.print_error("Must provide -u/--username or -k/--kerberos")
        sys.exit(1)

    if not kerberos and not password and not hashes:
        output.print_error("Must provide -p/--password, -H/--hashes, or -k/--kerberos")
        sys.exit(1)

    # Parse hash
    nthash = None
    if hashes:
        if ":" in hashes:
            nthash = hashes.split(":")[-1]
        else:
            nthash = hashes

    auth = AuthConfig(
        domain=domain,
        username=username or "",
        dc_ip=dc,
        password=password,
        nthash=nthash,
        use_kerberos=kerberos,
        use_ldaps=ldaps,
    )

    # Connect LDAP
    ldap_conn = LDAPConnection(auth)
    smb = SMBClient(auth)

    try:
        output.print_info(f"Connecting to {dc} ({domain})...")
        ldap_conn.connect()
        output.print_info("LDAP connected successfully.")

        smb.connect()
        output.print_info("SMB connected successfully.")
    except Exception as e:
        output.print_error(f"Failed to connect: {e}")
        sys.exit(1)

    try:
        # Phase 1: Find AppLocker GPOs via LDAP
        output.print_section("Enumerating AppLocker Policies")

        output.print_info("Searching for GPOs with AppLocker CSE GUID...")
        applocker_gpos = enumerate_applocker_gpos(ldap_conn)
        output.print_collector_status("AppLocker GPOs", len(applocker_gpos))

        if not applocker_gpos:
            output.print_no_findings(domain)

            # Still check WDAC
            if not no_wdac:
                output.print_info("Checking for WDAC/Device Guard...")
                wdac_standalone = check_wdac_status(ldap_conn, [])
                if wdac_standalone:
                    output.print_collector_status("WDAC GPOs", len(wdac_standalone))
                    from gatekeeper.output.tables import wdac_info_panel
                    panel = wdac_info_panel(wdac_standalone)
                    if panel:
                        console.print(panel)
            return

        # Phase 2: Pull AppLocker rules from SYSVOL via SMB
        output.print_section("Pulling AppLocker Rules from SYSVOL")
        findings = []

        for gpo_info in applocker_gpos:
            output.print_info(f"Reading policy: {gpo_info['name']}...")

            try:
                rules, enforcement_modes = pull_applocker_policy(
                    smb, domain, gpo_info["guid"]
                )

                # Get linked OUs
                linked_ous = get_gpo_links(ldap_conn, gpo_info["dn"])

                finding = build_policy_finding(
                    gpo_info=gpo_info,
                    rules=rules,
                    enforcement_modes=enforcement_modes,
                    linked_ous=linked_ous,
                    domain=domain,
                )
                findings.append(finding)

                output.print_collector_status(
                    f"  {gpo_info['name']}", len(rules)
                )
            except Exception as e:
                output.print_error(
                    f"Failed to read policy for {gpo_info['name']}: {e}"
                )

        if not findings:
            output.print_error("Failed to read any AppLocker policies from SYSVOL.")
            return

        # Phase 3: Analyse bypass paths
        output.print_section("Analysing Bypass Paths")
        total_bypasses = 0
        for finding in findings:
            analyse_bypass_paths(finding)
            total_bypasses += len(finding.bypass_paths)
            output.print_collector_status(
                f"  {finding.gpo_name}", len(finding.bypass_paths)
            )

        output.print_info(f"Total bypass paths identified: {total_bypasses}")

        # Phase 4: Check WDAC
        wdac_standalone = []
        if not no_wdac:
            output.print_info("Checking for WDAC/Device Guard...")
            wdac_standalone = check_wdac_status(ldap_conn, findings)
            if wdac_standalone:
                output.print_collector_status("WDAC GPOs (standalone)", len(wdac_standalone))

        # Phase 5: Output results
        output.print_section("Results")
        output.print_results(
            domain=domain,
            findings=findings,
            wdac_gpos=wdac_standalone,
            toolset=toolset,
            focus_gpo=gpo,
        )

    except Exception as e:
        output.print_error(f"Enumeration failed: {e}")
        raise
    finally:
        ldap_conn.close()
        smb.close()


if __name__ == "__main__":
    main()
