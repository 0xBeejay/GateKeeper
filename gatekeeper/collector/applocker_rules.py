"""Pull and parse AppLocker XML rules from SYSVOL via SMB."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from gatekeeper.analyser.models import (
    AppLockerRule,
    EnforcementMode,
    PolicyFinding,
    RuleAction,
    RuleCollection,
    RuleType,
)
from gatekeeper.connection import SMBClient

# Registry key names to RuleCollection mapping
COLLECTION_MAP = {
    "Exe": RuleCollection.EXE,
    "Dll": RuleCollection.DLL,
    "Script": RuleCollection.SCRIPT,
    "Msi": RuleCollection.MSI,
    "Appx": RuleCollection.APPX,
}


def pull_applocker_policy(
    smb: SMBClient, domain: str, gpo_guid: str
) -> tuple[list[AppLockerRule], dict[RuleCollection, EnforcementMode]]:
    """Read AppLocker policy XML from SYSVOL and parse rules.

    AppLocker stores rules as XML in individual files per collection under:
    SYSVOL/<domain>/Policies/<GPO-GUID>/Machine/Registry.pol
    or as XML files under:
    SYSVOL/<domain>/Policies/<GPO-GUID>/Machine/Microsoft/Windows/SrpV2/<Collection>/

    We try the SrpV2 XML approach first as it's more reliable to parse.

    Returns:
        Tuple of (list of AppLockerRule, dict of enforcement modes per collection)
    """
    all_rules: list[AppLockerRule] = []
    enforcement_modes: dict[RuleCollection, EnforcementMode] = {}

    base_path = f"{domain}\\Policies\\{gpo_guid}\\Machine"

    for collection_name, collection_enum in COLLECTION_MAP.items():
        srpv2_path = f"{base_path}\\Registry.pol"
        xml_dir = f"{base_path}\\Microsoft\\Windows\\SrpV2\\{collection_name}"

        # Try to list XML files in the SrpV2 directory
        try:
            files = smb.list_path("SYSVOL", f"{xml_dir}\\*")
            for f in files:
                fname = f.get_longname()
                if not fname.endswith(".xml") and fname not in (".", ".."):
                    continue
                if fname in (".", ".."):
                    continue

                try:
                    xml_data = smb.read_file("SYSVOL", f"{xml_dir}\\{fname}")
                    xml_str = xml_data.decode("utf-8-sig")

                    # Check if this is an enforcement config
                    if fname.lower() == "enforcementmode.xml" or "<EnforcementMode" in xml_str:
                        mode = _parse_enforcement_xml(xml_str)
                        if mode is not None:
                            enforcement_modes[collection_enum] = mode
                        continue

                    rules = _parse_rule_xml(xml_str, collection_enum)
                    all_rules.extend(rules)
                except Exception:
                    continue

        except Exception:
            # Directory doesn't exist for this collection — not configured
            pass

    # Set defaults for collections not found
    for col in RuleCollection:
        if col not in enforcement_modes:
            enforcement_modes[col] = EnforcementMode.NOT_CONFIGURED

    return all_rules, enforcement_modes


def _parse_enforcement_xml(xml_str: str) -> EnforcementMode | None:
    """Parse an enforcement mode XML snippet."""
    # The enforcement value can be in different formats
    xml_str = xml_str.strip()
    if "AuditOnly" in xml_str:
        return EnforcementMode.AUDIT_ONLY
    if "Enabled" in xml_str:
        return EnforcementMode.ENFORCED
    if "NotConfigured" in xml_str:
        return EnforcementMode.NOT_CONFIGURED
    return None


def _parse_rule_xml(xml_str: str, collection: RuleCollection) -> list[AppLockerRule]:
    """Parse an AppLocker rule XML string into AppLockerRule objects.

    AppLocker rule XML looks like:
    <FilePublisherRule Id="..." Name="..." Description="..." UserOrGroupSid="..." Action="Allow">
      <Conditions>
        <FilePublisherCondition PublisherName="O=MICROSOFT" ProductName="*" BinaryName="*">
          <BinaryVersionRange LowSection="*" HighSection="*" />
        </FilePublisherCondition>
      </Conditions>
    </FilePublisherRule>
    """
    rules = []

    try:
        # Wrap in root if needed
        if not xml_str.strip().startswith("<?xml") and not xml_str.strip().startswith("<RuleCollection"):
            xml_str = f"<Root>{xml_str}</Root>"

        root = ET.fromstring(xml_str)
    except ET.ParseError:
        return rules

    # Handle RuleCollection wrapper (common format)
    rule_collections = root.findall(".//RuleCollection")
    if rule_collections:
        for rc in rule_collections:
            rules.extend(_extract_rules_from_element(rc, collection))
    else:
        rules.extend(_extract_rules_from_element(root, collection))

    return rules


def _extract_rules_from_element(
    element: ET.Element, collection: RuleCollection
) -> list[AppLockerRule]:
    """Extract rules from an XML element containing rule definitions."""
    rules = []

    # Process FilePublisherRule elements
    for rule_elem in element.iter("FilePublisherRule"):
        rule = _parse_publisher_rule(rule_elem, collection)
        if rule:
            rules.append(rule)

    # Process FilePathRule elements
    for rule_elem in element.iter("FilePathRule"):
        rule = _parse_path_rule(rule_elem, collection)
        if rule:
            rules.append(rule)

    # Process FileHashRule elements
    for rule_elem in element.iter("FileHashRule"):
        rule = _parse_hash_rule(rule_elem, collection)
        if rule:
            rules.append(rule)

    return rules


def _parse_publisher_rule(
    elem: ET.Element, collection: RuleCollection
) -> AppLockerRule | None:
    """Parse a FilePublisherRule XML element."""
    action_str = elem.get("Action", "Allow")
    action = RuleAction.DENY if action_str == "Deny" else RuleAction.ALLOW

    publisher_name = ""
    product_name = ""
    binary_name = ""

    cond = elem.find(".//FilePublisherCondition")
    if cond is not None:
        publisher_name = cond.get("PublisherName", "")
        product_name = cond.get("ProductName", "")
        binary_name = cond.get("BinaryName", "")

    return AppLockerRule(
        collection=collection,
        action=action,
        rule_type=RuleType.PUBLISHER,
        name=elem.get("Name", ""),
        description=elem.get("Description", ""),
        sid=elem.get("UserOrGroupSid", ""),
        publisher_name=publisher_name,
        product_name=product_name,
        binary_name=binary_name,
    )


def _parse_path_rule(
    elem: ET.Element, collection: RuleCollection
) -> AppLockerRule | None:
    """Parse a FilePathRule XML element."""
    action_str = elem.get("Action", "Allow")
    action = RuleAction.DENY if action_str == "Deny" else RuleAction.ALLOW

    path_condition = ""
    cond = elem.find(".//FilePathCondition")
    if cond is not None:
        path_condition = cond.get("Path", "")

    return AppLockerRule(
        collection=collection,
        action=action,
        rule_type=RuleType.PATH,
        name=elem.get("Name", ""),
        description=elem.get("Description", ""),
        sid=elem.get("UserOrGroupSid", ""),
        path_condition=path_condition,
    )


def _parse_hash_rule(
    elem: ET.Element, collection: RuleCollection
) -> AppLockerRule | None:
    """Parse a FileHashRule XML element."""
    action_str = elem.get("Action", "Allow")
    action = RuleAction.DENY if action_str == "Deny" else RuleAction.ALLOW

    hash_value = ""
    file_name = ""
    file_hash = elem.find(".//FileHash")
    if file_hash is not None:
        hash_value = file_hash.get("Data", "")
        file_name = file_hash.get("SourceFileName", "")

    return AppLockerRule(
        collection=collection,
        action=action,
        rule_type=RuleType.HASH,
        name=elem.get("Name", ""),
        description=elem.get("Description", ""),
        sid=elem.get("UserOrGroupSid", ""),
        hash_value=hash_value,
        file_name=file_name,
    )


def build_policy_finding(
    gpo_info: dict,
    rules: list[AppLockerRule],
    enforcement_modes: dict[RuleCollection, EnforcementMode],
    linked_ous: list[str],
    domain: str,
) -> PolicyFinding:
    """Assemble a PolicyFinding from collected data."""
    finding = PolicyFinding(
        gpo_name=gpo_info["name"],
        gpo_guid=gpo_info["guid"],
        gpo_dn=gpo_info["dn"],
        linked_ous=linked_ous,
        domain=domain,
        rules=rules,
    )

    # Set enforcement modes
    for col, mode in enforcement_modes.items():
        finding.set_enforcement(col, mode)

    return finding
