"""Read-only remediation catalog and preflight planner for audit findings.

Nothing in this module writes to, commits, or queues work against a firewall.
Builders return the exact payload accepted by ``POST /api/firewall/jobs``; the
caller must submit that payload only after explicit user approval. Preflight
runs the same validation and dependency planning as the write path but stops
before a job row is created.
"""

import ipaddress
import re

from workbook import common
from workbook.xmlutil import xml_escape

from services import job_planner


DEVICE_BASE = "/config/devices/entry[@name='localhost.localdomain']"
SYSTEM_XPATH = DEVICE_BASE + "/deviceconfig/system"
MGT_XPATH = "/config/mgt-config"

_SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ -]{0,62}$")
_SAFE_HOST = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$")
_RULE_ACTIONS = (
    "allow", "deny", "drop", "reset-client", "reset-server", "reset-both",
)

_META = {
    "PA-18": {
        "domain": "Security Policy & Rule Base",
        "check": "Rules are documented with description and business owner",
        "remediation": "Mandate description field for all rules. Implement change management requiring business justification.",
    },
    "PA-19": {
        "domain": "Security Policy & Rule Base",
        "check": "Default deny rule is present at bottom of policy with logging enabled",
        "remediation": "Add explicit deny-all rule at bottom. Enable logging. Forward deny logs to SIEM.",
    },
    "PA-21": {
        "domain": "Security Policy & Rule Base",
        "check": "Application-based rules used instead of port-based rules",
        "remediation": "Migrate port-based rules to App-ID rules. Use application filters for categories.",
    },
    "PA-61": {
        "domain": "Zone Protection & DoS",
        "check": "Zone Protection Profiles applied to all external-facing zones",
        "remediation": "Create and apply Zone Protection Profile to all external zones. Configure flood thresholds.",
    },
    "PA-15": {
        "domain": "High Availability",
        "check": "HA monitoring (path monitoring / link monitoring) is configured",
        "remediation": "Configure link monitoring on all external-facing interfaces and path monitoring to key hosts.",
    },
    "PA-24": {
        "domain": "Threat Prevention",
        "check": "Threat Prevention subscription active and applied to all perimeter rules",
        "remediation": "Renew subscription. Attach best-practice Threat Prevention profile to all allow rules.",
    },
    "PA-26": {
        "domain": "Threat Prevention",
        "check": "Anti-Spyware profile blocks C2 traffic and DNS sinkholes configured",
        "remediation": "Enable DNS Sinkhole. Set C2 signatures to block. Configure sinkhole IP for detection.",
    },
    "PA-27": {
        "domain": "Threat Prevention",
        "check": "WildFire subscription active and file forwarding enabled in policies",
        "remediation": "License WildFire. Create WildFire analysis profile. Attach to all internet-facing allow rules.",
    },
    "PA-28": {
        "domain": "Threat Prevention",
        "check": "URL Filtering subscription active and blocking malicious categories",
        "remediation": "Renew URL Filtering. Set malware/phishing/C2 categories to block. Review allowed categories.",
    },
    "PA-29": {
        "domain": "Threat Prevention",
        "check": "DNS Security subscription active and enforced",
        "remediation": "License DNS Security. Enable in Anti-Spyware profiles. Route all DNS through firewall.",
    },
    "PA-31": {
        "domain": "SSL/TLS Decryption",
        "check": "SSL decryption enabled for outbound HTTPS traffic",
        "remediation": "Implement SSL forward proxy decryption. Deploy root CA to endpoints. Start with high-risk categories.",
    },
    "PA-34": {
        "domain": "SSL/TLS Decryption",
        "check": "TLS 1.0 and TLS 1.1 blocked or deprecated",
        "remediation": "Set minimum protocol version to TLS 1.2. Block TLS 1.0/1.1 in decryption profile.",
    },
    "PA-45": {
        "domain": "VPN",
        "check": "VPN tunnel monitoring is configured with alerting on tunnel down",
        "remediation": "Enable tunnel monitoring on all IPsec tunnels. Alert on down state. Consider DPD configuration.",
    },
    "PA-48": {
        "domain": "Logging & Monitoring",
        "check": "Traffic logging enabled on all security rules (at session end minimum)",
        "remediation": "Enable log-at-session-end on all rules. Forward all logs to Panorama and SIEM.",
    },
    "PA-53": {
        "domain": "Admin Access & Hardening",
        "check": "Default 'admin' account is disabled or password changed from default",
        "remediation": "Disable default admin. Create named accounts. Enforce strong password policy with MFA.",
    },
    "PA-56": {
        "domain": "Admin Access & Hardening",
        "check": "Management access restricted to specific management IP ranges",
        "remediation": "Define Permitted IP Addresses to management-only subnets. Block all other management source IPs.",
    },
    "PA-57": {
        "domain": "Admin Access & Hardening",
        "check": "Session timeout for admin sessions configured (idle timeout \u2264 30 min)",
        "remediation": "Set idle timeout to 15-30 minutes for both web UI and CLI sessions.",
    },
    "PA-58": {
        "domain": "Admin Access & Hardening",
        "check": "NTP is configured and system time is accurate (required for log integrity)",
        "remediation": "Configure 2 authoritative NTP servers. Verify time accuracy against reference. Enable NTP authentication.",
    },
    "PA-59": {
        "domain": "Admin Access & Hardening",
        "check": "SNMP community strings are non-default and SNMPv3 used",
        "remediation": "Migrate to SNMPv3 with AuthPriv security level. Disable SNMPv1/v2 community strings.",
    },
    "PA-62": {
        "domain": "Zone Protection & DoS",
        "check": "DoS Protection Policies configured for critical servers",
        "remediation": "Apply DoS protection policies to web servers, authentication systems, and critical infrastructure.",
    },
    "PA-63": {
        "domain": "Zone Protection & DoS",
        "check": "Packet-based attack protection enabled in Zone Protection Profile",
        "remediation": "Enable all packet-based attack protections in Zone Protection Profile. Test for false positives.",
    },
    "PA-43": {
        "domain": "VPN",
        "check": "GlobalProtect VPN enforces MFA for all remote users",
        "remediation": "Integrate GP with MFA (Duo Okta RSA). Enforce for all users. No exceptions without compensating control.",
    },
    "PA-49": {
        "domain": "Logging & Monitoring",
        "check": "Logs are forwarded to external SIEM / log management platform",
        "remediation": "Configure syslog forwarding to SIEM. Include Traffic, Threat, URL, WildFire, Auth, System logs.",
    },
    "PA-50": {
        "domain": "Logging & Monitoring",
        "check": "Log retention meets compliance requirements (90 days minimum)",
        "remediation": "Configure retention to meet strictest applicable compliance framework. Archive to long-term storage.",
    },
    "PA-60": {
        "domain": "Admin Access & Hardening",
        "check": "Panorama management is configured and all devices managed centrally",
        "remediation": "Onboard all firewalls to Panorama. Migrate to Panorama-managed policy packages.",
    },
    "PA-01": {
        "domain": "Software & Platform Currency",
        "check": "PAN-OS version is current and supported",
        "remediation": "Upgrade to latest supported PAN-OS release on recommended upgrade path. Schedule maintenance window.",
    },
    "PA-03": {
        "domain": "Software & Platform Currency",
        "check": "Content (Apps & Threats) and AV updates are current",
        "remediation": "Configure automatic daily updates for Apps & Threats, AV, and WildFire. Verify connectivity to update servers.",
    },
    "PA-04": {
        "domain": "Software & Platform Currency",
        "check": "WildFire updates running at minimum every 5 minutes",
        "remediation": "Set WildFire update interval to 1 minute (minimum). Confirm Advanced WildFire subscription.",
    },
    "PA-10": {
        "domain": "Hardware & Capacity",
        "check": "Disk utilization for logs below 80%",
        "remediation": "Configure log forwarding to Panorama or SIEM. Archive or purge old logs. Expand disk if supported.",
    },
    "PA-12": {
        "domain": "High Availability",
        "check": "HA configuration sync is current (no sync failures)",
        "remediation": "Force config sync. Investigate sync failures. Validate HA links (heartbeat and data).",
    },
    "PA-64": {
        "domain": "Backup & Change Management",
        "check": "Configuration backup taken daily and stored offsite/externally",
        "remediation": "Configure daily automated config export to Panorama or secure external storage.",
    },
    "PA-67": {
        "domain": "Backup & Change Management",
        "check": "Configuration versioning in use \u2014 ability to roll back to previous versions",
        "remediation": "Retain minimum 10 versioned config snapshots. Test rollback procedure quarterly.",
    },
}

_ORDER = [
    "PA-18", "PA-19", "PA-21", "PA-61",
    "PA-15", "PA-24", "PA-26", "PA-27", "PA-28", "PA-29", "PA-31", "PA-34",
    "PA-45", "PA-48", "PA-53", "PA-56", "PA-57", "PA-58", "PA-59", "PA-62",
    "PA-63",
    "PA-43", "PA-49", "PA-50", "PA-60",
    "PA-01", "PA-03", "PA-04", "PA-10", "PA-12", "PA-64", "PA-67",
]

_AUTOMATABLE = {
    "PA-18", "PA-19", "PA-21", "PA-61", "PA-15", "PA-24", "PA-26", "PA-27",
    "PA-28", "PA-29", "PA-31", "PA-34", "PA-45", "PA-48", "PA-53", "PA-56",
    "PA-57", "PA-58", "PA-59", "PA-62", "PA-63",
}

_PARTIAL = {"PA-43", "PA-49", "PA-50", "PA-60"}

_METHOD = {
    "PA-19": "structured",
    "PA-21": "structured",
    "PA-18": "raw_xpath",
    "PA-48": "raw_xpath",
    "PA-56": "raw_xpath",
    "PA-57": "raw_xpath",
    "PA-58": "raw_xpath",
    "PA-61": "raw_xpath",
    "PA-50": "raw_xpath",
    "PA-15": "guided",
    "PA-24": "guided",
    "PA-26": "guided",
    "PA-27": "guided",
    "PA-28": "guided",
    "PA-29": "guided",
    "PA-31": "guided",
    "PA-34": "guided",
    "PA-45": "guided",
    "PA-53": "guided",
    "PA-59": "guided",
    "PA-62": "guided",
    "PA-63": "guided",
    "PA-43": "guided",
    "PA-49": "guided",
    "PA-60": "external",
}

_NOTES = {
    "PA-18": "Merges a description onto an existing rule. The rule must already exist.",
    "PA-19": "Creates a deny-all rule at the end of the rulebase with log start/end enabled. Review rule order before submitting.",
    "PA-21": "Update replaces the entire security rule; every current field must be supplied or it will be reset to the handler default.",
    "PA-61": "Attaches an existing Zone Protection Profile to one zone. The zone and profile must already exist.",
    "PA-48": "Merges logging flags onto one existing rule. Repeat per rule; rules are not enumerated automatically.",
    "PA-56": "Adds management allowlist entries under mgt-config/permitted-ip. Existing entries are preserved; remove stale entries separately. Verify access before commit or management can be locked out.",
    "PA-57": "Sets the global management idle timeout in minutes (5-30).",
    "PA-58": "Sets primary and optional secondary NTP servers. Hostname or IP accepted.",
    "PA-15": "HA monitoring requires an HA pair and per-interface link groups; no single safe payload exists.",
    "PA-24": "Needs a Threat Prevention profile object plus attachment to every perimeter allow rule.",
    "PA-26": "Needs an Anti-Spyware profile with DNS sinkhole and C2 block actions, then rule attachment.",
    "PA-27": "Needs WildFire analysis profile creation and attachment; also depends on licensing.",
    "PA-28": "Needs a URL Filtering profile with blocked categories and rule attachment.",
    "PA-29": "Needs DNS Security licensing plus Anti-Spyware profile configuration.",
    "PA-31": "Requires decryption policy, certificates, and endpoint trust rollout.",
    "PA-34": "Belongs in a decryption profile; profile scope and exclusions must be reviewed first.",
    "PA-45": "Tunnel monitoring settings live per IPsec tunnel and need the existing tunnel configuration.",
    "PA-53": "Password changes cannot be verified or performed through config XML; use an approved admin workflow.",
    "PA-59": "SNMPv3 requires users, auth/priv passphrases, and trap destinations; secrets must be supplied out of band.",
    "PA-62": "Requires DoS protection profile objects and per-server policy rules.",
    "PA-63": "Requires creating or editing a Zone Protection Profile with reviewed flood thresholds.",
    "PA-43": "MFA is enforced by an identity provider, not PAN-OS configuration.",
    "PA-49": "Requires an external SIEM endpoint and log-forwarding profile.",
    "PA-50": "Retention depends on log storage/quota design; validate compliance target before changing.",
    "PA-60": "Panorama onboarding is an architecture change, not a local config edit.",
    "PA-01": "PAN-OS upgrade is a maintenance-window operation.",
    "PA-03": "Dynamic update scheduling is operational; verify licenses and connectivity first.",
    "PA-04": "WildFire update interval depends on subscription and update schedule.",
    "PA-10": "Disk pressure is resolved by forwarding/archiving logs, not a single setting.",
    "PA-12": "Requires an HA pair with config sync enabled.",
    "PA-64": "Scheduled external backups use an export workflow, not the config API.",
    "PA-67": "Versioned rollback is provided by the platform; verify snapshots operationally.",
}

_REQUIRED = {
    "PA-18": ["rule_name", "description"],
    "PA-19": ["rule_name (optional, default Default-Deny-All)"],
    "PA-21": ["rule_name", "rule_action", "from", "to", "source", "destination", "applications", "services"],
    "PA-61": ["zone", "profile"],
    "PA-48": ["rule_name"],
    "PA-56": ["allowed_networks"],
    "PA-57": ["minutes"],
    "PA-58": ["primary (secondary optional)"],
}


class FindingError(ValueError):
    pass


class FindingNotFound(FindingError):
    pass


class FindingNotPlannable(FindingError):
    def __init__(self, finding, message):
        super().__init__(message)
        self.finding = finding


def normalize_id(value):
    text = str(value or "").strip()
    match = re.match(r"^(?:PA[-_ ]?)?(\d{1,2})$", text, re.IGNORECASE)
    if match:
        return "PA-{0:02d}".format(int(match.group(1)))
    return text.upper()


def _entry(finding_id):
    meta = _META[finding_id]
    method = _METHOD.get(finding_id)
    if finding_id in _AUTOMATABLE:
        feasibility = "automatable"
    elif finding_id in _PARTIAL:
        feasibility = "partial"
    else:
        feasibility = "operational"
        method = "external"
    return {
        "finding_id": finding_id,
        "domain": meta["domain"],
        "check": meta["check"],
        "remediation": meta["remediation"],
        "feasibility": feasibility,
        "method": method,
        "plan_ready": finding_id in _PLAN_READY,
        "required_inputs": _REQUIRED.get(finding_id) or [],
        "notes": _NOTES.get(finding_id) or "",
        "preflight_endpoint": "/api/findings/preflight",
        "submit_endpoint": "/api/firewall/jobs",
    }


def catalog():
    return [_entry(finding_id) for finding_id in _ORDER]


def _text(params, key, required=True):
    value = params.get(key)
    if isinstance(value, (list, tuple)):
        value = ", ".join(str(item).strip() for item in value if str(item).strip())
    text = str(value).strip() if value is not None else ""
    if required and not text:
        raise FindingError("{0} is required.".format(key))
    return text


def _name(params, key, default=None):
    text = _text(params, key, required=default is None)
    if not text:
        text = default
    if not _SAFE_NAME.match(text):
        raise FindingError(
            "{0} must be 1-63 characters of letters, digits, dot, underscore, "
            "space or hyphen.".format(key)
        )
    return text


def _members(params, key, default=None):
    value = params.get(key)
    if value is None or value == "":
        if default is None:
            raise FindingError("{0} is required.".format(key))
        return default
    if isinstance(value, (list, tuple)):
        items = [str(item).strip() for item in value]
    else:
        items = [part.strip() for part in re.split(r"[\n,;]+", str(value))]
    items = [item for item in items if item]
    if not items:
        raise FindingError("{0} must contain at least one value.".format(key))
    return ", ".join(items)


def _truthy(value, default=False):
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _rule_xpath(rule_name):
    return (
        common.vsys_base()
        + "/rulebase/security/rules/entry[@name='{0}']".format(rule_name)
    )


def _raw_payload(action, xpath, element, name, category="PAN-OS", fields=None):
    return {
        "operation": "apply_change",
        "source_type": "ai_workspace",
        "requested_payload": {
            "action": action,
            "xpath": xpath,
            "element": element,
            "category": category,
            "name": name,
            "fields": fields or {},
        },
    }


def _structured_payload(change):
    return {
        "operation": "apply_change",
        "source_type": "ai_workspace",
        "changes": [change],
    }


def _plan_pa_18(params):
    name = _name(params, "rule_name")
    description = _text(params, "description")[:1024]
    owner = _text(params, "owner", required=False)
    if owner:
        description = "Owner: {0}. {1}".format(owner[:128], description)
    return _raw_payload(
        "set",
        _rule_xpath(name),
        "<description>{0}</description>".format(xml_escape(description)),
        name,
        category="security_rule",
        fields={"Name": name, "Description": description},
    )


def _plan_pa_19(params):
    name = _name(params, "rule_name", default="Default-Deny-All")
    description = _text(params, "description", required=False) \
        or "Audit remediation: default deny all with logging."
    fields = {
        "Name": name,
        "Rule Action": "deny",
        "From": "any",
        "To": "any",
        "Source": "any",
        "Destination": "any",
        "Applications": "any",
        "Services": "application-default",
        "Description": description[:1024],
        "Log Start": "yes",
        "Log End": "yes",
    }
    log_setting = _text(params, "log_setting", required=False)
    if log_setting:
        fields["Log Setting"] = log_setting
    return _structured_payload({
        "category": "security_rule",
        "action": "create",
        "name": name,
        "fields": fields,
    })


def _plan_pa_21(params):
    name = _name(params, "rule_name")
    rule_action = _text(params, "rule_action").lower()
    if rule_action not in _RULE_ACTIONS:
        raise FindingError(
            "rule_action must be one of: {0}.".format(", ".join(_RULE_ACTIONS))
        )
    fields = {
        "Name": name,
        "Rule Action": rule_action,
        "From": _members(params, "from"),
        "To": _members(params, "to"),
        "Source": _members(params, "source"),
        "Destination": _members(params, "destination"),
        "Applications": _members(params, "applications"),
        "Services": _members(params, "services"),
        "Users": _members(params, "users", default="any"),
        "Categories": _members(params, "categories", default="any"),
    }
    description = _text(params, "description", required=False)
    if description:
        fields["Description"] = description[:1024]
    log_setting = _text(params, "log_setting", required=False)
    if log_setting:
        fields["Log Setting"] = log_setting
    fields["Log Start"] = "yes" if _truthy(params.get("log_start")) else "no"
    fields["Log End"] = "yes" if _truthy(params.get("log_end"), default=True) else "no"
    return _structured_payload({
        "category": "security_rule",
        "action": "update",
        "name": name,
        "fields": fields,
    })


def _plan_pa_48(params):
    name = _name(params, "rule_name")
    log_start = _truthy(params.get("log_start"))
    log_end = _truthy(params.get("log_end"), default=True)
    if not log_start and not log_end:
        raise FindingError("At least one of log_start or log_end must be enabled.")
    inner = "<log-end>{0}</log-end>".format("yes" if log_end else "no")
    if log_start:
        inner += "<log-start>yes</log-start>"
    log_setting = _text(params, "log_setting", required=False)
    if log_setting:
        inner += "<log-setting>{0}</log-setting>".format(xml_escape(log_setting))
    return _raw_payload(
        "set",
        _rule_xpath(name),
        inner,
        name,
        category="security_rule",
        fields={"Name": name, "Log Start": "yes" if log_start else "no",
                "Log End": "yes" if log_end else "no"},
    )


def _plan_pa_56(params):
    raw = params.get("allowed_networks") or params.get("cidrs") or params.get("networks")
    if isinstance(raw, str):
        values = [part.strip() for part in re.split(r"[\n,;]+", raw)]
    elif isinstance(raw, (list, tuple)):
        values = [str(part).strip() for part in raw]
    else:
        values = []
    values = [value for value in values if value]
    if not values:
        raise FindingError("allowed_networks is required (one or more CIDRs).")
    networks = []
    for value in values:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            raise FindingError("{0} is not a valid CIDR.".format(value))
        if network.prefixlen == 0:
            raise FindingError("0.0.0.0/0 defeats the management allowlist.")
        if network not in networks:
            networks.append(network)
    inner = "".join(
        '<entry name="mgmt-{0}"><ip>{1}</ip></entry>'.format(index, network)
        for index, network in enumerate(networks, start=1)
    )
    return _raw_payload(
        "set",
        MGT_XPATH + "/permitted-ip",
        inner,
        "permitted-ip",
        category="mgt-config",
        fields={"Allowed Networks": ", ".join(str(n) for n in networks)},
    )


def _plan_pa_57(params):
    raw = params.get("minutes")
    try:
        minutes = int(str(raw).strip())
    except (TypeError, ValueError):
        raise FindingError("minutes must be an integer between 5 and 30.")
    if not 5 <= minutes <= 30:
        raise FindingError("minutes must be between 5 and 30.")
    return _raw_payload(
        "set",
        MGT_XPATH,
        "<idle-timeout>{0}</idle-timeout>".format(minutes),
        "idle-timeout",
        category="mgt-config",
        fields={"Idle Timeout": minutes},
    )


def _host(params, key, required=True):
    text = _text(params, key, required=required)
    if not text:
        return ""
    try:
        ipaddress.ip_address(text)
        return text
    except ValueError:
        pass
    if not _SAFE_HOST.match(text):
        raise FindingError("{0} must be a valid IP address or hostname.".format(key))
    return text


def _plan_pa_58(params):
    primary = _host(params, "primary")
    secondary = _host(params, "secondary", required=False)
    if secondary and secondary == primary:
        raise FindingError("primary and secondary must be different.")
    inner = (
        "<primary-ntp-server><ntp-server-address>{0}</ntp-server-address>"
        "</primary-ntp-server>".format(xml_escape(primary))
    )
    if secondary:
        inner += (
            "<secondary-ntp-server><ntp-server-address>{0}</ntp-server-address>"
            "</secondary-ntp-server>".format(xml_escape(secondary))
        )
    return _raw_payload(
        "set",
        SYSTEM_XPATH,
        "<ntp-servers>{0}</ntp-servers>".format(inner),
        "ntp-servers",
        category="deviceconfig",
        fields={"Primary NTP": primary, "Secondary NTP": secondary},
    )


def _plan_pa_61(params):
    zone = _name(params, "zone")
    profile = _name(params, "profile")
    xpath = (
        common.vsys_base()
        + "/zone/entry[@name='{0}']/network/zone-protection-profile".format(zone)
    )
    return _raw_payload(
        "set",
        xpath,
        "<zone-protection-profile>{0}</zone-protection-profile>".format(
            xml_escape(profile)
        ),
        zone,
        category="zone",
        fields={"Zone": zone, "Zone Protection Profile": profile},
    )


_PLAN_READY = {
    "PA-18": _plan_pa_18,
    "PA-19": _plan_pa_19,
    "PA-21": _plan_pa_21,
    "PA-48": _plan_pa_48,
    "PA-56": _plan_pa_56,
    "PA-57": _plan_pa_57,
    "PA-58": _plan_pa_58,
    "PA-61": _plan_pa_61,
}


def build_payload(finding_id, params=None):
    """Return the job payload for a finding without validating against the live firewall."""
    normalized = normalize_id(finding_id)
    if normalized not in _META:
        raise FindingNotFound("Unknown finding_id: {0}".format(finding_id))
    builder = _PLAN_READY.get(normalized)
    if builder is None:
        entry = _entry(normalized)
        raise FindingNotPlannable(
            entry,
            "{0} has no single-payload remediation; use the {1} guidance.".format(
                normalized, entry["method"]
            ),
        )
    if params is None:
        params = {}
    if not isinstance(params, dict):
        raise FindingError("params must be an object.")
    return builder(params)


_TARGET_KEYS = (
    "firewall_id",
    "firewall_name",
    "target_asset_id",
    "device_group",
    "conversation_id",
)


def preflight(finding_id, params=None):
    """Validate a finding payload and return the plan without creating a job."""
    payload = build_payload(finding_id, params)
    params = params if isinstance(params, dict) else {}
    for key in _TARGET_KEYS:
        value = params.get(key)
        if value not in (None, ""):
            payload[key] = value
    normalized = normalize_id(finding_id)
    entry = _entry(normalized)
    plan = job_planner.build_plan(payload)
    target_missing = not any(payload.get(key) for key in _TARGET_KEYS[:3])
    warnings = list(plan.get("warnings") or [])
    if target_missing:
        warnings.append(
            "No firewall target supplied. Add firewall_id, firewall_name, or "
            "target_asset_id before submitting to /api/firewall/jobs."
        )
    return {
        "finding": entry,
        "target_required": target_missing,
        "job_request": {
            "method": "POST",
            "path": "/api/firewall/jobs",
            "body": payload,
        },
        "execution_plan": plan.get("execution_plan"),
        "warnings": warnings,
        "approval": (
            "Read-only preview. Submit job_request only after explicit user "
            "approval; submitting queues and commits the change."
        ),
    }
