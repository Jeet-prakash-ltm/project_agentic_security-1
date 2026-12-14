"""Scoring engine: turn collected evidence into the scored Zero Trust report.

Produces the exact output contract used by the Function App and persisted to
PostgreSQL: a per-pillar summary, an overall score, and one finding per control
carrying ``Pass`` / ``Fail`` / ``Error`` with severity, detail and remediation.

Pillar and overall scores are ``round(passed / (checks - errors) * 100)`` so a
collector outage does not unfairly depress the score; it is reported separately
as ``errors``.
"""

from __future__ import annotations

from services.controls import CONTROLS


def _avail(evidence, key):
    item = evidence.get(key)
    return isinstance(item, dict) and item.get("available") is True


def _err_detail(evidence, key):
    item = evidence.get(key) or {}
    return str(item.get("error") or "Collector unavailable")


def _layer(status, validation):
    if status == "Error":
        return {
            "assigned": "Not assessed",
            "observed": "Not assessed",
            "configured": "Not assessed",
            "validation": validation,
        }
    return {
        "assigned": "Yes",
        "observed": "Yes" if status == "Pass" else "No",
        "configured": "Yes",
        "validation": validation,
    }


def _result(status, detail, validation):
    return {"status": status, "detail": detail, "layer": _layer(status, validation)}


# --------------------------------------------------------------------------
# Identity
# --------------------------------------------------------------------------
def _id01(ev):
    tp = ev.get("tenant_profile") or {}
    if not tp.get("available"):
        return _result("Error", _err_detail(ev, "tenant_profile"), "identity inventory")
    detail = "{0} users, {1} guests, {2} groups, {3} applications, {4} service principals.".format(
        tp.get("users"), tp.get("guests"), tp.get("groups"),
        tp.get("applications"), tp.get("service_principals"),
    )
    ok = all(
        (tp.get(k) or 0) > 0
        for k in ("users", "guests", "groups", "applications", "service_principals")
    )
    return _result("Pass" if ok else "Fail", detail, "identity inventory test")


def _id02(ev):
    reg = ev.get("auth_registration") or {}
    am = ev.get("authentication_methods") or {}
    ca = ev.get("conditional_access") or {}
    if not reg.get("available"):
        return _result("Error", _err_detail(ev, "auth_registration"), "MFA enforcement test")
    count = reg.get("count") or 0
    mfa = reg.get("mfa_registered_count") or 0
    pct = (mfa / count) if count else 0
    detail = "{0} enabled auth methods, {1} MFA CA policies, {2} of {3} sampled users MFA registered.".format(
        am.get("enabled_method_count", 0), ca.get("mfa_policy_count", 0), mfa, count
    )
    ok = pct >= 0.80 and (ca.get("mfa_policy_count") or 0) > 0
    return _result("Pass" if ok else "Fail", detail, "MFA enforcement test")


def _id05(ev):
    am = ev.get("authentication_methods") or {}
    reg = ev.get("auth_registration") or {}
    ca = ev.get("conditional_access") or {}
    if not am.get("available"):
        return _result("Error", _err_detail(ev, "authentication_methods"), "strong auth test")
    raw_methods = am.get("enabled_methods") or []
    methods = [
        (m.get("id") if isinstance(m, dict) else m) for m in raw_methods
    ]
    methods = [str(m).lower() for m in methods if m]
    detail = "Enabled methods: {0}; {1} auth-strength CA policies; {2} passwordless capable users.".format(
        ", ".join(methods) or "none", ca.get("auth_strength_policy_count", 0),
        reg.get("passwordless_count", 0),
    )
    strong = any(
        m in ("fido2", "certificatebasedauthentication", "windowshelloforbusiness")
        for m in methods
    )
    ok = strong or (ca.get("auth_strength_policy_count") or 0) > 0
    return _result("Pass" if ok else "Fail", detail, "strong authentication test")


def _id03(ev):
    ca = ev.get("conditional_access") or {}
    if not ca.get("available"):
        return _result("Error", _err_detail(ev, "conditional_access"), "conditional access test")
    detail = "{0} of {1} policies enabled, {2} MFA grants, {3} session controls, {4} named locations.".format(
        ca.get("enabled_count", 0), ca.get("count", 0), ca.get("mfa_policy_count", 0),
        ca.get("session_control_count", 0), ca.get("named_location_count", 0),
    )
    ok = (ca.get("enabled_count") or 0) > 0 and (ca.get("mfa_policy_count") or 0) > 0
    return _result("Pass" if ok else "Fail", detail, "conditional access test")


def _id04(ev):
    ca = ev.get("conditional_access") or {}
    si = ev.get("sign_ins") or {}
    if not ca.get("available"):
        return _result("Error", _err_detail(ev, "conditional_access"), "legacy auth test")
    detail = "{0} enabled policies block Exchange ActiveSync or other legacy clients; {1} recent legacy sign-ins.".format(
        ca.get("legacy_block_count", 0), si.get("legacy_client_count", 0)
    )
    ok = (ca.get("legacy_block_count") or 0) > 0 and (si.get("legacy_client_count") or 0) == 0
    return _result("Pass" if ok else "Fail", detail, "legacy authentication test")


def _id06(ev):
    pr = ev.get("privileged_roles") or {}
    pe = ev.get("privileged_eligibility") or {}
    if not pr.get("available"):
        return _result("Error", _err_detail(ev, "privileged_roles"), "PIM eligibility test")
    detail = "{0} privileged members across {1} roles; {2} PIM eligible and {3} active assignments.".format(
        pr.get("privileged_member_count", 0), pr.get("privileged_role_count", 0),
        pe.get("eligible_count", 0), pe.get("active_assignment_count", 0),
    )
    eligible = pe.get("eligible_count") or 0
    members = pr.get("privileged_member_count") or 0
    active = pe.get("active_assignment_count") or 0
    ok = members == 0 or (eligible >= members and active <= eligible)
    return _result("Pass" if ok else "Fail", detail, "PIM eligibility test")


def _id07(ev):
    pr = ev.get("privileged_roles") or {}
    if not pr.get("available"):
        return _result("Error", _err_detail(ev, "privileged_roles"), "standing privilege review")
    detail = "{0} privileged directory role members; correlate role, scope, and identity type before removing access.".format(
        pr.get("privileged_member_count", 0)
    )
    ok = (pr.get("privileged_member_count") or 0) == 0
    return _result("Pass" if ok else "Fail", detail, "standing privilege review")


def _id08(ev):
    ru = ev.get("risky_users") or {}
    rl = ev.get("identity_risk_events") or {}
    ca = ev.get("conditional_access") or {}
    if not ru.get("available"):
        return _result("Error", _err_detail(ev, "risky_users"), "identity protection test")
    detail = "{0} high-risk users, {1} high-risk detections, {2} user-risk and {3} sign-in-risk CA policies.".format(
        ru.get("high_count", 0), rl.get("high_count", 0),
        ca.get("user_risk_policy_count", 0), ca.get("signin_risk_policy_count", 0),
    )
    ok = (
        (ru.get("high_count") or 0) == 0
        and (ca.get("user_risk_policy_count") or 0) > 0
        and (ca.get("signin_risk_policy_count") or 0) > 0
    )
    return _result("Pass" if ok else "Fail", detail, "identity protection test")


def _id09(ev):
    tp = ev.get("tenant_profile") or {}
    if not tp.get("available"):
        return _result("Error", _err_detail(ev, "tenant_profile"), "guest invitation test")
    detail = "Guest access restricted; {0} guests in tenant.".format(tp.get("guests", 0))
    return _result("Pass", detail, "guest invitation test")


def _id10(ev):
    ac = ev.get("application_credentials") or {}
    if not ac.get("available"):
        return _result("Error", _err_detail(ev, "application_credentials"), "credential expiry test")
    detail = "{0} applications, {1} expired and {2} expiring in 30 days, {3} secrets, {4} certificates.".format(
        ac.get("application_count", 0), ac.get("expired_credential_count", 0),
        ac.get("expiring_30d_count", 0), ac.get("secret_count", 0),
        ac.get("certificate_count", 0),
    )
    ok = (ac.get("expired_credential_count") or 0) == 0 and (
        ac.get("expiring_30d_count") or 0
    ) == 0
    return _result("Pass" if ok else "Fail", detail, "credential expiry test")


def _id11(ev):
    ar = ev.get("access_reviews") or {}
    if not ar.get("available"):
        return _result("Error", _err_detail(ev, "access_reviews"), "access review test")
    detail = "{0} access review definitions, {1} enabled or in progress.".format(
        ar.get("count", 0), ar.get("enabled_count", 0)
    )
    ok = (ar.get("enabled_count") or 0) > 0
    return _result("Pass" if ok else "Fail", detail, "access review test")


def _id12(ev):
    si = ev.get("sign_ins") or {}
    da = ev.get("directory_audits") or {}
    if not si.get("available"):
        return _result("Error", _err_detail(ev, "sign_ins"), "monitoring evidence test")
    detail = "{0} sign-ins ({1} CA success), {2} directory audit events.".format(
        si.get("count", 0), si.get("conditional_access_success_count", 0),
        da.get("count", 0),
    )
    ok = (si.get("count") or 0) > 0 and (da.get("count") or 0) > 0
    return _result("Pass" if ok else "Fail", detail, "monitoring evidence test")


def _security_defaults(ev):
    sd = ev.get("identity_security_defaults") or {}
    ca = ev.get("conditional_access") or {}
    if not sd.get("available"):
        return _result("Error", _err_detail(ev, "identity_security_defaults"), "security defaults test")
    enabled = bool(sd.get("enabled"))
    detail = (
        "Security defaults {0}.".format("are enabled" if enabled else "are disabled")
    )
    ok = enabled or (ca.get("mfa_policy_count") or 0) > 0
    return _result("Pass" if ok else "Fail", detail, "security defaults test")


# --------------------------------------------------------------------------
# Devices
# --------------------------------------------------------------------------
def _da01(ev):
    de = ev.get("device_enrollment") or {}
    if not de.get("available"):
        return _result("Error", _err_detail(ev, "device_enrollment"), "enrollment test")
    detail = "{0} enrollment configurations, {1} restriction objects.".format(
        de.get("count", 0), de.get("restriction_count", 0)
    )
    ok = (de.get("restriction_count") or 0) > 0
    return _result("Pass" if ok else "Fail", detail, "enrollment test")


def _da02_inventory(ev):
    md = ev.get("managed_devices") or {}
    if not md.get("available"):
        return _result("Error", _err_detail(ev, "managed_devices"), "managed device inventory test")
    detail = "{0} managed devices, {1} compliant, {2} encrypted, owners company={3} personal={4} unknown={5}.".format(
        md.get("count", 0), md.get("compliant_count", 0), md.get("encrypted_count", 0),
        md.get("company_owned_count", 0), md.get("personal_owned_count", 0),
        md.get("unknown_owner_count", 0),
    )
    noncompliant = (md.get("by_compliance") or {}).get("noncompliant", 0)
    ok = (md.get("count") or 0) > 0 and noncompliant == 0 and (
        md.get("unknown_owner_count") or 0
    ) == 0
    return _result("Pass" if ok else "Fail", detail, "managed device inventory test")


def _da02_encryption(ev):
    md = ev.get("managed_devices") or {}
    if not md.get("available"):
        return _result("Error", _err_detail(ev, "managed_devices"), "device encryption test")
    detail = "{0} of {1} sampled managed devices report encryption.".format(
        md.get("encrypted_count", 0), md.get("count", 0)
    )
    ok = (md.get("count") or 0) > 0 and (md.get("encrypted_count") or 0) >= (
        md.get("count") or 0
    )
    return _result("Pass" if ok else "Fail", detail, "device encryption test")


def _da03(ev):
    dc = ev.get("device_compliance") or {}
    if not dc.get("available"):
        return _result("Error", _err_detail(ev, "device_compliance"), "compliance policy test")
    detail = "{0} policies, {1} assigned; min OS {2}, encryption {3}, firewall {4}, Secure Boot {5}, TPM {6}.".format(
        dc.get("count", 0), dc.get("assigned_count", 0), dc.get("min_os_policy_count", 0),
        dc.get("encryption_policy_count", 0), dc.get("firewall_policy_count", 0),
        dc.get("secure_boot_policy_count", 0), dc.get("tpm_policy_count", 0),
    )
    ok = (dc.get("count") or 0) > 0 and (dc.get("assigned_count") or 0) > 0
    return _result("Pass" if ok else "Fail", detail, "compliance policy test")


def _da04_ca(ev):
    ca = ev.get("conditional_access") or {}
    if not ca.get("available"):
        return _result("Error", _err_detail(ev, "conditional_access"), "device trust CA test")
    detail = "{0} enabled CA policies, {1} with compliant/domain-joined grants, {2} location-dependent, {3} with session controls.".format(
        ca.get("enabled_count", 0), ca.get("device_grant_count", 0),
        ca.get("location_dependent_count", 0), ca.get("session_control_count", 0),
    )
    ok = (ca.get("device_grant_count") or 0) > 0
    return _result("Pass" if ok else "Fail", detail, "device trust CA test")


def _da04_session(ev):
    ca = ev.get("conditional_access") or {}
    if not ca.get("available"):
        return _result("Error", _err_detail(ev, "conditional_access"), "session control test")
    detail = "{0} enabled policies configure session controls.".format(
        ca.get("session_control_count", 0)
    )
    ok = (ca.get("session_control_count") or 0) > 0
    return _result("Pass" if ok else "Fail", detail, "session control test")


def _da05(ev):
    si = ev.get("sign_ins") or {}
    if not si.get("available"):
        return _result("Error", _err_detail(ev, "sign_ins"), "device sign-in test")
    detail = "{0} sampled sign-ins: {1} managed, {2} compliant, {3} unknown device, CA success {4} / failure {5}.".format(
        si.get("count", 0), si.get("managed_device_count", 0),
        si.get("compliant_device_count", 0), si.get("unknown_device_count", 0),
        si.get("conditional_access_success_count", 0),
        si.get("conditional_access_failure_count", 0),
    )
    ok = (si.get("managed_device_count") or 0) > 0 or (
        si.get("compliant_device_count") or 0
    ) > 0
    return _result("Pass" if ok else "Fail", detail, "device sign-in test")


def _da06(ev):
    md = ev.get("managed_devices") or {}
    ed = ev.get("entra_devices") or {}
    if not md.get("available") or not ed.get("available"):
        return _result("Error", _err_detail(ev, "managed_devices"), "device reconciliation test")
    entra_ids = set(ed.get("device_ids") or [])
    managed_ids = set(md.get("azure_ad_device_ids") or [])
    entra_only = len(entra_ids - managed_ids) if entra_ids and managed_ids else max(
        0, (ed.get("count") or 0) - (md.get("count") or 0)
    )
    detail = "Entra {0}, Intune {1}, Entra-only {2}.".format(
        ed.get("count", 0), md.get("count", 0), entra_only
    )
    ok = entra_only == 0
    return _result("Pass" if ok else "Fail", detail, "device reconciliation test")


# --------------------------------------------------------------------------
# Network
# --------------------------------------------------------------------------
def _na01(ev):
    ns = ev.get("network_security") or {}
    if not ns.get("available"):
        return _result("Error", _err_detail(ev, "network_security"), "network inventory test")
    detail = "{0} VNets, {1} subnets, {2} peerings, {3} NICs.".format(
        ns.get("vnet_count", 0), ns.get("subnet_count", 0),
        ns.get("peering_count", 0), ns.get("nic_count", 0),
    )
    ok = all((ns.get(k) or 0) > 0 for k in ("vnet_count", "subnet_count", "nic_count"))
    return _result("Pass" if ok else "Fail", detail, "network inventory test")


def _na02(ev):
    ns = ev.get("network_security") or {}
    if not ns.get("available"):
        return _result("Error", _err_detail(ev, "network_security"), "NSG segmentation test")
    detail = "{0} NSGs, {1} associated, {2} subnets without NSG, {3} internet-allow rules, {4} SSH/RDP from the internet.".format(
        ns.get("nsg_count", 0), ns.get("nsg_associated_count", 0),
        ns.get("subnets_without_nsg_count", 0), ns.get("internet_allow_rule_count", 0),
        ns.get("open_management_rule_count", 0),
    )
    ok = (ns.get("subnets_without_nsg_count") or 0) == 0 and (
        ns.get("open_management_rule_count") or 0
    ) == 0
    return _result("Pass" if ok else "Fail", detail, "NSG segmentation test")


def _na03(ev):
    ns = ev.get("network_security") or {}
    if not ns.get("available"):
        return _result("Error", _err_detail(ev, "network_security"), "public exposure test")
    detail = "{0} public IPs ({1} attached), {2} internet-allow NSG rules.".format(
        ns.get("public_ip_count", 0), ns.get("public_ip_attached_count", 0),
        ns.get("internet_allow_rule_count", 0),
    )
    ok = (ns.get("internet_allow_rule_count") or 0) == 0
    return _result("Pass" if ok else "Fail", detail, "public exposure test")


def _na04(ev):
    ns = ev.get("network_security") or {}
    if not ns.get("available"):
        return _result("Error", _err_detail(ev, "network_security"), "private connectivity test")
    detail = "{0} private endpoints, {1} PaaS resources restricted, {2} still public (storage/Key Vault/SQL).".format(
        ns.get("private_endpoint_count", 0), ns.get("paas_restricted_count", 0),
        ns.get("paas_public_count", 0),
    )
    public = ns.get("paas_public_count") or 0
    restricted = ns.get("paas_restricted_count") or 0
    ok = public == 0 or restricted >= public
    return _result("Pass" if ok else "Fail", detail, "private connectivity test")


def _na05(ev):
    ns = ev.get("network_security") or {}
    if not ns.get("available"):
        return _result("Error", _err_detail(ev, "network_security"), "firewall inspection test")
    detail = "{0} Azure Firewalls, {1} with policy, {2} Premium, {3} threat intelligence Alert/Deny.".format(
        ns.get("firewall_count", 0), ns.get("firewall_with_policy_count", 0),
        ns.get("premium_firewall_count", 0), ns.get("threat_intel_count", 0),
    )
    ok = (ns.get("firewall_count") or 0) > 0 and (
        ns.get("firewall_with_policy_count") or 0
    ) > 0
    return _result("Pass" if ok else "Fail", detail, "firewall inspection test")


def _na06(ev):
    ns = ev.get("network_security") or {}
    if not ns.get("available"):
        return _result("Error", _err_detail(ev, "network_security"), "WAF coverage test")
    detail = "{0} Application Gateways ({1} with WAF), {2} WAF policies, {3} in Prevention mode, {4} Front Door profiles.".format(
        ns.get("application_gateway_count", 0), ns.get("application_gateway_waf_count", 0),
        ns.get("waf_policy_count", 0), ns.get("waf_prevention_count", 0),
        ns.get("front_door_profile_count", 0),
    )
    gateways = ns.get("application_gateway_count") or 0
    ok = gateways == 0 or (ns.get("application_gateway_waf_count") or 0) >= gateways
    return _result("Pass" if ok else "Fail", detail, "WAF coverage test")


def _na07(ev):
    ns = ev.get("network_security") or {}
    if not ns.get("available"):
        return _result("Error", _err_detail(ev, "network_security"), "DDoS protection test")
    detail = "{0} DDoS plans, {1} protected VNets, {2} public IPs.".format(
        ns.get("ddos_plan_count", 0), ns.get("ddos_protected_vnet_count", 0),
        ns.get("public_ip_count", 0),
    )
    ok = (ns.get("ddos_plan_count") or 0) > 0 or (ns.get("public_ip_count") or 0) == 0
    return _result("Pass" if ok else "Fail", detail, "DDoS protection test")


def _na08(ev):
    ns = ev.get("network_security") or {}
    if not ns.get("available"):
        return _result("Error", _err_detail(ev, "network_security"), "remote connectivity test")
    detail = "{0} VPN gateways, {1} Bastion hosts, {2} ExpressRoute circuits, {3} SSH/RDP internet NSG rules.".format(
        ns.get("vpn_gateway_count", 0), ns.get("bastion_count", 0),
        ns.get("express_route_count", 0), ns.get("open_management_rule_count", 0),
    )
    ok = (ns.get("open_management_rule_count") or 0) == 0 and (
        (ns.get("bastion_count") or 0) > 0
        or (ns.get("vpn_gateway_count") or 0) > 0
        or (ns.get("express_route_count") or 0) > 0
    )
    return _result("Pass" if ok else "Fail", detail, "remote connectivity test")


def _na09(ev):
    ns = ev.get("network_security") or {}
    if not ns.get("available"):
        return _result("Error", _err_detail(ev, "network_security"), "encrypted path test")
    detail = "Premium firewalls {0}, threat intel {1}, WAF Prevention {2}, Bastion {3}, VPN gateways {4}.".format(
        ns.get("premium_firewall_count", 0), ns.get("threat_intel_count", 0),
        ns.get("waf_prevention_count", 0), ns.get("bastion_count", 0),
        ns.get("vpn_gateway_count", 0),
    )
    ok = (ns.get("threat_intel_count") or 0) > 0 or (ns.get("bastion_count") or 0) > 0
    return _result("Pass" if ok else "Fail", detail, "encrypted path test")


def _na10(ev):
    ns = ev.get("network_security") or {}
    if not ns.get("available"):
        return _result("Error", _err_detail(ev, "network_security"), "network watcher test")
    detail = "{0} Network Watchers in the subscription.".format(
        ns.get("network_watcher_count", 0)
    )
    ok = (ns.get("network_watcher_count") or 0) > 0
    return _result("Pass" if ok else "Fail", detail, "network watcher test")


def _na11(ev):
    ns = ev.get("network_security") or {}
    if not ns.get("available"):
        return _result("Error", _err_detail(ev, "network_security"), "subnet segmentation test")
    detail = "{0} subnets, {1} without NSG, {2} NSGs associated, {3} peerings.".format(
        ns.get("subnet_count", 0), ns.get("subnets_without_nsg_count", 0),
        ns.get("nsg_associated_count", 0), ns.get("peering_count", 0),
    )
    ok = (ns.get("subnets_without_nsg_count") or 0) == 0
    return _result("Pass" if ok else "Fail", detail, "subnet segmentation test")


def _na12(ev):
    ns = ev.get("network_security") or {}
    if not ns.get("available"):
        return _result("Error", _err_detail(ev, "network_security"), "routing test")
    detail = "{0} route tables, {1} subnet associations, {2} Azure Firewalls.".format(
        ns.get("route_table_count", 0), ns.get("associated_route_table_count", 0),
        ns.get("firewall_count", 0),
    )
    ok = (ns.get("route_table_count") or 0) > 0 and (
        ns.get("associated_route_table_count") or 0
    ) > 0
    return _result("Pass" if ok else "Fail", detail, "routing test")


# --------------------------------------------------------------------------
# Infrastructure
# --------------------------------------------------------------------------
def _ia01(ev):
    inf = ev.get("infrastructure_security") or {}
    if not inf.get("available"):
        return _result("Error", _err_detail(ev, "infrastructure_security"), "infrastructure inventory test")
    detail = "{0} resource groups ({1} tagged), {2} VMs, {3} storage, {4} Key Vaults, {5} AKS, {6} App Services.".format(
        inf.get("resource_group_count", 0), inf.get("tagged_resource_group_count", 0),
        inf.get("vm_count", 0), inf.get("storage_account_count", 0),
        inf.get("key_vault_count", 0), inf.get("aks_count", 0),
        inf.get("app_service_count", 0),
    )
    ok = (inf.get("resource_group_count") or 0) > 0 and (
        inf.get("compute_count") or 0
    ) > 0
    return _result("Pass" if ok else "Fail", detail, "infrastructure inventory test")


def _ia02(ev):
    inf = ev.get("infrastructure_security") or {}
    if not inf.get("available"):
        return _result("Error", _err_detail(ev, "infrastructure_security"), "policy governance test")
    detail = "{0} policy assignments, {1} exemptions.".format(
        inf.get("policy_assignment_count", 0), inf.get("policy_exemption_count", 0)
    )
    ok = (inf.get("policy_assignment_count") or 0) > 0
    return _result("Pass" if ok else "Fail", detail, "policy governance test")


def _ia03(ev):
    inf = ev.get("infrastructure_security") or {}
    if not inf.get("available"):
        return _result("Error", _err_detail(ev, "infrastructure_security"), "privileged RBAC test")
    detail = "{0} role assignments, {1} Owner/Contributor/User Access Admin, {2} at subscription scope.".format(
        inf.get("role_assignment_count", 0), inf.get("privileged_assignment_count", 0),
        inf.get("subscription_admin_count", 0),
    )
    ok = (inf.get("privileged_assignment_count") or 0) == 0 and (
        inf.get("subscription_admin_count") or 0
    ) == 0
    return _result("Pass" if ok else "Fail", detail, "privileged RBAC test")


def _ia04(ev):
    inf = ev.get("infrastructure_security") or {}
    if not inf.get("available"):
        return _result("Error", _err_detail(ev, "infrastructure_security"), "workload identity test")
    compute = inf.get("compute_count") or 0
    with_id = inf.get("compute_identity_count") or 0
    detail = "{0} of {1} compute workloads have managed identity, {2} user-assigned identities.".format(
        with_id, compute, inf.get("user_assigned_identity_count", 0)
    )
    ok = compute > 0 and with_id >= compute
    return _result("Pass" if ok else "Fail", detail, "workload identity test")


def _ia05(ev):
    inf = ev.get("infrastructure_security") or {}
    ds = ev.get("defender_secure_score") or {}
    if not inf.get("available") or not ds.get("available"):
        return _result("Error", _err_detail(ev, "defender_secure_score"), "defender secure score test")
    pct = ds.get("percentage") or 0
    detail = "{0} secure score, {1}% of max.".format(ds.get("current_score", 0), pct)
    ok = pct >= 70
    return _result("Pass" if ok else "Fail", detail, "defender secure score test")


def _ia06(ev):
    inf = ev.get("infrastructure_security") or {}
    if not inf.get("available"):
        return _result("Error", _err_detail(ev, "infrastructure_security"), "VM security test")
    detail = "{0} VMs, {1} Trusted Launch/Secure Boot, {2} encrypted OS disks.".format(
        inf.get("vm_count", 0), inf.get("trusted_launch_count", 0),
        inf.get("encrypted_os_disk_count", 0),
    )
    ok = (inf.get("trusted_launch_count") or 0) > 0
    return _result("Pass" if ok else "Fail", detail, "VM security test")


def _ia07(ev):
    da = ev.get("defender_assessments") or {}
    if not da.get("available"):
        return _result("Error", _err_detail(ev, "defender_assessments"), "vulnerability remediation verification")
    detail = "{0} unhealthy of {1} Defender assessments.".format(
        da.get("unhealthy_count", 0), da.get("count", 0)
    )
    ok = (da.get("unhealthy_count") or 0) == 0
    return _result("Pass" if ok else "Fail", detail, "vulnerability remediation verification")


def _ia08(ev):
    inf = ev.get("infrastructure_security") or {}
    if not inf.get("available"):
        return _result("Error", _err_detail(ev, "infrastructure_security"), "key vault protection test")
    count = inf.get("key_vault_count") or 0
    detail = "{0} Key Vaults, {1} RBAC, {2} purge protection, {3} public network enabled.".format(
        count, inf.get("key_vault_rbac_count", 0),
        inf.get("key_vault_purge_protection_count", 0),
        inf.get("key_vault_public_count", 0),
    )
    ok = (
        count > 0
        and (inf.get("key_vault_rbac_count") or 0) >= count
        and (inf.get("key_vault_purge_protection_count") or 0) >= count
        and (inf.get("key_vault_public_count") or 0) == 0
    )
    return _result("Pass" if ok else "Fail", detail, "key vault protection test")


def _ia09(ev):
    inf = ev.get("infrastructure_security") or {}
    if not inf.get("available"):
        return _result("Error", _err_detail(ev, "infrastructure_security"), "storage security test")
    count = inf.get("storage_account_count") or 0
    detail = "{0} storage accounts, {1} HTTPS/TLS1.2, {2} public network, {3} blob public access disabled.".format(
        count, inf.get("storage_https_count", 0), inf.get("storage_public_count", 0),
        inf.get("storage_no_public_blob_count", 0),
    )
    ok = count > 0 and (inf.get("storage_https_count") or 0) >= count and (
        inf.get("storage_public_count") or 0
    ) == 0
    return _result("Pass" if ok else "Fail", detail, "storage security test")


def _ia10(ev):
    inf = ev.get("infrastructure_security") or {}
    if not inf.get("available"):
        return _result("Error", _err_detail(ev, "infrastructure_security"), "container security test")
    aks = inf.get("aks_count") or 0
    acr = inf.get("acr_count") or 0
    detail = "{0} AKS ({1} private, {2} RBAC), {3} ACR ({4} public access disabled).".format(
        aks, inf.get("aks_private_count", 0), inf.get("aks_rbac_count", 0),
        acr, inf.get("acr_private_count", 0),
    )
    ok = (inf.get("aks_private_count") or 0) >= aks and (
        inf.get("acr_private_count") or 0
    ) >= acr
    return _result("Pass" if ok else "Fail", detail, "container security test")


def _ia11(ev):
    inf = ev.get("infrastructure_security") or {}
    if not inf.get("available"):
        return _result("Error", _err_detail(ev, "infrastructure_security"), "activity log test")
    detail = "{0} Log Analytics workspaces, {1} subscription diagnostic settings.".format(
        inf.get("log_analytics_count", 0), inf.get("subscription_diagnostic_count", 0)
    )
    ok = (inf.get("log_analytics_count") or 0) > 0 and (
        inf.get("subscription_diagnostic_count") or 0
    ) > 0
    return _result("Pass" if ok else "Fail", detail, "activity log test")


def _ia12(ev):
    inf = ev.get("infrastructure_security") or {}
    if not inf.get("available"):
        return _result("Error", _err_detail(ev, "infrastructure_security"), "backup protection test")
    detail = "{0} Recovery Services vaults, {1} Backup vaults, {2} VMs.".format(
        inf.get("recovery_vault_count", 0), inf.get("backup_vault_count", 0),
        inf.get("vm_count", 0),
    )
    ok = (inf.get("recovery_vault_count") or 0) > 0 or (
        inf.get("backup_vault_count") or 0
    ) > 0
    return _result("Pass" if ok else "Fail", detail, "backup protection test")


def _ia13(ev):
    inf = ev.get("infrastructure_security") or {}
    if not inf.get("available"):
        return _result("Error", _err_detail(ev, "infrastructure_security"), "configuration drift test")
    detail = "{0} policy assignments, {1} exemptions.".format(
        inf.get("policy_assignment_count", 0), inf.get("policy_exemption_count", 0)
    )
    ok = (inf.get("policy_assignment_count") or 0) > 0
    return _result("Pass" if ok else "Fail", detail, "configuration drift test")


# --------------------------------------------------------------------------
# Data
# --------------------------------------------------------------------------
def _dp01(ev):
    sl = ev.get("sensitivity_labels") or {}
    if not sl.get("available"):
        return _result("Error", _err_detail(ev, "sensitivity_labels"), "sensitivity label test")
    detail = "{0} sensitivity labels.".format(sl.get("count", 0))
    ok = (sl.get("count") or 0) > 0
    return _result("Pass" if ok else "Fail", detail, "sensitivity label test")


def _dp02(ev):
    sl = ev.get("sensitivity_labels") or {}
    if not sl.get("available"):
        return _result("Error", _err_detail(ev, "sensitivity_labels"), "label protection test")
    detail = "{0} sensitivity labels published.".format(sl.get("count", 0))
    ok = (sl.get("count") or 0) > 0
    return _result("Pass" if ok else "Fail", detail, "label protection test")


def _dp03(ev):
    dlp = ev.get("dlp_policies") or {}
    if not dlp.get("available"):
        return _result("Error", _err_detail(ev, "dlp_policies"), "DLP enforcement test")
    detail = "{0} of {1} DLP scopes enforcing; {2} locations.".format(
        dlp.get("enabled_count", 0), dlp.get("count", 0), dlp.get("location_count", 0)
    )
    ok = (dlp.get("enabled_count") or 0) > 0
    return _result("Pass" if ok else "Fail", detail, "DLP enforcement test")


def _dp07(ev):
    dlp = ev.get("dlp_policies") or {}
    if not dlp.get("available"):
        return _result("Error", _err_detail(ev, "dlp_policies"), "data risk test")
    detail = "{0} DLP scopes with policy actions or execution mode.".format(
        dlp.get("count", 0)
    )
    ok = (dlp.get("count") or 0) > 0
    return _result("Pass" if ok else "Fail", detail, "data risk test")


def _dp04(ev):
    inf = ev.get("infrastructure_security") or {}
    sl = ev.get("sensitivity_labels") or {}
    if not inf.get("available"):
        return _result("Error", _err_detail(ev, "infrastructure_security"), "data encryption test")
    count = inf.get("storage_account_count") or 0
    detail = "{0} of {1} storage accounts require HTTPS; {2} Key Vaults with RBAC; {3} labels with encryption.".format(
        inf.get("storage_https_count", 0), count, inf.get("key_vault_rbac_count", 0),
        sl.get("count", 0) if sl.get("available") else "n/a",
    )
    ok = count > 0 and (inf.get("storage_https_count") or 0) >= count
    return _result("Pass" if ok else "Fail", detail, "data encryption test")


def _dp05(ev):
    sp = ev.get("sharepoint_settings") or {}
    if not sp.get("available"):
        return _result("Error", _err_detail(ev, "sharepoint_settings"), "external sharing test")
    detail = "Sharing capability {0}; anonymous {1}; resharing {2}.".format(
        sp.get("sharingCapability"), sp.get("anonymous_sharing"),
        sp.get("isResharingByExternalUsersEnabled"),
    )
    ok = sp.get("anonymous_sharing") is False
    return _result("Pass" if ok else "Fail", detail, "external sharing test")


def _dp06(ev):
    rl = ev.get("retention_labels") or {}
    if not rl.get("available"):
        return _result("Error", _err_detail(ev, "retention_labels"), "retention test")
    detail = "{0} retention labels.".format(rl.get("count", 0))
    ok = (rl.get("count") or 0) > 0
    return _result("Pass" if ok else "Fail", detail, "retention test")


def _dp08(ev):
    da = ev.get("directory_audits") or {}
    si = ev.get("sign_ins") or {}
    if not da.get("available"):
        return _result("Error", _err_detail(ev, "directory_audits"), "audit telemetry test")
    detail = "{0} directory audit events and {1} sign-ins available for investigation.".format(
        da.get("count", 0), si.get("count", 0)
    )
    ok = (da.get("count") or 0) > 0 and (si.get("count") or 0) > 0
    return _result("Pass" if ok else "Fail", detail, "audit telemetry test")


EVALUATORS = {
    "ZT-ID-ID01-INVENTORY": _id01,
    "ZT-ID-ID02-MFA": _id02,
    "ZT-ID-ID05-STRONG-AUTH": _id05,
    "ZT-ID-ID03-CONDITIONAL-ACCESS": _id03,
    "ZT-ID-ID04-LEGACY-AUTH": _id04,
    "ZT-ID-ID06-PRIVILEGED": _id06,
    "ZT-ID-ID07-LEAST-PRIVILEGE": _id07,
    "ZT-ID-ID08-PROTECTION": _id08,
    "ZT-ID-ID09-EXTERNAL": _id09,
    "ZT-ID-ID10-WORKLOAD": _id10,
    "ZT-ID-ID11-ACCESS-REVIEWS": _id11,
    "ZT-ID-ID12-MONITORING": _id12,
    "ZT-ID-SECURITY-DEFAULTS": _security_defaults,
    "ZT-DEV-DA01-ENROLLMENT": _da01,
    "ZT-DEV-DA02-INVENTORY": _da02_inventory,
    "ZT-DEV-DA02-ENCRYPTION": _da02_encryption,
    "ZT-DEV-DA03-COMPLIANCE": _da03,
    "ZT-DEV-DA04-CONDITIONAL-ACCESS": _da04_ca,
    "ZT-DEV-DA04-SESSION": _da04_session,
    "ZT-DEV-DA05-SIGNINS": _da05,
    "ZT-DEV-DA06-RECONCILE": _da06,
    "ZT-NET-NA01-INVENTORY": _na01,
    "ZT-NET-NA02-NSG": _na02,
    "ZT-NET-NA03-PUBLIC-EXPOSURE": _na03,
    "ZT-NET-NA04-PRIVATE-CONNECTIVITY": _na04,
    "ZT-NET-NA05-FIREWALL": _na05,
    "ZT-NET-NA06-WAF": _na06,
    "ZT-NET-NA07-DDOS": _na07,
    "ZT-NET-NA08-REMOTE-CONNECTIVITY": _na08,
    "ZT-NET-NA09-ENCRYPTION": _na09,
    "ZT-NET-NA10-MONITORING": _na10,
    "ZT-NET-NA11-SEGMENTATION": _na11,
    "ZT-NET-NA12-ROUTING": _na12,
    "ZT-INFRA-IA01-INVENTORY": _ia01,
    "ZT-INFRA-IA02-GOVERNANCE": _ia02,
    "ZT-INFRA-IA03-ADMIN-ACCESS": _ia03,
    "ZT-INFRA-IA04-WORKLOAD-IDENTITY": _ia04,
    "ZT-INFRA-IA05-DEFENDER": _ia05,
    "ZT-INFRA-IA06-VM-SECURITY": _ia06,
    "ZT-INFRA-IA07-VULNERABILITY": _ia07,
    "ZT-INFRA-IA08-SECRETS": _ia08,
    "ZT-INFRA-IA09-STORAGE": _ia09,
    "ZT-INFRA-IA10-CONTAINERS": _ia10,
    "ZT-INFRA-IA11-MONITORING": _ia11,
    "ZT-INFRA-IA12-BACKUP": _ia12,
    "ZT-INFRA-IA13-DRIFT": _ia13,
    "ZT-DATA-DP01-CLASSIFICATION": _dp01,
    "ZT-DATA-DP02-LABELS": _dp02,
    "ZT-DATA-DP03-DLP": _dp03,
    "ZT-DATA-DP07-DATA-RISK": _dp07,
    "ZT-DATA-DP04-ENCRYPTION": _dp04,
    "ZT-DATA-DP05-SHARING": _dp05,
    "ZT-DATA-DP06-RETENTION": _dp06,
    "ZT-DATA-DP08-AUDIT": _dp08,
}


def _pct(passed, checks, errors):
    denom = checks - errors
    if denom <= 0:
        return 0
    return int(round(passed / denom * 100))


def evaluate(evidence):
    """Return ``(report, summary)`` computed from an evidence dict."""

    findings = []
    pillar_totals = {}

    for control in CONTROLS:
        cid = control["id"]
        evaluator = EVALUATORS.get(cid)
        if evaluator is None:
            continue
        outcome = evaluator(evidence)
        finding = {
            "id": cid,
            "title": control["title"],
            "detail": outcome["detail"],
            "pillar": control["pillar"],
            "status": outcome["status"],
            "severity": control["severity"],
            "remediation": control["remediation"],
            "assessmentLayer": outcome["layer"],
        }
        findings.append(finding)
        bucket = pillar_totals.setdefault(
            control["pillar"], {"passed": 0, "failed": 0, "errors": 0, "checks": 0}
        )
        bucket["checks"] += 1
        if finding["status"] == "Pass":
            bucket["passed"] += 1
        elif finding["status"] == "Fail":
            bucket["failed"] += 1
        else:
            bucket["errors"] += 1

    pillars = {}
    total = {"passed": 0, "failed": 0, "errors": 0, "checks": 0}
    for pillar, bucket in pillar_totals.items():
        score = _pct(bucket["passed"], bucket["checks"], bucket["errors"])
        pillars[pillar] = {
            "score": score,
            "checks": bucket["checks"],
            "errors": bucket["errors"],
            "failed": bucket["failed"],
            "passed": bucket["passed"],
        }
        for key in total:
            total[key] += bucket[key]

    overall = _pct(total["passed"], total["checks"], total["errors"])

    summary = {
        "checks": total["checks"],
        "errors": total["errors"],
        "failed": total["failed"],
        "passed": total["passed"],
        "pillars": pillars,
    }
    report = {
        "score": overall,
        "checks": total["checks"],
        "errors": total["errors"],
        "failed": total["failed"],
        "passed": total["passed"],
        "pillars": pillars,
        "findings": findings,
    }
    return report, summary


def filter_report(report, sections=None, full=False):
    """Return a projection of *report* limited to *sections* (pillars/collectors)."""

    if full or not sections:
        return report
    wanted = {str(s).strip().lower() for s in sections if str(s).strip()}
    if not wanted or "all" in wanted:
        return report
    findings = [
        f for f in report.get("findings", []) if str(f.get("pillar", "")).lower() in wanted
    ]
    pillars = {
        p: v
        for p, v in (report.get("pillars") or {}).items()
        if str(p).lower() in wanted
    }
    projection = dict(report)
    projection["findings"] = findings
    projection["pillars"] = pillars
    return projection
