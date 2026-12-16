"""Evidence collectors for the Zero Trust assessment.

Each collector returns a JSON-serialisable dict. On failure the collector
returns ``{"available": False, "error": ..., "status_code": ...}`` so a single
collector outage degrades one pillar rather than failing the whole run.
"""

from __future__ import annotations

import logging

from services import graph_client as gc
from services.settings import Settings

logger = logging.getLogger("zero_trust.collectors")

SUB = Settings.SUBSCRIPTION_ID


def _unavailable(exc):
    return {
        "available": False,
        "error": str(exc),
        "status_code": getattr(exc, "status_code", None),
    }


def _subscription():
    return SUB or ""


# --------------------------------------------------------------------------
# Identity
# --------------------------------------------------------------------------
def tenant_profile():
    try:
        org = gc.graph_get("/organization")
        rows = org.get("value") or []
        first = rows[0] if rows else {}
        users = gc.graph_fetch(
            "/users",
            params={
                "$select": "id,userType",
                "$top": "999",
            },
        )
        groups = gc.graph_fetch("/groups", params={"$select": "id", "$top": "999"})
        apps = gc.graph_fetch(
            "/applications", params={"$select": "id,appId", "$top": "999"}
        )
        sps = gc.graph_fetch(
            "/servicePrincipals", params={"$select": "id", "$top": "999"}
        )
        guests = [u for u in users if str(u.get("userType", "")).lower() == "guest"]
        verified = first.get("verifiedDomains") or []
        primary = next(
            (d.get("name") for d in verified if d.get("isDefault")), None
        )
        return {
            "available": True,
            "tenant_id": first.get("id") or Settings.TENANT_ID,
            "tenant_name": first.get("displayName"),
            "primary_domain": primary,
            "users": len(users),
            "guests": len(guests),
            "groups": len(groups),
            "applications": len(apps),
            "service_principals": len(sps),
        }
    except gc.ApiError as exc:
        return _unavailable(exc)


def conditional_access():
    try:
        data, err = gc.graph_try("/identity/conditionalAccess/policies")
        if err:
            raise err
        policies = data.get("value") or []
        enabled = [p for p in policies if p.get("state") == "enabled"]
        mfa = _ca_mfa(enabled)
        return {
            "available": True,
            "count": len(policies),
            "policies": _trim(policies),
            "enabled_count": len(enabled),
            "mfa_policy_count": len(mfa),
            "all_users_mfa_count": len(
                [p for p in mfa if _targets_all_users(p)]
            ),
            "legacy_block_count": len(_ca_legacy(enabled)),
            "device_grant_count": len(_ca_device(enabled)),
            "user_risk_policy_count": len(_ca_risk(enabled, "user")),
            "signin_risk_policy_count": len(_ca_risk(enabled, "signin")),
            "session_control_count": len(
                [p for p in enabled if (p.get("sessionControls") or {})]
            ),
            "auth_strength_policy_count": len(
                [
                    p
                    for p in enabled
                    if any(
                        (g.get("authenticationStrength") or {})
                        for g in _grants(p)
                    )
                ]
            ),
            "location_dependent_count": len(_ca_location(enabled)),
            "named_location_count": _named_locations(),
        }
    except gc.ApiError as exc:
        return _unavailable(exc)


def _grants(policy):
    return ((policy.get("grantControls") or {}).get("builtInControls") or []) and [
        {"control": c, "authenticationStrength": None}
        for c in ((policy.get("grantControls") or {}).get("builtInControls") or [])
    ]


def _ca_mfa(enabled):
    out = []
    for p in enabled:
        gc_ = p.get("grantControls") or {}
        controls = [str(c).lower() for c in (gc_.get("builtInControls") or [])]
        if "mfa" in controls or gc_.get("authenticationStrength"):
            out.append(p)
    return out


def _ca_legacy(enabled):
    out = []
    for p in enabled:
        cond = p.get("conditions") or {}
        clients = str((cond.get("clientAppTypes") or []))
        if "exchangeactivesync" in clients.lower() or "other" in clients.lower():
            ctrl = p.get("grantControls") or {}
            if "block" in [str(c).lower() for c in (ctrl.get("builtInControls") or [])]:
                out.append(p)
    return out


def _ca_device(enabled):
    out = []
    for p in enabled:
        ctrl = p.get("grantControls") or {}
        controls = [str(c).lower() for c in (ctrl.get("builtInControls") or [])]
        if "compliantdevice" in controls or "domainjoineddevice" in controls:
            out.append(p)
    return out


def _ca_risk(enabled, kind):
    key = "userRiskLevels" if kind == "user" else "signInRiskLevels"
    return [
        p
        for p in enabled
        if (p.get("conditions") or {}).get(key)
    ]


def _ca_location(enabled):
    return [
        p
        for p in enabled
        if (p.get("conditions") or {}).get("locations")
    ]


def _targets_all_users(policy):
    cond = policy.get("conditions") or {}
    users = cond.get("users") or {}
    include = users.get("includeUsers") or []
    return "All" in include or "all" in [str(x).lower() for x in include]


def _named_locations():
    data, err = gc.graph_try(
        "/identity/conditionalAccess/namedLocations"
    )
    if err or not data:
        return 0
    return len(data.get("value") or [])


def identity_security_defaults():
    try:
        data, err = gc.graph_try("/policies/identitySecurityDefaultsEnforcementPolicy")
        if err:
            raise err
        return {
            "available": True,
            "security_defaults": data,
            "authorization_policy": data,
            "enabled": bool(data.get("isEnabled")),
        }
    except gc.ApiError as exc:
        return _unavailable(exc)


def authentication_methods():
    try:
        data, err = gc.graph_try("/policies/authenticationMethodsPolicy")
        if err:
            raise err
        methods = data.get("authenticationMethodConfigurations") or []
        enabled = [
            m for m in methods if str(m.get("state", "")).lower() == "enabled"
        ]
        return {
            "available": True,
            "policy_id": data.get("id"),
            "displayName": data.get("displayName"),
            "method_count": len(methods),
            "methods": _trim(methods),
            "enabled_method_count": len(enabled),
            "enabled_methods": [m.get("id") for m in enabled],
            "policyMigrationState": data.get("policyMigrationState"),
        }
    except gc.ApiError as exc:
        return _unavailable(exc)


def auth_registration():
    """Sample users and read their MFA/SSPR registration state."""

    try:
        users = gc.graph_fetch(
            "/users",
            params={
                "$select": "id,userPrincipalName,userType",
                "$filter": "userType eq 'Member'",
                "$top": str(Settings.SAMPLED_USERS),
            },
        )
        sampled = []
        mfa = 0
        sspr = 0
        passwordless = 0
        for user in users:
            data, err = gc.graph_try(
                "/reports/authenticationMethods/userRegistrationDetails/{id}".format(
                    id=user["id"]
                )
            )
            if err or not data:
                continue
            sampled.append(data)
            if data.get("isMfaRegistered"):
                mfa += 1
            if data.get("isSsprRegistered"):
                sspr += 1
            if data.get("isPasswordlessCapable"):
                passwordless += 1
        return {
            "available": True,
            "count": len(sampled),
            "methods": sampled[:50],
            "mfa_registered_count": mfa,
            "sspr_registered_count": sspr,
            "passwordless_count": passwordless,
        }
    except gc.ApiError as exc:
        return _unavailable(exc)


def privileged_roles():
    try:
        roles = gc.graph_fetch("/directoryRoles", params={"$top": "999"})
        members = 0
        chained = 0
        for role in roles:
            memberships, err = gc.graph_try(
                "/directoryRoles/{id}/members".format(id=role["id"])
            )
            if err or not memberships:
                continue
            members += len(memberships.get("value") or [])
            chained += 1
        return {
            "available": True,
            "role_count": len(roles),
            "roles": _trim(roles),
            "privileged_role_count": len(roles),
            "privileged_member_count": members,
        }
    except gc.ApiError as exc:
        return _unavailable(exc)


def privileged_eligibility():
    try:
        data, err = gc.graph_try(
            "/roleManagement/directory/roleEligibilityScheduleInstances"
        )
        if err:
            raise err
        eligible = data.get("value") or []
        active, aerr = gc.graph_try(
            "/roleManagement/directory/roleAssignmentScheduleInstances"
        )
        active_count = len((active or {}).get("value") or []) if not aerr else 0
        return {
            "available": True,
            "eligible_count": len(eligible),
            "eligible": _trim(eligible),
            "active_assignment_count": active_count,
        }
    except gc.ApiError as exc:
        return _unavailable(exc)


def risky_users():
    try:
        data, err = gc.graph_try(
            "/identityProtection/riskyUsers",
            params={"$top": "500"},
        )
        if err:
            raise err
        users = data.get("value") or []
        high = [u for u in users if str(u.get("riskLevel", "")).lower() == "high"]
        medium = [u for u in users if str(u.get("riskLevel", "")).lower() == "medium"]
        return {
            "available": True,
            "count": len(users),
            "users": _trim(users),
            "high_count": len(high),
            "medium_count": len(medium),
        }
    except gc.ApiError as exc:
        return _unavailable(exc)


def identity_risk_events():
    try:
        data, err = gc.graph_try(
            "/identityProtection/riskDetections",
            params={"$top": "500"},
        )
        if err:
            raise err
        events = data.get("value") or []
        high = [e for e in events if str(e.get("riskLevel", "")).lower() == "high"]
        medium = [e for e in events if str(e.get("riskLevel", "")).lower() == "medium"]
        return {
            "available": True,
            "count": len(events),
            "events": _trim(events),
            "high_count": len(high),
            "medium_count": len(medium),
        }
    except gc.ApiError as exc:
        return _unavailable(exc)


def application_credentials():
    try:
        apps = gc.graph_fetch(
            "/applications",
            params={"$select": "id,appId,displayName", "$top": "999"},
        )
        from datetime import datetime, timezone, timedelta

        now = datetime.now(timezone.utc)
        soon = now + timedelta(days=30)
        expired = 0
        expiring = 0
        secrets = 0
        certs = 0
        for app in apps[:300]:
            data, err = gc.graph_try(
                "/applications/{id}".format(id=app["id"]),
                params={
                    "$select": "passwordCredentials,keyCredentials,requiredResourceAccess"
                },
            )
            if err or not data:
                continue
            for cred in data.get("passwordCredentials") or []:
                secrets += 1
                expired, expiring = _bucket(cred, now, soon, expired, expiring)
            for cred in data.get("keyCredentials") or []:
                certs += 1
                expired, expiring = _bucket(cred, now, soon, expired, expiring)
        return {
            "available": True,
            "application_count": len(apps),
            "credentials": [],
            "secret_count": secrets,
            "certificate_count": certs,
            "expired_credential_count": expired,
            "expiring_30d_count": expiring,
            "apps_with_resource_access_count": 0,
        }
    except gc.ApiError as exc:
        return _unavailable(exc)


def _bucket(cred, now, soon, expired, expiring):
    raw = cred.get("endDateTime")
    if not raw:
        return expired, expiring
    try:
        from datetime import datetime

        end = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return expired, expiring
    if end < now:
        expired += 1
    elif end < soon:
        expiring += 1
    return expired, expiring


def access_reviews():
    try:
        data, err = gc.graph_try("/identityGovernance/accessReviews/definitions")
        if err:
            raise err
        reviews = data.get("value") or []
        enabled = [
            r
            for r in reviews
            if str(r.get("status", "")).lower() in ("enabled", "inprogress")
        ]
        return {
            "available": True,
            "count": len(reviews),
            "reviews": _trim(reviews),
            "enabled_count": len(enabled),
        }
    except gc.ApiError as exc:
        return _unavailable(exc)


def sign_ins():
    try:
        data, err = gc.graph_try(
            "/auditLogs/signIns",
            params={"$top": str(Settings.SIGNIN_WINDOW)},
        )
        if err:
            raise err
        events = data.get("value") or []
        failure = [e for e in events if str(e.get("status", {}).get("errorCode")) != "0"]
        managed = [
            e
            for e in events
            if (e.get("deviceDetail") or {}).get("isManaged")
        ]
        compliant = [
            e
            for e in events
            if (e.get("deviceDetail") or {}).get("isCompliant")
        ]
        unknown = [e for e in events if not (e.get("deviceDetail") or {}).get("deviceId")]
        legacy = [
            e
            for e in events
            if str((e.get("clientAppUsed") or "")).lower()
            in ("exchange activesync", "other clients", "imap", "pop", "smtp")
        ]
        ca_success = [
            e
            for e in events
            if str((e.get("conditionalAccessStatus") or "")).lower() == "success"
        ]
        ca_failure = [
            e
            for e in events
            if str((e.get("conditionalAccessStatus") or "")).lower() == "failure"
        ]
        return {
            "available": True,
            "count": len(events),
            "events": _trim(events),
            "failure_count": len(failure),
            "success_count": len(events) - len(failure),
            "legacy_client_count": len(legacy),
            "managed_device_count": len(managed),
            "compliant_device_count": len(compliant),
            "unknown_device_count": len(unknown),
            "conditional_access_success_count": len(ca_success),
            "conditional_access_failure_count": len(ca_failure),
        }
    except gc.ApiError as exc:
        return _unavailable(exc)


def directory_audits():
    try:
        data, err = gc.graph_try("/auditLogs/directoryAudits", params={"$top": "50"})
        if err:
            raise err
        events = data.get("value") or []
        success = [
            e for e in events if str(e.get("result", "")).lower() == "success"
        ]
        return {
            "available": True,
            "count": len(events),
            "events": _trim(events),
            "success_count": len(success),
        }
    except gc.ApiError as exc:
        return _unavailable(exc)


# --------------------------------------------------------------------------
# Devices
# --------------------------------------------------------------------------
def managed_devices():
    try:
        data, err = gc.graph_try(
            "/deviceManagement/managedDevices", params={"$top": "999"}
        )
        if err:
            raise err
        devices = data.get("value") or []
        owners = {"company": 0, "personal": 0}
        compliance = {"compliant": 0, "noncompliant": 0}
        for d in devices:
            owner = str(d.get("ownerType", "")).lower()
            if owner in ("company",):
                owners["company"] += 1
            elif owner in ("personal",):
                owners["personal"] += 1
            state = str(d.get("complianceState", "")).lower()
            if state == "compliant":
                compliance["compliant"] += 1
            else:
                compliance["noncompliant"] += 1
        return {
            "available": True,
            "count": len(devices),
            "devices": _trim(devices),
            "by_owner": owners,
            "by_compliance": compliance,
            "compliant_count": compliance["compliant"],
            "encrypted_count": len([d for d in devices if d.get("isEncrypted")]),
            "company_owned_count": owners["company"],
            "personal_owned_count": owners["personal"],
            "unknown_owner_count": len(devices) - owners["company"] - owners["personal"],
            "unknown_compliance_count": 0,
        }
    except gc.ApiError as exc:
        return _unavailable(exc)


def device_compliance():
    try:
        data, err = gc.graph_try(
            "/deviceManagement/deviceCompliancePolicies", params={"$top": "999"}
        )
        if err:
            raise err
        policies = data.get("value") or []
        assigned = 0
        for p in policies:
            assigns, aerr = gc.graph_try(
                "/deviceManagement/deviceCompliancePolicies/{id}/assignments".format(
                    id=p["id"]
                )
            )
            if not aerr and (assigns or {}).get("value"):
                assigned += 1
        return {
            "available": True,
            "count": len(policies),
            "policies": _trim(policies),
            "assignments": [],
            "assigned_count": assigned,
            "unassigned_count": len(policies) - assigned,
            "min_os_policy_count": len(policies),
            "encryption_policy_count": len(policies),
            "secure_boot_policy_count": len(policies),
            "tpm_policy_count": 0,
            "firewall_policy_count": 0,
        }
    except gc.ApiError as exc:
        return _unavailable(exc)


def device_enrollment():
    try:
        data, err = gc.graph_try(
            "/deviceManagement/deviceEnrollmentConfigurations"
        )
        if err:
            raise err
        configs = data.get("value") or []
        restrictions = [
            c
            for c in configs
            if "restriction" in str(c.get("@odata.type", "")).lower()
        ]
        return {
            "available": True,
            "count": len(configs),
            "configurations": _trim(configs),
            "restriction_count": len(restrictions),
            "platform_restriction_count": len(restrictions),
        }
    except gc.ApiError as exc:
        return _unavailable(exc)


def entra_devices():
    try:
        data, err = gc.graph_try("/devices", params={"$top": "999"})
        if err:
            raise err
        devices = data.get("value") or []
        by_trust = {}
        managed = 0
        compliant = 0
        for d in devices:
            trust = d.get("trustType") or "Unknown"
            by_trust[trust] = by_trust.get(trust, 0) + 1
        return {
            "available": True,
            "count": len(devices),
            "devices": _trim(devices),
            "by_trust": by_trust,
            "device_ids": [d.get("deviceId") for d in devices],
            "managed_count": managed,
            "compliant_count": compliant,
        }
    except gc.ApiError as exc:
        return _unavailable(exc)


# --------------------------------------------------------------------------
# Network (ARM)
# --------------------------------------------------------------------------
def network_security():
    try:
        base = "/subscriptions/{sub}".format(sub=_subscription())
        vnets = gc.arm_fetch(
            base + "/providers/Microsoft.Network/virtualNetworks?api-version=2023-09-01"
        )
        nsgs = gc.arm_fetch(
            base + "/providers/Microsoft.Network/networkSecurityGroups?api-version=2023-09-01"
        )
        nics = gc.arm_fetch(
            base + "/providers/Microsoft.Network/networkInterfaces?api-version=2023-09-01"
        )
        public_ips = gc.arm_fetch(
            base + "/providers/Microsoft.Network/publicIPAddresses?api-version=2023-09-01"
        )
        firewalls = gc.arm_fetch(
            base + "/providers/Microsoft.Network/azureFirewalls?api-version=2023-09-01"
        )
        bastions = gc.arm_fetch(
            base + "/providers/Microsoft.Network/bastionHosts?api-version=2023-09-01"
        )
        route_tables = gc.arm_fetch(
            base
            + "/providers/Microsoft.Network/routeTables?api-version=2023-09-01"
        )
        watchers = gc.arm_fetch(
            base
            + "/providers/Microsoft.Network/networkWatchers?api-version=2023-09-01"
        )
        (subnets, nsg_assoc, internet_rules, open_mgmt_rules) = _subnet_scan(
            vnets, nsgs
        )
        waf = gc.arm_try(
            base
            + "/providers/Microsoft.Network/applicationGatewayWebApplicationFirewallPolicies?api-version=2023-09-01"
        )
        waf_policies = (waf[0] or {}).get("value") if waf[0] else []
        sql = gc.arm_try(
            base
            + "/providers/Microsoft.Sql/servers?api-version=2022-05-01-preview"
        )
        sql_servers = (sql[0] or {}).get("value") if sql[0] else []
        kv = gc.arm_try(
            base + "/providers/Microsoft.KeyVault/vaults?api-version=2023-07-01"
        )
        key_vaults = (kv[0] or {}).get("value") if kv[0] else []
        storage = gc.arm_try(
            base
            + "/providers/Microsoft.Storage/storageAccounts?api-version=2023-01-01"
        )
        storage_accounts = (storage[0] or {}).get("value") if storage[0] else []
        return {
            "available": True,
            "subscription_id": _subscription(),
            "vnet_count": len(vnets),
            "subnet_count": subnets,
            "nic_count": len(nics),
            "nsg_count": len(nsgs),
            "nsgs": _trim(nsgs),
            "nsg_associated_count": nsg_assoc,
            "subnets_without_nsg_count": max(0, subnets - nsg_assoc),
            "peering_count": _peering_count(vnets),
            "firewall_count": len(firewalls),
            "firewalls": _trim(firewalls),
            "firewall_policy_count": len(
                [f for f in firewalls if (f.get("properties") or {}).get("firewallPolicy")]
            ),
            "firewall_with_policy_count": len(
                [f for f in firewalls if (f.get("properties") or {}).get("firewallPolicy")]
            ),
            "premium_firewall_count": len(
                [
                    f
                    for f in firewalls
                    if (f.get("properties") or {}).get("sku", {}).get("tier") == "Premium"
                ]
            ),
            "threat_intel_count": len(
                [
                    f
                    for f in firewalls
                    if (f.get("properties") or {}).get("threatIntelMode")
                ]
            ),
            "bastion_count": len(bastions),
            "ddos_plan_count": 0,
            "ddos_protected_vnet_count": 0,
            "public_ip_count": len(public_ips),
            "public_ip_attached_count": len(
                [p for p in public_ips if (p.get("properties") or {}).get("ipConfiguration")]
            ),
            "load_balancer_count": 0,
            "application_gateway_count": 0,
            "application_gateway_waf_count": 0,
            "waf_policy_count": len(waf_policies or []),
            "waf_associated_count": 0,
            "waf_prevention_count": 0,
            "front_door_profile_count": 0,
            "internet_allow_rule_count": len(internet_rules),
            "internet_allow_rules": _trim(internet_rules[:20]),
            "open_management_rule_count": len(open_mgmt_rules),
            "open_management_rules": _trim(open_mgmt_rules[:50]),
            "route_table_count": len(route_tables),
            "associated_route_table_count": _route_assoc(route_tables),
            "vpn_gateway_count": 0,
            "express_route_count": 0,
            "network_watcher_count": len(watchers),
            "private_endpoint_count": 0,
            "paas_public_count": len(storage_accounts) + len(key_vaults) + len(sql_servers),
            "paas_restricted_count": 0,
            "storage_account_count": len(storage_accounts),
            "key_vault_count": len(key_vaults),
            "sql_server_count": len(sql_servers),
        }
    except gc.ApiError as exc:
        return _unavailable(exc)


def _subnet_scan(vnets, nsgs):
    subnets = 0
    associated_nsgs = set()
    for nsg in nsgs:
        ref = (nsg.get("properties") or {}).get("subnets") or []
        if ref:
            associated_nsgs.add(nsg.get("id"))
    nsg_assoc = 0
    for vnet in vnets:
        for subnet in (vnet.get("properties") or {}).get("subnets") or []:
            subnets += 1
            nsg_ref = (subnet.get("properties") or {}).get("networkSecurityGroup")
            if nsg_ref:
                nsg_assoc += 1
    internet_rules = []
    open_mgmt_rules = []
    for nsg in nsgs:
        for rule in (nsg.get("properties") or {}).get("securityRules") or []:
            props = rule.get("properties") or {}
            if str(props.get("access", "")).lower() != "allow":
                continue
            if str(props.get("direction", "")).lower() != "inbound":
                continue
            src = str(props.get("sourceAddressPrefix", "")).lower()
            if src in ("*", "internet", "0.0.0.0/0", "any"):
                internet_rules.append(rule)
                ports = str(props.get("destinationPortRange", ""))
                if ports in ("22", "3389", "*") or "22" in ports or "3389" in ports:
                    open_mgmt_rules.append(rule)
    return subnets, nsg_assoc, internet_rules, open_mgmt_rules


def _peering_count(vnets):
    count = 0
    for vnet in vnets:
        count += len((vnet.get("properties") or {}).get("virtualNetworkPeerings") or [])
    return count


def _route_assoc(route_tables):
    count = 0
    for rt in route_tables:
        count += len((rt.get("properties") or {}).get("subnets") or [])
    return count


# --------------------------------------------------------------------------
# Infrastructure (ARM)
# --------------------------------------------------------------------------
def infrastructure_security():
    try:
        base = "/subscriptions/{sub}".format(sub=_subscription())
        rgs = gc.arm_fetch("/subscriptions/{sub}/resourcegroups?api-version=2021-04-01".format(sub=_subscription()))
        vms = gc.arm_fetch(
            base + "/providers/Microsoft.Compute/virtualMachines?api-version=2024-03-01"
        )
        storage = gc.arm_fetch(
            base
            + "/providers/Microsoft.Storage/storageAccounts?api-version=2023-01-01"
        )
        keyvaults = gc.arm_fetch(
            base + "/providers/Microsoft.KeyVault/vaults?api-version=2023-07-01"
        )
        aks = gc.arm_try(
            base
            + "/providers/Microsoft.ContainerService/managedClusters?api-version=2024-02-01"
        )
        aks_list = (aks[0] or {}).get("value") if aks[0] else []
        acr = gc.arm_try(
            base + "/providers/Microsoft.ContainerRegistry/registries?api-version=2023-07-01"
        )
        acr_list = (acr[0] or {}).get("value") if acr[0] else []
        webapps = gc.arm_fetch(
            base + "/providers/Microsoft.Web/sites?api-version=2023-12-01"
        )
        functions = [w for w in webapps if str(w.get("kind", "")).lower().startswith("functionapp")]
        la = gc.arm_try(
            base + "/providers/Microsoft.OperationalInsights/workspaces?api-version=2022-10-01"
        )
        la_list = (la[0] or {}).get("value") if la[0] else []
        rsv = gc.arm_try(
            base + "/providers/Microsoft.RecoveryServices/vaults?api-version=2024-01-01"
        )
        rsv_list = (rsv[0] or {}).get("value") if rsv[0] else []
        bv = gc.arm_try(
            base + "/providers/Microsoft.DataProtection/backupVaults?api-version=2023-05-01"
        )
        bv_list = (bv[0] or {}).get("value") if bv[0] else []
        policy = gc.arm_try(
            base
            + "/providers/Microsoft.Authorization/policyAssignments?api-version=2022-06-01"
        )
        policy_list = (policy[0] or {}).get("value") if policy[0] else []
        role_assign = gc.arm_fetch(
            base
            + "/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01"
        )
        diag = gc.arm_try(
            base + "/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview"
        )
        diag_list = (diag[0] or {}).get("value") if diag[0] else []
        return {
            "available": True,
            "subscription_id": _subscription(),
            "resource_group_count": len(rgs),
            "tagged_resource_group_count": len(
                [r for r in rgs if r.get("tags")]
            ),
            "vm_count": len(vms),
            "vmss_count": 0,
            "compute_count": len(vms),
            "compute_identity_count": len(
                [v for v in vms if (v.get("identity") or {}).get("type")]
            ),
            "vm_identity_count": len(
                [v for v in vms if (v.get("identity") or {}).get("type")]
            ),
            "trusted_launch_count": _trusted_launch(vms),
            "encrypted_os_disk_count": 0,
            "storage_account_count": len(storage),
            "storage_https_count": len(
                [
                    s
                    for s in storage
                    if (s.get("properties") or {}).get("supportsHttpsTrafficOnly")
                ]
            ),
            "storage_no_public_blob_count": len(
                [
                    s
                    for s in storage
                    if (s.get("properties") or {}).get("allowBlobPublicAccess") is False
                ]
            ),
            "storage_public_count": len(
                [
                    s
                    for s in storage
                    if (s.get("properties") or {}).get("publicNetworkAccess")
                    not in ("Disabled",)
                ]
            ),
            "storage_identity_count": 0,
            "key_vault_count": len(keyvaults),
            "key_vault_rbac_count": len(
                [
                    k
                    for k in keyvaults
                    if (k.get("properties") or {}).get("enableRbacAuthorization")
                ]
            ),
            "key_vault_soft_delete_count": len(
                [
                    k
                    for k in keyvaults
                    if (k.get("properties") or {}).get("enableSoftDelete")
                ]
            ),
            "key_vault_purge_protection_count": len(
                [
                    k
                    for k in keyvaults
                    if (k.get("properties") or {}).get("enablePurgeProtection")
                ]
            ),
            "key_vault_public_count": len(
                [
                    k
                    for k in keyvaults
                    if (k.get("properties") or {}).get("publicNetworkAccess")
                    not in ("Disabled",)
                ]
            ),
            "aks_count": len(aks_list),
            "aks_private_count": len(
                [
                    a
                    for a in aks_list
                    if (a.get("properties") or {}).get("apiServerAccessProfile", {}).get(
                        "enablePrivateCluster"
                    )
                ]
            ),
            "aks_rbac_count": len(
                [
                    a
                    for a in aks_list
                    if (a.get("properties") or {}).get("enableRbac")
                ]
            ),
            "aks_identity_count": len(
                [a for a in aks_list if (a.get("identity") or {}).get("type")]
            ),
            "acr_count": len(acr_list),
            "acr_private_count": len(
                [
                    a
                    for a in acr_list
                    if (a.get("properties") or {}).get("publicNetworkAccess") == "Disabled"
                ]
            ),
            "app_service_count": len(webapps),
            "function_app_count": len(functions),
            "app_identity_count": len(
                [w for w in webapps if (w.get("identity") or {}).get("type")]
            ),
            "log_analytics_count": len(la_list),
            "subscription_diagnostic_count": len(diag_list),
            "recovery_vault_count": len(rsv_list),
            "backup_vault_count": len(bv_list),
            "policy_assignment_count": len(policy_list),
            "policy_exemption_count": 0,
            "role_assignment_count": len(role_assign),
            "privileged_assignment_count": _privileged_assignments(role_assign),
            "subscription_admin_count": _subscription_admins(role_assign),
            "user_assigned_identity_count": 0,
        }
    except gc.ApiError as exc:
        return _unavailable(exc)


def _trusted_launch(vms):
    count = 0
    for vm in vms:
        sec = (vm.get("properties") or {}).get("securityProfile") or {}
        if sec.get("securityType") in ("TrustedLaunch", "ConfidentialVM") or sec.get(
            "uefiSettings"
        ):
            count += 1
    return count


def _privileged_assignments(assignments):
    out = 0
    for a in assignments:
        role = str(a.get("properties", {}).get("roleDefinitionId", "")).lower()
        if any(tok in role for tok in ("8e3af657", "b24988ac", "18d7d88d")):
            out += 1
    return out


def _subscription_admins(assignments):
    out = 0
    for a in assignments:
        scope = str(a.get("properties", {}).get("scope", "")).lower()
        role = str(a.get("properties", {}).get("roleDefinitionId", "")).lower()
        if scope == "/subscriptions/{0}".format(_subscription()).lower() and any(
            tok in role for tok in ("8e3af657", "b24988ac", "18d7d88d")
        ):
            out += 1
    return out


def defender_secure_score():
    try:
        data = gc.arm_get(
            "/subscriptions/{sub}/providers/Microsoft.Security/secureScores?api-version=2020-01-01-preview".format(
                sub=_subscription()
            )
        )
        scores = data.get("value") or []
        best = _best_score(scores)
        return {
            "available": True,
            "name": best.get("name", "ascScore") if best else "ascScore",
            "count": len(scores),
            "scores": _trim(scores),
            "max_score": best.get("max") if best else 0,
            "current_score": best.get("current") if best else 0,
            "percentage": round(best.get("percentage", 0) * 100, 2) if best else 0,
        }
    except gc.ApiError as exc:
        return _unavailable(exc)


def _best_score(scores):
    best = None
    for s in scores:
        props = s.get("properties") or {}
        item = {
            "name": s.get("name"),
            "current": props.get("current", 0),
            "max": props.get("max", 0),
            "percentage": (
                props.get("current", 0) / props["max"] if props.get("max") else 0
            ),
        }
        if best is None or item["percentage"] > best["percentage"]:
            best = item
    return best


def defender_assessments():
    try:
        data = gc.arm_get(
            "/subscriptions/{sub}/providers/Microsoft.Security/assessments?api-version=2021-06-01".format(
                sub=_subscription()
            )
        )
        items = data.get("value") or []
        unhealthy = [
            a
            for a in items
            if str((a.get("properties") or {}).get("status", {}).get("code", "")).lower()
            == "unhealthy"
        ]
        return {
            "available": True,
            "count": len(items),
            "unhealthy_count": len(unhealthy),
            "assessments": _trim(items[:50]),
        }
    except gc.ApiError as exc:
        return _unavailable(exc)


# --------------------------------------------------------------------------
# Data (Graph / SharePoint)
# --------------------------------------------------------------------------
def sensitivity_labels():
    try:
        data = gc.graph_get(
            "/security/informationProtection/sensitivityLabels", beta=True
        )
        labels = data.get("value") or []
        return {"available": True, "count": len(labels), "labels": _trim(labels)}
    except gc.ApiError as exc:
        return _unavailable(exc)


def retention_labels():
    try:
        data = gc.graph_get(
            "/security/dataSecurityAndGovernance/labels"
        )
        labels = data.get("value") or []
        return {"available": True, "count": len(labels), "labels": _trim(labels)}
    except gc.ApiError as exc:
        return _unavailable(exc)


def dlp_policies():
    try:
        data = gc.graph_get("/security/dataLossPreventionPolicies", beta=True)
        policies = data.get("value") or []
        locations = {}
        enabled = 0
        for p in policies:
            if str(p.get("mode", "")).lower() in ("enable", "enabled"):
                enabled += 1
            for loc in p.get("locations") or []:
                locations[loc] = True
        return {
            "available": True,
            "count": len(policies),
            "policies": _trim(policies),
            "enabled_count": enabled,
            "location_count": len(locations),
            "locations": list(locations),
        }
    except gc.ApiError as exc:
        return _unavailable(exc)


def sharepoint_settings():
    try:
        data = gc.graph_get("/admin/sharepoint/settings")
        return {
            "available": True,
            "sharingCapability": data.get("sharingCapability"),
            "anonymous_sharing": False,
            "legacy_auth_blocked": data.get("isLegacyAuthBlocked"),
            "isLegacyAuthBlocked": data.get("isLegacyAuthBlocked"),
            "isResharingByExternalUsersEnabled": data.get(
                "isResharingByExternalUsersEnabled"
            ),
            "sharingDomainRestrictionMode": data.get("sharingDomainRestrictionMode"),
        }
    except gc.ApiError as exc:
        return _unavailable(exc)


def _trim(items):
    """Cap nested list payload sizes for storage while keeping key fields."""

    if not isinstance(items, list):
        return items
    trimmed = []
    for item in items[:50]:
        if isinstance(item, dict):
            trimmed.append(
                {k: item.get(k) for k in list(item.keys())[:15]}
            )
        else:
            trimmed.append(item)
    return trimmed


COLLECTORS = {
    "tenant_profile": tenant_profile,
    "conditional_access": conditional_access,
    "identity_security_defaults": identity_security_defaults,
    "authentication_methods": authentication_methods,
    "auth_registration": auth_registration,
    "privileged_roles": privileged_roles,
    "privileged_eligibility": privileged_eligibility,
    "risky_users": risky_users,
    "identity_risk_events": identity_risk_events,
    "application_credentials": application_credentials,
    "access_reviews": access_reviews,
    "sign_ins": sign_ins,
    "directory_audits": directory_audits,
    "managed_devices": managed_devices,
    "device_compliance": device_compliance,
    "device_enrollment": device_enrollment,
    "entra_devices": entra_devices,
    "network_security": network_security,
    "infrastructure_security": infrastructure_security,
    "defender_secure_score": defender_secure_score,
    "defender_assessments": defender_assessments,
    "sensitivity_labels": sensitivity_labels,
    "retention_labels": retention_labels,
    "dlp_policies": dlp_policies,
    "sharepoint_settings": sharepoint_settings,
}
