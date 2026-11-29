import sys
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


class FindingCatalogTests(unittest.TestCase):
    def test_catalog_covers_audit_findings(self):
        from services import findings_remediation as fr

        items = fr.catalog()
        self.assertEqual(len(items), 32)
        self.assertEqual(len({item["finding_id"] for item in items}), 32)
        ready = [item["finding_id"] for item in items if item["plan_ready"]]
        self.assertEqual(
            ready,
            ["PA-18", "PA-19", "PA-21", "PA-61", "PA-48", "PA-56", "PA-57", "PA-58"],
        )
        operational = [
            item["finding_id"] for item in items
            if item["feasibility"] == "operational"
        ]
        self.assertEqual(
            operational,
            ["PA-01", "PA-03", "PA-04", "PA-10", "PA-12", "PA-64", "PA-67"],
        )

    def test_normalize_id(self):
        from services.findings_remediation import normalize_id

        self.assertEqual(normalize_id("pa-58"), "PA-58")
        self.assertEqual(normalize_id("PA58"), "PA-58")
        self.assertEqual(normalize_id("8"), "PA-08")


class PayloadBuilderTests(unittest.TestCase):
    def test_pa18_description_merge(self):
        from services.findings_remediation import build_payload

        payload = build_payload(
            "PA-18", {"rule_name": "allow-web", "owner": "netsec", "description": "web access"}
        )
        requested = payload["requested_payload"]
        self.assertEqual(requested["action"], "set")
        self.assertTrue(requested["xpath"].endswith("/entry[@name='allow-web']"))
        self.assertIn("Owner: netsec. web access", requested["element"])
        self.assertNotIn("changes", payload)

    def test_pa19_default_deny_has_logging(self):
        from services.findings_remediation import build_payload

        payload = build_payload("PA-19", {})
        change = payload["changes"][0]
        self.assertEqual(change["category"], "security_rule")
        self.assertEqual(change["action"], "create")
        self.assertEqual(change["fields"]["Rule Action"], "deny")
        self.assertEqual(change["fields"]["Log End"], "yes")
        self.assertEqual(change["fields"]["Log Start"], "yes")

    def test_pa21_requires_all_rule_fields(self):
        from services.findings_remediation import FindingError, build_payload

        with self.assertRaises(FindingError):
            build_payload("PA-21", {"rule_name": "r"})
        payload = build_payload("PA-21", {
            "rule_name": "allow-dns",
            "rule_action": "allow",
            "from": "trust",
            "to": "untrust",
            "source": "any",
            "destination": "8.8.8.8",
            "applications": ["dns-base", "dns"],
            "services": "application-default",
        })
        change = payload["changes"][0]
        self.assertEqual(change["action"], "update")
        self.assertEqual(change["fields"]["Applications"], "dns-base, dns")
        self.assertEqual(change["fields"]["Log End"], "yes")

    def test_pa48_logging_merge(self):
        from services.findings_remediation import build_payload

        payload = build_payload("PA-48", {"rule_name": "allow-web", "log_start": True})
        element = payload["requested_payload"]["element"]
        self.assertIn("<log-end>yes</log-end>", element)
        self.assertIn("<log-start>yes</log-start>", element)

    def test_pa56_rejects_open_allowlist(self):
        from services.findings_remediation import FindingError, build_payload

        with self.assertRaises(FindingError):
            build_payload("PA-56", {"allowed_networks": ["10.0.0.0/8", "0.0.0.0/0"]})
        payload = build_payload(
            "PA-56", {"allowed_networks": ["10.2.0.0/24", "192.168.1.0/24"]}
        )
        requested = payload["requested_payload"]
        self.assertEqual(requested["xpath"], "/config/mgt-config/permitted-ip")
        self.assertIn("10.2.0.0/24", requested["element"])
        self.assertIn("192.168.1.0/24", requested["element"])

    def test_pa57_timeout_bounds(self):
        from services.findings_remediation import FindingError, build_payload

        for value in (4, 31, "abc"):
            with self.assertRaises(FindingError):
                build_payload("PA-57", {"minutes": value})
        payload = build_payload("PA-57", {"minutes": 20})
        requested = payload["requested_payload"]
        self.assertEqual(requested["xpath"], "/config/mgt-config")
        self.assertEqual(requested["element"], "<idle-timeout>20</idle-timeout>")

    def test_pa58_ntp_servers(self):
        from services.findings_remediation import FindingError, build_payload

        payload = build_payload(
            "PA-58", {"primary": "10.0.0.10", "secondary": "time.cloudflare.com"}
        )
        requested = payload["requested_payload"]
        self.assertTrue(requested["xpath"].endswith("/deviceconfig/system"))
        self.assertIn("<primary-ntp-server>", requested["element"])
        self.assertIn("time.cloudflare.com", requested["element"])
        with self.assertRaises(FindingError):
            build_payload("PA-58", {"primary": "10.0.0.10", "secondary": "10.0.0.10"})

    def test_pa61_zone_protection_attach(self):
        from services.findings_remediation import build_payload

        payload = build_payload("PA-61", {"zone": "untrust", "profile": "zp-strict"})
        requested = payload["requested_payload"]
        self.assertTrue(
            requested["xpath"].endswith(
                "/zone/entry[@name='untrust']/network/zone-protection-profile"
            )
        )
        self.assertEqual(
            requested["element"],
            "<zone-protection-profile>zp-strict</zone-protection-profile>",
        )

    def test_non_plannable_and_unknown(self):
        from services.findings_remediation import (
            FindingNotFound,
            FindingNotPlannable,
            build_payload,
        )

        with self.assertRaises(FindingNotPlannable):
            build_payload("PA-24", {})
        with self.assertRaises(FindingNotPlannable):
            build_payload("PA-01", {})
        with self.assertRaises(FindingNotFound):
            build_payload("PA-99", {})


class PreflightTests(unittest.TestCase):
    def test_preflight_is_read_only_and_returns_job_request(self):
        from services import findings_remediation as fr

        fake_plan = {
            "execution_plan": {"operation": "apply_change", "operation_count": 1},
            "warnings": [],
        }
        with mock.patch.object(fr.job_planner, "build_plan", return_value=fake_plan) as plan:
            result = fr.preflight(
                "PA-58", {"primary": "10.0.0.10", "firewall_id": "2"}
            )
        plan.assert_called_once()
        self.assertFalse(result["target_required"])
        self.assertEqual(result["job_request"]["path"], "/api/firewall/jobs")
        self.assertEqual(result["job_request"]["method"], "POST")
        self.assertEqual(
            result["job_request"]["body"]["requested_payload"]["action"], "set"
        )
        self.assertEqual(result["job_request"]["body"]["firewall_id"], "2")
        self.assertEqual(result["execution_plan"], fake_plan["execution_plan"])

    def test_preflight_flags_missing_target(self):
        from services import findings_remediation as fr

        fake_plan = {"execution_plan": {}, "warnings": []}
        with mock.patch.object(fr.job_planner, "build_plan", return_value=fake_plan):
            result = fr.preflight("PA-58", {"primary": "10.0.0.10"})
        self.assertTrue(result["target_required"])
        self.assertTrue(any("No firewall target" in w for w in result["warnings"]))


class SecurityRuleLoggingTests(unittest.TestCase):
    class FakeClient:
        def __init__(self):
            self.calls = []

        def set(self, xpath, element):
            self.calls.append(("set", xpath, element))
            return {}

        def edit(self, xpath, element):
            self.calls.append(("edit", xpath, element))
            return {}

        def delete(self, xpath):
            self.calls.append(("delete", xpath, None))
            return {}

    def test_logging_fields_are_optional(self):
        from workbook import sheets

        handler = sheets.find_handler("security_rule")
        self.assertIsNotNone(handler)
        apply = handler[1]
        client = self.FakeClient()
        apply(client, {
            "Name": "allow-web",
            "Action": "create",
            "Rule Action": "allow",
        })
        _, _, element = client.calls[0]
        self.assertNotIn("<log-start>", element)
        self.assertNotIn("<log-end>", element)

        client = self.FakeClient()
        apply(client, {
            "Name": "deny-all",
            "Action": "create",
            "Rule Action": "deny",
            "Log Start": "yes",
            "Log End": "yes",
        })
        _, _, element = client.calls[0]
        self.assertIn("<log-start>yes</log-start>", element)
        self.assertIn("<log-end>yes</log-end>", element)


if __name__ == "__main__":
    unittest.main()
