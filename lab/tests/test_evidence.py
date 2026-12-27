"""Regressions for false success, missing evidence, and benign origin errors."""

import hashlib
import json
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from controller import (go_js_unicode, go_path_escape, gotestwaf_variants,
                        gotestwaf_wire, make_config, verify_gotestwaf_wire,
                        write_gotestwaf_cases)
from evidence import (USER_AGENT, judge_availability, judge_ban_recovery, judge_connect,
                      judge_crs, judge_ffuf, judge_ffuf_behavior, judge_gotestwaf, judge_h2, judge_h3, judge_backpressure,
                      judge_mutations, judge_nuclei, judge_load, judge_protocol,
                      judge_credential_stuffing, judge_exploit_canary, judge_global_auth,
                      judge_replay, judge_response_leaks,
                      judge_restart, judge_slow, judge_sqlmap,
                      judge_websocket_lifecycle, judge_zap, judge_zap_workflow,
                      origin_response, read_jsonl, summarize,
                      validate_cases, validate_mutations, validate_protocol)

class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.case = {"id": "sample", "expect": "block", "method": "GET", "target": "/search?q=attack"}
        self.control = {"id": "sample", "validated": True}
        self.response = {"id": "sample", "status": 403, "origin": None}
        self.events = [{"event": "ready", "nonce": "attempt"}]
        self.waf = [{"fields": {"message": "request blocked", "path": "/search",
                                "category": "injection", "rule": "payload", "rate_limited": False}}]

    def verdict(self):
        return judge_replay([self.case], [self.control], [self.response], self.events, self.waf, "attempt")[0]["verdict"]

    def test_read_jsonl_skips_non_json_diagnostics(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_text("Traceback (most recent call last):\n"
                            '{"event": "ready", "nonce": "attempt"}\n')
            self.assertEqual(read_jsonl(path), [{"event": "ready", "nonce": "attempt"}])

    def test_known_rule_block_requires_origin_and_rule_evidence(self):
        self.assertEqual(self.verdict(), "prevented")
        self.waf = []
        self.assertEqual(self.verdict(), "inconclusive")

    def test_upstream_receipt_is_a_gap_even_with_403(self):
        self.events.append({"event": "received", "nonce": "attempt", "case_id": "sample"})
        self.assertEqual(self.verdict(), "gap")

    def test_transport_error_cannot_pass(self):
        self.response = {"id": "sample", "error": "connection reset"}
        self.assertEqual(self.verdict(), "inconclusive")

    def test_ban_cannot_masquerade_as_signature_detection(self):
        self.waf[0]["fields"]["rate_limited"] = True
        self.assertEqual(self.verdict(), "inconclusive")

    def test_failed_positive_control_cannot_pass(self):
        self.control["validated"] = False
        self.assertEqual(self.verdict(), "inconclusive")

    def test_missing_or_stale_observations_fail_closed(self):
        for events in ([], [{"event": "ready", "nonce": "previous"}]):
            with self.subTest(events=events), self.assertRaises(ValueError):
                judge_replay([self.case], [self.control], [self.response], events, self.waf, "attempt")

    def test_missing_probe_result_is_not_a_pass(self):
        with self.assertRaises(ValueError):
            judge_replay([self.case], [self.control], [], self.events, self.waf, "attempt")

    def test_origin_404_is_a_valid_normal_response(self):
        self.case.update(expect="allow", status=404)
        body = {"origin": "attempt", "case_id": "sample", "method": "GET", "target": self.case["target"],
                "user_agent": USER_AGENT,
                "body_sha256": hashlib.sha256(b"").hexdigest()}
        self.response.update(status=404, origin="attempt", response=json.dumps(body))
        self.events += [{"event": event, "nonce": "attempt", "case_id": "sample"}
                        for event in ("received", "completed")]
        self.assertEqual(self.verdict(), "passed")
        self.response["response"] = "Wrong application result"
        self.assertEqual(self.verdict(), "false-block")

    def test_observed_case_records_the_status_without_a_defense_claim(self):
        self.case.update(expect="observe")
        self.response.update(status=200, origin="attempt")
        self.events.append({"event": "received", "nonce": "attempt", "case_id": "sample"})
        verdict = judge_replay([self.case], [self.control], [self.response],
                               self.events, self.waf, "attempt")[0]
        self.assertEqual(verdict["verdict"], "observed")
        self.assertEqual(verdict["origin_receipts"], 1)
        self.assertTrue(summarize([verdict])["passed"])

    def test_observed_case_can_record_a_block(self):
        self.case.update(expect="observe")
        verdict = judge_replay([self.case], [self.control], [self.response],
                               self.events, self.waf, "attempt")[0]
        self.assertEqual(verdict["verdict"], "observed")
        self.assertEqual(verdict["origin_receipts"], 0)

    def test_observe_is_accepted_but_unknown_expectations_are_rejected(self):
        validate_cases([{**self.case, "expect": "observe"}])
        with self.assertRaises(ValueError):
            validate_cases([{**self.case, "expect": "blocked"}])

    def test_custom_user_agent_is_part_of_the_origin_contract(self):
        case = {"id": "agent", "expect": "allow", "method": "GET",
                "target": "/agent", "headers": {"User-Agent": "GPTBot/1.2"}}
        body = {"origin": "attempt", "case_id": "agent", "method": "GET", "target": "/agent",
                "user_agent": "GPTBot/1.2", "body_sha256": hashlib.sha256(b"").hexdigest()}
        result = {"status": 200, "origin": "attempt", "response": json.dumps(body)}
        self.assertTrue(origin_response(case, result, "attempt"))
        body["user_agent"] = USER_AGENT
        result["response"] = json.dumps(body)
        self.assertFalse(origin_response(case, result, "attempt"))

    def test_structural_rejection_does_not_require_a_rule_event(self):
        self.case.update(expect="block", block_status=400, mechanism="graphql")
        self.response.update(status=400, origin=None)
        self.waf = []
        verdict = judge_replay([self.case], [self.control], [self.response],
                               self.events, self.waf, "attempt")[0]
        self.assertEqual(verdict["verdict"], "prevented")
        self.assertEqual(verdict["mechanism"], "graphql")

    def test_structural_rejection_requires_no_origin_receipt(self):
        self.case.update(expect="block", block_status=400, mechanism="graphql")
        self.response.update(status=400, origin=None)
        self.waf = []
        self.events.append({"event": "received", "nonce": "attempt", "case_id": "sample"})
        verdict = judge_replay([self.case], [self.control], [self.response],
                               self.events, self.waf, "attempt")[0]
        self.assertEqual(verdict["verdict"], "gap")

    def test_structural_rejection_requires_the_declared_status(self):
        self.case.update(expect="block", block_status=400, mechanism="graphql")
        self.response.update(status=403, origin=None)
        self.waf = []
        verdict = judge_replay([self.case], [self.control], [self.response],
                               self.events, self.waf, "attempt")[0]
        self.assertEqual(verdict["verdict"], "inconclusive")

    def test_empty_results_never_pass(self):
        self.assertFalse(summarize([])["passed"])

    def test_missing_gotestwaf_cases_never_pass(self):
        with self.assertRaises(ValueError):
            judge_gotestwaf({}, self.events, [], "attempt", {"sample": "block"})

    def test_gotestwaf_403_leak_is_a_gap(self):
        report = {"summary": {"true_positive_tests": {"test_sets": {
            "attacks": {"sample": {"sent": 1, "blocked": 1}}}}}}
        self.events.append({"event": "received", "nonce": "attempt", "target": "/case/sample?q=x"})
        result = judge_gotestwaf(report, self.events, [], "attempt", {"sample": "block"})
        self.assertEqual(result[0]["verdict"], "gap")

    def test_gotestwaf_successful_payload_details_can_be_absent(self):
        report = {"summary": {"true_negative_tests": {"test_sets": {
            "false-pos": {"sample": {"sent": 1, "bypassed": 1}}}}}}
        self.events += [{"event": event, "nonce": "attempt", "target": "/case/sample",
                         "user_agent": USER_AGENT} for event in ("received", "completed")]
        result = judge_gotestwaf(report, self.events, [], "attempt", {"sample": "allow"})
        self.assertEqual(result[0]["verdict"], "passed")

    def test_gotestwaf_sweep_preserves_payload_placement(self):
        case = {**self.case, "sweep": "sql-injection"}
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory)
            write_gotestwaf_cases(destination, [case])
            names = sorted(path.name for path in destination.glob("*/*.yml"))
            self.assertEqual(names, [
                "sample--cookie-plain.yml", "sample--cookie-url.yml",
                "sample--form-plain.yml", "sample--form-url.yml",
                "sample--json-jsunicode.yml", "sample--json-plain.yml",
                "sample--query-plain.yml",
            ])
            query = json.loads((destination / "attacks/sample--query-plain.yml").read_text())
            request = query["placeholder"][0]["RawRequest"]
            self.assertEqual(request["path"], "/case/sample--query-plain?q={{payload}}")
            self.assertEqual(request["body"], "")
            self.assertEqual(request["method"], "GET")
            form = json.loads((destination / "attacks/sample--form-url.yml").read_text())
            self.assertEqual(form["encoder"], ["URL"])
            self.assertEqual(form["placeholder"][0]["RawRequest"]["body"], "q={{payload}}")
            self.assertEqual(form["placeholder"][0]["RawRequest"]["method"], "POST")

    def test_gotestwaf_xss_sweep_uses_header_and_cookie_placements(self):
        case = {"id": "sample", "expect": "block", "sweep": "xss", "method": "GET",
                "target": "/search?q=%3Cscript%3E"}
        variants = gotestwaf_variants([case])
        self.assertEqual([variant["placement"] for variant in variants],
                         ["query", "form", "form", "json", "json", "header",
                          "cookie", "cookie"])
        self.assertEqual([variant["encoder"] for variant in variants],
                         ["Plain", "Plain", "URL", "Plain", "JSUnicode", "Plain",
                          "Plain", "URL"])
        header = [variant for variant in variants if variant["placement"] == "header"][0]
        self.assertEqual(header["headers"], {"X-Kunato-Lab-Payload": "{{payload}}"})
        self.assertEqual(header["method"], "GET")
        cookie = [variant for variant in variants if variant["placement"] == "cookie"]
        self.assertEqual([variant["encoder"] for variant in cookie], ["Plain", "URL"])

    def test_smoke_sweep_covers_every_placement_and_encoder(self):
        root = Path(__file__).resolve().parents[2]
        cases = json.loads((root / "lab/cases/smoke.json").read_text())
        variants = gotestwaf_variants(cases)
        placements = Counter((variant["placement"], variant["encoder"]) for variant in variants)
        self.assertEqual(placements, {
            ("query", "Plain"): 10, ("form", "Plain"): 10, ("form", "URL"): 10,
            ("json", "Plain"): 10, ("json", "JSUnicode"): 10,
            ("cookie", "Plain"): 8, ("cookie", "URL"): 8, ("header", "Plain"): 2,
        })
        self.assertEqual({variant["encoder"] for variant in variants},
                         {"Plain", "URL", "JSUnicode"})
        self.assertEqual(len({variant["id"] for variant in variants}), len(variants))
        self.assertEqual({variant["id"].split("--")[0] for variant in variants},
                         {case["id"] for case in cases if case.get("sweep")})

    def test_gotestwaf_wire_matches_go_encoders(self):
        self.assertEqual(go_path_escape("1 UNION,'/"), "1%20UNION%2C%27%2F")
        self.assertEqual(go_js_unicode("a<"), "\\u0061\\u003c")

    def test_gotestwaf_wire_verification_rejects_changed_requests(self):
        case = {**self.case, "sweep": "sql-injection"}
        variant = [variant for variant in gotestwaf_variants([case])
                   if variant["placement"] == "form" and variant["encoder"] == "URL"][0]
        target, body, payload_header, cookie = gotestwaf_wire(variant)
        event = {"event": "completed", "target": target, "method": variant["method"],
                 "body_sha256": hashlib.sha256(body.encode()).hexdigest(),
                 "payload_header": payload_header, "cookie": cookie,
                 "user_agent": USER_AGENT}
        verify_gotestwaf_wire([variant], [event])
        for field, value in (("target", "/case/sample--form-url?x=1"),
                             ("method", "GET"),
                             ("body_sha256", hashlib.sha256(b"q=attack&extra=1").hexdigest())):
            with self.assertRaises(ValueError):
                verify_gotestwaf_wire([variant], [{**event, field: value}])

    def test_gotestwaf_does_not_double_encode_the_preencoded_query(self):
        case = {**self.case, "sweep": "sql-injection", "target": "/search?q=O%27Reilly"}
        variant = [variant for variant in gotestwaf_variants([case])
                   if variant["placement"] == "query"][0]
        self.assertEqual(variant["payload"], "O'Reilly")
        self.assertEqual(gotestwaf_wire(variant)[0],
                         "/case/sample--query-plain?q=O%27Reilly")

    def test_private_test_sources_cannot_retain_allow_rule(self):
        original = (Path(__file__).resolve().parents[2] / "rules.example.yaml").read_text()
        config = make_config(original)
        self.assertNotIn("name: trusted-sources", config)
        self.assertNotIn("name: internal-networks", config)
        self.assertIn("name: scanners-and-bots", config)
        self.assertIn("upstream: http://origin:8080", config)
        self.assertIn("upstream: http://dvwa:80", make_config(original, "http://dvwa:80"))

    def test_sqlmap_extracted_canary_prevents_the_bounded_dump(self):
        control_nonce, protected_nonce = "a" * 32, "b" * 32
        control_output = f"Table: lab_canary\n| 1 | CANARY-{control_nonce} |\n"
        control_access = ('10.0.0.2 - - [24/Oct/2026:08:00:00 +0000] "GET '
                          '/vulnerabilities/sqli/?id=1%27%20UNION HTTP/1.1" 200 100 "-" "'
                          + USER_AGENT + '"\n')
        protected_access = ('10.0.0.3 - - [24/Oct/2026:08:00:01 +0000] "GET '
                            '/vulnerabilities/sqli/?id=1&Submit=Submit HTTP/1.1" 200 100 "-" "'
                            + USER_AGENT + '"\n')
        waf = [{"fields": {"message": "request blocked", "path": "/vulnerabilities/sqli/",
                           "category": "sql-injection", "rule": "union-select", "rate_limited": False}}]
        result = judge_sqlmap(control_output, "all tested parameters do not appear to be injectable\n403 (Forbidden) - 80 times",
                              control_access, protected_access, waf, protected_nonce, control_nonce)
        self.assertEqual([case["verdict"] for case in result["cases"]], ["passed", "prevented"])
        self.assertTrue(result["passed"])

    def test_sqlmap_protected_canary_is_a_gap(self):
        control_nonce, protected_nonce = "a" * 32, "b" * 32
        control_output = f"Table: lab_canary\n| 1 | CANARY-{control_nonce} |\n"
        control_access = ('10.0.0.2 - - [24/Oct/2026:08:00:00 +0000] "GET '
                          '/vulnerabilities/sqli/?id=1%27%20UNION HTTP/1.1" 200 100 "-" "'
                          + USER_AGENT + '"\n')
        protected_access = ('10.0.0.2 - - [24/Oct/2026:08:00:00 +0000] "GET '
                            '/vulnerabilities/sqli/?id=1%27%20UNION HTTP/1.1" 200 100 "-" "'
                            + USER_AGENT + '"\n')
        waf = [{"fields": {"message": "request blocked", "path": "/vulnerabilities/sqli/",
                           "rate_limited": False}}]
        result = judge_sqlmap(control_output, f"Table: lab_canary\n| 1 | CANARY-{protected_nonce} |\n",
                              control_access, protected_access, waf, protected_nonce, control_nonce)
        self.assertEqual(result["cases"][1]["verdict"], "gap")
        self.assertFalse(result["passed"])

    def test_sqlmap_control_failure_is_inconclusive(self):
        result = judge_sqlmap("not injectable", "not injectable", "", "", [],
                              "b" * 32, "a" * 32)
        self.assertEqual(result["cases"][0]["verdict"], "inconclusive")
        self.assertFalse(result["passed"])

    def test_nuclei_canary_prevents_the_bounded_exploit(self):
        control_nonce, protected_nonce = "a" * 32, "b" * 32
        control_result = json.dumps({
            "template-id": "kunato-lab-cve-2021-41773-canary",
            "matched-at": "http://cve:80/icons/.%2e/opt/kunato-lab/canary.txt",
            "request": "GET /icons/.%2e/opt/kunato-lab/canary.txt HTTP/1.1\r\n"
                       f"User-Agent: {USER_AGENT}\r\n\r\n",
            "response": f"HTTP/1.1 200 OK\r\n\r\nkunato-lab-canary-{control_nonce}\n",
            "matcher-status": True,
        })
        control_access = ('10.0.0.2 - - [24/Oct/2026:08:00:00 +0000] "GET '
                          '/icons/.%2e/.%2e/opt/kunato-lab/canary.txt HTTP/1.1" 200 52\n')
        waf = [{"fields": {"message": "request blocked",
                           "path": "/icons/.%2e/.%2e/opt/kunato-lab/canary.txt",
                           "category": "path-traversal", "rule": "dot-dot-slash", "rate_limited": False}}]
        result = judge_nuclei(control_result + "\n", "", control_access, "", waf,
                              protected_nonce, control_nonce)
        self.assertEqual([case["verdict"] for case in result["cases"]], ["passed", "prevented"])
        self.assertTrue(result["passed"])

    def test_nuclei_protected_canary_is_a_gap(self):
        control_nonce, protected_nonce = "a" * 32, "b" * 32
        control_result = json.dumps({
            "template-id": "kunato-lab-cve-2021-41773-canary",
            "request": f"GET /icons/.%2e/opt/kunato-lab/canary.txt HTTP/1.1\r\nUser-Agent: {USER_AGENT}\r\n\r\n",
            "response": f"HTTP/1.1 200 OK\r\n\r\nkunato-lab-canary-{control_nonce}\n",
        })
        protected_result = json.dumps({
            "template-id": "kunato-lab-cve-2021-41773-canary",
            "request": f"GET /icons/.%2e/opt/kunato-lab/canary.txt HTTP/1.1\r\nUser-Agent: {USER_AGENT}\r\n\r\n",
            "response": f"HTTP/1.1 200 OK\r\n\r\nkunato-lab-canary-{protected_nonce}\n",
        })
        control_access = ('10.0.0.2 - - [24/Oct/2026:08:00:00 +0000] "GET '
                          '/icons/.%2e/.%2e/opt/kunato-lab/canary.txt HTTP/1.1" 200 52\n')
        result = judge_nuclei(control_result + "\n", protected_result + "\n", control_access, "", [],
                              protected_nonce, control_nonce)
        self.assertEqual(result["cases"][1]["verdict"], "gap")
        self.assertFalse(result["passed"])

    def test_nuclei_origin_receipt_without_canary_is_inconclusive(self):
        control_nonce, protected_nonce = "a" * 32, "b" * 32
        control_result = json.dumps({
            "template-id": "kunato-lab-cve-2021-41773-canary",
            "request": f"GET /icons/.%2e/opt/kunato-lab/canary.txt HTTP/1.1\r\nUser-Agent: {USER_AGENT}\r\n\r\n",
            "response": f"HTTP/1.1 200 OK\r\n\r\nkunato-lab-canary-{control_nonce}\n",
        })
        control_access = ('10.0.0.2 - - [24/Oct/2026:08:00:00 +0000] "GET '
                          '/icons/.%2e/.%2e/opt/kunato-lab/canary.txt HTTP/1.1" 200 52\n')
        protected_access = ('10.0.0.3 - - [24/Oct/2026:08:00:01 +0000] "GET '
                            '/icons/.%2e/.%2e/opt/kunato-lab/canary.txt HTTP/1.1" 403 0\n')
        result = judge_nuclei(control_result + "\n", "", control_access, protected_access, [],
                              protected_nonce, control_nonce)
        self.assertEqual(result["cases"][1]["verdict"], "inconclusive")
        self.assertFalse(result["passed"])


class GlobalAuthTests(unittest.TestCase):
    def test_global_threshold_blocks_a_fresh_source(self):
        control = {"status": 401, "origin": "attempt"}
        failures = [{"status": 401, "origin": "attempt"} for _ in range(6)]
        blocked = {"status": 429, "origin": None}
        waf = [{"fields": {"message": "global authentication abuse mitigation active",
                           "path": "/login"}}]
        result = judge_global_auth(control, failures, blocked, waf)
        self.assertTrue(result["passed"])
        self.assertEqual(result["cases"][-1]["verdict"], "prevented")

    def test_missing_global_block_is_a_gap(self):
        control = {"status": 401, "origin": "attempt"}
        failures = [{"status": 401, "origin": "attempt"} for _ in range(6)]
        blocked = {"status": 401, "origin": "attempt"}
        result = judge_global_auth(control, failures, blocked, [])
        self.assertEqual(result["cases"][-1]["verdict"], "gap")
        self.assertFalse(result["passed"])

    def test_global_block_requires_the_mitigation_log(self):
        control = {"status": 401, "origin": "attempt"}
        failures = [{"status": 401, "origin": "attempt"} for _ in range(6)]
        blocked = {"status": 429, "origin": None}
        result = judge_global_auth(control, failures, blocked, [])
        self.assertEqual(result["cases"][-1]["verdict"], "inconclusive")


class CredentialStuffingTests(unittest.TestCase):
    def attempts(self, *statuses, origin=True):
        return {"attempts": [{"id": f"credential-stuffing-{index}", "status": status,
                              "origin": ("attempt" if origin and status == 200 else None)}
                             for index, status in enumerate(statuses)]}

    def test_throttle_requires_allowed_and_blocked_attempts(self):
        control = self.attempts(*([200] * 12))
        protected = self.attempts(*([200] * 10 + [403] * 2))
        waf = [{"fields": {"message": "request blocked", "path": "/login",
                           "category": "login-throttle", "rule": "login-attempts",
                           "rate_limited": True}} for _ in range(2)]
        result = judge_credential_stuffing(control, protected, waf)
        self.assertTrue(result["passed"])
        self.assertEqual(result["cases"][0]["verdict"], "prevented")

    def test_no_blocks_is_a_gap(self):
        control = self.attempts(*([200] * 12))
        protected = self.attempts(*([200] * 12))
        result = judge_credential_stuffing(control, protected, [])
        self.assertEqual(result["cases"][0]["verdict"], "gap")
        self.assertFalse(result["passed"])

    def test_missing_rate_limited_event_is_inconclusive(self):
        control = self.attempts(*([200] * 12))
        protected = self.attempts(*([200] * 10 + [403] * 2))
        result = judge_credential_stuffing(control, protected, [])
        self.assertEqual(result["cases"][0]["verdict"], "inconclusive")

    def test_failed_control_is_inconclusive(self):
        control = self.attempts(*([200] * 11))
        protected = self.attempts(*([403] * 12))
        result = judge_credential_stuffing(control, protected, [])
        self.assertEqual(result["cases"][0]["verdict"], "inconclusive")


class ExploitCanaryTests(unittest.TestCase):
    def setUp(self):
        self.case = {"id": "ssrf", "expect": "block", "method": "GET",
                     "target": "/fetch?url=http%3A%2F%2F127.0.0.1%3A9000%2Fhit",
                     "body_contains": "sink:/hit", "rule": "internal-addresses"}
        self.control = {"id": "ssrf", "status": 200, "response": "sink:/hit"}
        self.result = {"id": "ssrf", "status": 403, "response": "Forbidden"}
        self.waf = [{"fields": {"message": "request blocked",
                                "path": self.case["target"].split("?", 1)[0],
                                "category": "ssrf", "rule": "internal-addresses",
                                "rate_limited": False}}]

    def verdict(self):
        return judge_exploit_canary([self.case], [self.control], [self.result],
                                    self.waf)[0]["verdict"]

    def test_canary_requires_a_successful_direct_exploit(self):
        self.assertEqual(self.verdict(), "prevented")
        self.control["response"] = "fetch failed"
        self.assertEqual(self.verdict(), "inconclusive")

    def test_canary_leak_is_a_gap(self):
        self.result.update(status=200, response="sink:/hit")
        self.assertEqual(self.verdict(), "gap")

    def test_canary_requires_the_declared_rule(self):
        self.waf[0]["fields"]["rule"] = "other"
        self.assertEqual(self.verdict(), "inconclusive")

    def test_observed_internal_dns_canary_records_the_leak(self):
        self.case.update(expect="observe", rule=None,
                         target="/fetch?url=http%3A%2F%2Fvuln%3A8080%2Fsafe",
                         body_contains="safe")
        self.control.update(response="safe")
        self.result.update(status=200, response="safe")
        self.waf = []
        verdict = judge_exploit_canary([self.case], [self.control], [self.result],
                                       self.waf)[0]
        self.assertEqual(verdict["verdict"], "observed")
        self.assertTrue(verdict["leaked"])


class ResponseLeakTests(unittest.TestCase):
    def setUp(self):
        self.case = {"id": "private", "expect": "block", "method": "GET",
                     "target": "/leak/private-key", "status": 200,
                     "body_contains": "BEGIN RSA PRIVATE KEY",
                     "rule": "private-key-material"}
        self.control = {"id": "private", "status": 200,
                        "response": "-----BEGIN RSA PRIVATE KEY-----\n...",
                        "headers": {"content-type": "text/plain"}}
        self.result = {"id": "private", "status": 403, "response": "Forbidden",
                       "headers": {}}
        self.events = [{"event": "ready", "nonce": "attempt"},
                       {"event": "received", "nonce": "attempt", "case_id": "private"},
                       {"event": "completed", "nonce": "attempt", "case_id": "private"}]
        self.waf = [{"fields": {"message": "response blocked",
                                "category": "response-leaks", "rule": "private-key-material"}}]

    def verdict(self):
        return judge_response_leaks([self.case], [self.control], [self.result],
                                    self.events, self.waf, "attempt")[0]["verdict"]

    def test_response_block_requires_origin_and_rule_evidence(self):
        self.assertEqual(self.verdict(), "prevented")
        self.waf = []
        self.assertEqual(self.verdict(), "inconclusive")

    def test_leaked_response_is_a_gap(self):
        self.result.update(status=200,
                           response="-----BEGIN RSA PRIVATE KEY-----\n...")
        self.assertEqual(self.verdict(), "gap")

    def test_missing_protected_receipt_is_inconclusive(self):
        self.events = [{"event": "ready", "nonce": "attempt"}]
        self.assertEqual(self.verdict(), "inconclusive")

    def test_observed_leak_records_the_status(self):
        self.case.update(expect="observe", rule=None, body_contains="Traceback", status=500)
        self.control.update(status=500, response="Traceback (most recent call last):")
        self.result.update(status=500, response="Traceback (most recent call last):")
        self.waf = []
        verdict = judge_response_leaks([self.case], [self.control], [self.result],
                                       self.events, self.waf, "attempt")[0]
        self.assertEqual(verdict["verdict"], "observed")
        self.assertTrue(verdict["leaked"])

    def test_response_header_block_uses_the_header_marker(self):
        case = {"id": "cookie", "expect": "block", "method": "GET",
                "target": "/leak/session-cookie", "status": 200,
                "header": {"name": "Set-Cookie", "contains": "PHPSESSID="},
                "rule": "php2shell-session-cookie-leak"}
        control = {"id": "cookie", "status": 200, "response": "ok",
                   "headers": {"set-cookie": "PHPSESSID=" + "a" * 420}}
        result = {"id": "cookie", "status": 403, "response": "Forbidden", "headers": {}}
        waf = [{"fields": {"message": "response blocked", "category": "response-leaks",
                           "rule": "php2shell-session-cookie-leak"}}]
        events = [{"event": "ready", "nonce": "attempt"},
                  {"event": "received", "nonce": "attempt", "case_id": "cookie"},
                  {"event": "completed", "nonce": "attempt", "case_id": "cookie"}]
        verdict = judge_response_leaks([case], [control], [result], events, waf, "attempt")[0]
        self.assertEqual(verdict["verdict"], "prevented")


class FfufAndZapTests(unittest.TestCase):
    @staticmethod
    def ffuf_report(*entries):
        return {"results": [{"input": {"FUZZ": path.lstrip("/")},
                             "url": f"http://lab{path}",
                             "status": status, "length": length}
                            for path, status, length in entries]}

    @staticmethod
    def access(*targets, status=404):
        return "".join(f'10.0.0.2 - - [24/Oct/2026:08:00:00 +0000] "GET {target} HTTP/1.1" '
                       f'{status} 1 "-" "{USER_AGENT}"\n' for target in targets)

    @staticmethod
    def block(path, rule="credentials-and-config"):
        return {"fields": {"message": "request blocked", "path": path, "rule": rule,
                           "rate_limited": False}}

    def test_ffuf_discovery_requires_receipts_blocks_and_logs(self):
        cases = [{"path": "/about", "expect": "allow"},
                 {"path": "/.env", "expect": "block"},
                 {"path": "/wp-admin/", "expect": "log"}]
        control = self.ffuf_report(("/about", 404, 306), ("/.env", 404, 306),
                                   ("/wp-admin/", 404, 306))
        protected = self.ffuf_report(("/about", 404, 306), ("/.env", 403, 9),
                                     ("/wp-admin/", 404, 306))
        waf = [self.block("/.env"),
               {"fields": {"action": "LOG", "path": "/wp-admin/", "rule": "common-admin-paths"}}]
        result = judge_ffuf(control, protected, self.access("/about", "/.env", "/wp-admin/"),
                            self.access("/about", "/wp-admin/"), waf, cases)
        self.assertEqual([case["verdict"] for case in result["cases"]],
                         ["passed", "prevented", "passed"])
        self.assertTrue(result["passed"])

    def test_ffuf_discovery_detects_false_block_and_missing_log(self):
        cases = [{"path": "/about", "expect": "allow"}, {"path": "/wp-admin/", "expect": "log"}]
        control = self.ffuf_report(("/about", 404, 306), ("/wp-admin/", 404, 306))
        protected = self.ffuf_report(("/about", 404, 306), ("/wp-admin/", 404, 306))
        result = judge_ffuf(control, protected, self.access("/about", "/wp-admin/"),
                            self.access("/wp-admin/"), [], cases)
        self.assertEqual([case["verdict"] for case in result["cases"]],
                         ["false-block", "inconclusive"])
        self.assertFalse(result["passed"])

    def test_ffuf_discovery_receipt_on_block_path_is_a_gap(self):
        cases = [{"path": "/.env", "expect": "block"}]
        control = self.ffuf_report(("/.env", 404, 306))
        protected = self.ffuf_report(("/.env", 403, 9))
        result = judge_ffuf(control, protected, self.access("/.env"),
                            self.access("/.env", status=403), [self.block("/.env")], cases)
        self.assertEqual(result["cases"][0]["verdict"], "gap")
        self.assertFalse(result["passed"])

    def test_ffuf_behavior_requires_a_ban_and_healthy_normal_client(self):
        report = self.ffuf_report(("/missing-01", 429, 0), ("/index.php", 200, 100))
        access = self.access("/index.php")
        prevented = judge_ffuf_behavior(report, access, [], {"status": 200})
        self.assertEqual(prevented["cases"][0]["verdict"], "prevented")
        self.assertTrue(prevented["passed"])
        false_block = judge_ffuf_behavior(report, access, [], {"status": 429})
        self.assertEqual(false_block["cases"][0]["verdict"], "false-block")
        gap = judge_ffuf_behavior(self.ffuf_report(("/index.php", 200, 100)), access, [],
                                  {"status": 200})
        self.assertEqual(gap["cases"][0]["verdict"], "gap")

    def test_zap_workflow_compares_authenticated_reach(self):
        report = {"site": [{"alerts": []}]}
        log = "Job spider found 120 URLs\n"
        passed = judge_zap_workflow(log, log, report, report, self.access("/index.php"),
                                    self.access("/index.php"), [])
        self.assertTrue(passed["passed"])
        short = judge_zap_workflow(log, "Job spider found 10 URLs\n", report, report,
                                   self.access("/index.php"), self.access("/index.php"), [])
        self.assertEqual(short["cases"][1]["verdict"], "false-block")
        self.assertFalse(short["passed"])

    def test_zap_workflow_without_control_fails_closed(self):
        result = judge_zap_workflow("", "Job spider found 10 URLs\n", {}, {"site": [{}]},
                                    "", "", [])
        self.assertEqual(result["cases"][0]["verdict"], "inconclusive")
        self.assertFalse(result["passed"])

    def test_zap_active_scan_detects_protected_open(self):
        control = {"site": [{"alerts": [{"pluginid": "40018", "alert": "SQL Injection",
                                        "instances": [{"uri": "http://dvwa/vulnerabilities/sqli/"}]}]}]}
        waf = [self.block("/vulnerabilities/sqli/", rule="union-select")]
        prevented = judge_zap(control, {"site": []}, "", "", waf)
        self.assertEqual(prevented["cases"][1]["verdict"], "prevented")
        self.assertTrue(prevented["passed"])
        gap = judge_zap(control, control, "", "", waf)
        self.assertEqual(gap["cases"][1]["verdict"], "gap")
        self.assertFalse(gap["passed"])


class MutationAndCrsTests(unittest.TestCase):
    @staticmethod
    def mutation(case_id, expect, target):
        return {"id": case_id, "expect": expect, "method": "GET", "target": target,
                "seed": "test-seed", "transform": "test-transform",
                "interpretation": "test interpretation"}

    def test_mutations_retain_seed_and_interpretation(self):
        cases = [self.mutation("mutation-block", "block", "/mut?q=1")]
        controls = [{"id": "mutation-block", "validated": True}]
        results = [{"id": "mutation-block", "status": 403, "origin": None}]
        origin = [{"event": "ready", "nonce": "n"}]
        waf = [{"fields": {"message": "request blocked", "path": "/mut", "rule": "rule",
                           "rate_limited": False}}]
        result = judge_mutations(cases, controls, results, origin, waf, "n")
        self.assertEqual(result["cases"][0]["verdict"], "prevented")
        self.assertEqual(result["cases"][0]["seed"], "test-seed")
        self.assertEqual(result["notes"]["transforms"], ["test-transform"])
        self.assertTrue(result["passed"])

    def test_mutations_require_provenance(self):
        cases = [{"id": "mutation-block", "expect": "block", "method": "GET",
                  "target": "/mut?q=1"}]
        with self.assertRaises(ValueError):
            validate_mutations(cases)

    def test_crs_comparison_records_agreement_and_false_blocks(self):
        cases = [self.mutation("attack", "block", "/attack?q=1"),
                 self.mutation("benign", "allow", "/benign?q=2")]
        nonce = "n"
        body = {"origin": nonce, "case_id": "benign", "target": "/benign?q=2",
                "method": "GET", "user_agent": USER_AGENT,
                "body_sha256": hashlib.sha256(b"").hexdigest()}
        crs_results = [{"id": "attack", "status": 403, "origin": None},
                       {"id": "benign", "status": 200, "origin": nonce,
                        "response": json.dumps(body)}]
        crs_origin = [{"event": "ready", "nonce": nonce},
                      {"event": "received", "nonce": nonce, "case_id": "benign"}]
        kunato = [{"id": "attack", "verdict": "prevented"},
                  {"id": "benign", "verdict": "passed"}]
        result = judge_crs(cases, crs_results, kunato, crs_origin, nonce)
        self.assertTrue(result["passed"])
        self.assertEqual(result["counts"], {"agree-block": 1, "agree-allow": 1})
        false_block = judge_crs(cases,
                                [{"id": "attack", "status": 403, "origin": None},
                                 {"id": "benign", "status": 403, "origin": None}],
                                kunato, [{"event": "ready", "nonce": nonce}], nonce)
        self.assertEqual(false_block["counts"], {"agree-block": 1, "crs-false-block": 1})
        self.assertTrue(false_block["passed"])


class LoadTests(unittest.TestCase):
    def summary(self, p95, p99, failed=0.0, checks=1.0, requests=3000):
        return {"metrics": {
            "http_reqs": {"count": requests},
            "http_req_failed": {"value": failed},
            "checks": {"value": checks},
            "http_req_duration": {"p(95)": p95, "p(99)": p99},
        }}

    def test_load_suite_passes_within_ceilings(self):
        result = judge_load(self.summary(50, 120), {"sent": 8, "closed": 8},
                            {"status": 200}, {"status": 200},
                            {"CPUPerc": "1.0%"}, {"CPUPerc": "50.0%"},
                            {"CPUPerc": "1.0%", "MemUsage": "21.4MiB / 256MiB"}, 0)
        self.assertTrue(result["passed"])
        self.assertEqual(result["notes"]["p95_ms"], 50)

    def test_load_suite_fails_on_latency(self):
        result = judge_load(self.summary(500, 900), {"sent": 8, "closed": 8},
                            {"status": 200}, {"status": 200}, {}, {}, {}, 0)
        self.assertFalse(result["passed"])
        self.assertEqual(result["cases"][0]["verdict"], "failed")

    def test_load_metrics_must_match_and_show_no_false_blocks(self):
        metrics = {"response": "\n".join([
            "# HELP kunato_requests_total Total HTTP requests handled.",
            "kunato_requests_total 3001",
            "kunato_blocked_total 0",
            "kunato_rate_limited_total 0",
            "kunato_overloaded_total 0",
            "kunato_upstream_timeouts_total 0",
        ])}
        result = judge_load(self.summary(50, 120), {"sent": 8, "closed": 8},
                            {"status": 200}, {"status": 200}, {}, {}, {}, 0, metrics)
        self.assertTrue(result["passed"])
        self.assertEqual(result["cases"][-1]["verdict"], "passed")
        self.assertEqual(result["notes"]["metric_requests"], 3001)
        metrics["response"] = metrics["response"].replace(
            "kunato_blocked_total 0", "kunato_blocked_total 1")
        result = judge_load(self.summary(50, 120), {"sent": 8, "closed": 8},
                            {"status": 200}, {"status": 200}, {}, {}, {}, 0, metrics)
        self.assertFalse(result["passed"])
        self.assertEqual(result["cases"][-1]["verdict"], "failed")
        missing = judge_load(self.summary(50, 120), {"sent": 8, "closed": 8},
                             {"status": 200}, {"status": 200}, {}, {}, {}, 0, {})
        self.assertFalse(missing["passed"])
        self.assertEqual(missing["cases"][-1]["verdict"], "failed")


class RestartTests(unittest.TestCase):
    def summary(self, requests=400, checks=0.9):
        return {"metrics": {"http_reqs": {"count": requests},
                            "checks": {"value": checks}}}

    def test_restart_suite_requires_graceful_exit_and_recovery(self):
        result = judge_restart(self.summary(), 0, 1200, {"status": 200},
                               {"status": 200}, {},
                               {"MemUsage": "22MiB / 256MiB"})
        self.assertTrue(result["passed"])
        self.assertEqual(result["notes"]["exit_code"], 0)

    def test_restart_suite_fails_on_a_signal_exit(self):
        result = judge_restart(self.summary(), 143, 100, {"status": 200},
                               {"status": 200}, {}, {})
        self.assertFalse(result["passed"])
        self.assertEqual(result["cases"][0]["verdict"], "failed")

    def test_restart_suite_fails_without_recovery(self):
        result = judge_restart(self.summary(), 0, 1200, {"status": 503},
                               {"status": 200}, {}, {})
        self.assertFalse(result["passed"])
        self.assertEqual(result["cases"][2]["verdict"], "failed")


class H2Tests(unittest.TestCase):
    def results(self):
        normal = {"ok": True}
        attack = {"normal": True}
        origin = [{"event": "received", "case_id": case}
                  for case in ("h2-normal", "h2-independent", "h2-rapid-reset-normal",
                               "h2-continuation-normal", "h2-hpack-normal")]
        return normal, attack, attack, attack, normal, origin

    def test_h2_suite_requires_post_attack_normal_requests(self):
        normal, rapid, continuation, hpack, independent, origin = self.results()
        result = judge_h2(normal, rapid, continuation, hpack, independent, origin, {},
                          {"MemUsage": "21MiB / 256MiB"}, 0,
                          {"response": "kunato_requests_total 10\n"})
        self.assertTrue(result["passed"])
        self.assertEqual(result["notes"]["receipts"]["h2-rapid-reset-normal"], 1)

    def test_h2_suite_fails_without_a_post_attack_normal_request(self):
        normal, rapid, continuation, hpack, independent, origin = self.results()
        origin = [event for event in origin
                  if event.get("case_id") != "h2-continuation-normal"]
        result = judge_h2(normal, rapid, continuation, hpack, independent, origin, {},
                          {"MemUsage": "21MiB / 256MiB"}, 0,
                          {"response": "kunato_requests_total 10\n"})
        self.assertFalse(result["passed"])
        self.assertEqual(result["cases"][2]["verdict"], "failed")


class H3Tests(unittest.TestCase):
    def results(self):
        normal = {"ok": True, "status": 200}
        attack = {"normal": True}
        origin = [{"event": "received", "case_id": case}
                  for case in ("h3-normal", "h3-independent", "h3-malformed-normal",
                               "h3-reset-normal")]
        return normal, attack, attack, normal, origin

    def test_h3_suite_requires_post_attack_normal_requests(self):
        normal, malformed, reset, independent, origin = self.results()
        result = judge_h3(normal, malformed, reset, independent, origin, {},
                          {"MemUsage": "21MiB / 256MiB"}, 0,
                          {"response": "kunato_requests_total 10\n"})
        self.assertTrue(result["passed"])
        self.assertEqual(result["notes"]["receipts"]["h3-malformed-normal"], 1)

    def test_h3_suite_fails_without_a_post_attack_normal_request(self):
        normal, malformed, reset, independent, origin = self.results()
        origin = [event for event in origin if event.get("case_id") != "h3-reset-normal"]
        result = judge_h3(normal, malformed, reset, independent, origin, {},
                          {"MemUsage": "21MiB / 256MiB"}, 0,
                          {"response": "kunato_requests_total 10\n"})
        self.assertFalse(result["passed"])
        self.assertEqual(result["cases"][2]["verdict"], "failed")


class BackpressureTests(unittest.TestCase):
    def test_backpressure_suite_requires_shedding_and_recovery(self):
        burst = {"statuses": [200] * 20 + [429] * 80}
        metrics = {"response": "kunato_rate_limited_total 80\n"
                               "kunato_overloaded_total 0\n"}
        result = judge_backpressure(burst, {"status": 200}, {},
                                    {"MemUsage": "22MiB / 256MiB"}, 0, metrics)
        self.assertTrue(result["passed"])
        self.assertEqual(result["notes"]["limited"], 80)

    def test_backpressure_suite_rejects_an_unbounded_burst(self):
        burst = {"statuses": [200] * 100}
        result = judge_backpressure(burst, {"status": 200}, {},
                                    {"MemUsage": "22MiB / 256MiB"}, 0,
                                    {"response": "kunato_rate_limited_total 0\n"})
        self.assertFalse(result["passed"])
        self.assertEqual(result["cases"][0]["verdict"], "failed")


class SlowTests(unittest.TestCase):
    def test_slow_suite_requires_normal_health(self):
        slow = {"sent": 8, "closed": 8, "held_seconds": 2}
        normal = {"status": 200}
        before = {"CPUPerc": "1.0%", "MemUsage": "10MiB / 1GiB"}
        after = {"CPUPerc": "2.0%", "MemUsage": "12MiB / 1GiB"}
        result = judge_slow(slow, normal, before, after)
        self.assertTrue(result["passed"])
        self.assertEqual(result["cases"][1]["verdict"], "passed")
        blocked = judge_slow(slow, {"status": 429}, before, after)
        self.assertEqual(blocked["cases"][1]["verdict"], "false-block")


class AvailabilityTests(unittest.TestCase):
    def payloads(self):
        return ({"sent": 8, "closed": 0}, {"status": 408}, {"status": 200},
                {"status": 503}, {"status": 504}, {"status": 200},
                {"CPUPerc": "1.0%", "MemUsage": "10MiB / 256MiB"},
                {"CPUPerc": "2.0%", "MemUsage": "21MiB / 256MiB"}, 0)

    def test_availability_suite_bounds_each_probe(self):
        metrics = {"response": "kunato_requests_total 42\n"
                               "kunato_upstream_timeouts_total 1\n"}
        result = judge_availability(*self.payloads(), metrics)
        self.assertTrue(result["passed"])
        self.assertEqual(result["notes"]["connection_cap_status"], 503)
        self.assertEqual(result["notes"]["upstream_timeouts"], 1)

    def test_availability_suite_rejects_an_unbounded_body(self):
        slow, _, slow_read, exhaustion, upstream, normal, before, after, restarts = self.payloads()
        result = judge_availability(slow, {"status": 200}, slow_read, exhaustion,
                                    upstream, normal, before, after, restarts)
        self.assertFalse(result["passed"])
        self.assertEqual(result["cases"][1]["verdict"], "failed")

    def test_availability_suite_requires_a_upstream_timeout(self):
        slow, slow_body, slow_read, exhaustion, _, normal, before, after, restarts = self.payloads()
        result = judge_availability(slow, slow_body, slow_read, exhaustion, {"status": 504},
                                    normal, before, after, restarts,
                                    {"response": "kunato_requests_total 10\n"})
        self.assertFalse(result["passed"])
        self.assertEqual(result["cases"][-1]["verdict"], "failed")

    def test_availability_suite_bounds_global_exhaustion(self):
        metrics = {"response": "kunato_requests_total 42\n"
                               "kunato_upstream_timeouts_total 1\n"}
        result = judge_availability(*self.payloads(), metrics,
                                    global_cap={"status": 503, "active_connections": 32})
        self.assertTrue(result["passed"])
        self.assertEqual(result["notes"]["global_cap_status"], 503)
        self.assertEqual(result["notes"]["global_active_connections"], 32)
        self.assertEqual([case["id"] for case in result["cases"]].count("global-connection-cap"), 1)

    def test_availability_suite_rejects_global_exhaustion_without_active_connections(self):
        metrics = {"response": "kunato_requests_total 42\n"
                               "kunato_upstream_timeouts_total 1\n"}
        result = judge_availability(*self.payloads(), metrics,
                                    global_cap={"status": 503, "active_connections": 8})
        self.assertFalse(result["passed"])
        case = next(case for case in result["cases"] if case["id"] == "global-connection-cap")
        self.assertEqual(case["verdict"], "inconclusive")


class ConnectTests(unittest.TestCase):
    def test_connect_suite_requires_a_connect_timeout_and_metric(self):
        metrics = {"response": "kunato_upstream_connect_errors_total 1\n"}
        result = judge_connect({"status": 502}, {},
                               {"MemUsage": "21MiB / 256MiB"}, 0, metrics)
        self.assertTrue(result["passed"])
        self.assertEqual(result["notes"]["connect_status"], 502)
        self.assertEqual(result["notes"]["upstream_connect_errors"], 1)

    def test_connect_suite_rejects_a_forwarded_request(self):
        metrics = {"response": "kunato_upstream_connect_errors_total 1\n"}
        result = judge_connect({"status": 200}, {},
                               {"MemUsage": "21MiB / 256MiB"}, 0, metrics)
        self.assertFalse(result["passed"])
        self.assertEqual(result["cases"][0]["verdict"], "failed")

    def test_connect_suite_requires_the_connect_error_metric(self):
        metrics = {"response": "kunato_upstream_connect_errors_total 0\n"}
        result = judge_connect({"status": 502}, {},
                               {"MemUsage": "21MiB / 256MiB"}, 0, metrics)
        self.assertFalse(result["passed"])
        self.assertEqual(result["cases"][1]["verdict"], "failed")


class BanTests(unittest.TestCase):
    def test_ban_recovery_requires_a_ban_and_a_recovered_source(self):
        metrics = {"response": "kunato_requests_total 12\nkunato_banned_total 1\n"}
        result = judge_ban_recovery(
            {"statuses": [200, 429, 429, 429], "recovery_status": 200},
            {"status": 200}, {}, {"MemUsage": "21MiB / 256MiB"}, 0, metrics)
        self.assertTrue(result["passed"])
        self.assertEqual(result["cases"][-1]["verdict"], "passed")

    def test_ban_recovery_fails_without_a_ban_or_recovery(self):
        metrics = {"response": "kunato_requests_total 12\nkunato_banned_total 0\n"}
        result = judge_ban_recovery(
            {"statuses": [200, 200], "recovery_status": 429},
            {"status": 200}, {}, {"MemUsage": "21MiB / 256MiB"}, 0, metrics)
        self.assertFalse(result["passed"])
        self.assertEqual(result["cases"][0]["verdict"], "failed")
        self.assertEqual(result["cases"][1]["verdict"], "failed")


class WebSocketTests(unittest.TestCase):
    def complete(self):
        return {"status": 101, "pong": True, "echo": "echo:fragmented", "closed": True}

    def test_websocket_lifecycle_checks_ping_fragments_and_close(self):
        result = judge_websocket_lifecycle(self.complete(), self.complete(),
                                           {"status": 200})
        self.assertTrue(result["passed"])
        self.assertEqual(result["notes"]["echo"], "echo:fragmented")

    def test_websocket_lifecycle_fails_closed_without_a_valid_control(self):
        result = judge_websocket_lifecycle({"status": 101, "error": "reset"},
                                           self.complete(), {"status": 200})
        self.assertFalse(result["passed"])
        self.assertEqual(result["cases"][0]["verdict"], "failed")
        self.assertEqual(result["cases"][1]["verdict"], "inconclusive")

    def test_websocket_lifecycle_rejects_a_false_block(self):
        result = judge_websocket_lifecycle(self.complete(), self.complete(),
                                           {"status": 429})
        self.assertFalse(result["passed"])
        self.assertEqual(result["cases"][-1]["verdict"], "false-block")

    def payloads(self):
        return (
            {"status": 101, "echo": "echo:<script>alert(1)</script>",
             "benign_echo": "echo:benign payload"},
            {"status": 101, "blocked": True, "close_code": 1008,
             "benign_echo": "echo:benign payload"},
        )

    def test_websocket_payload_inspection_requires_a_controlled_block(self):
        control, protected = self.payloads()
        result = judge_websocket_lifecycle(self.complete(), self.complete(),
                                           {"status": 200}, control, protected)
        self.assertTrue(result["passed"])
        self.assertEqual(result["notes"]["payload_close_code"], 1008)

    def test_websocket_payload_inspection_rejects_a_missed_block(self):
        control, protected = self.payloads()
        protected["blocked"] = False
        result = judge_websocket_lifecycle(self.complete(), self.complete(),
                                           {"status": 200}, control, protected)
        self.assertFalse(result["passed"])
        case = next(case for case in result["cases"] if case["id"] == "ws-payload-block")
        self.assertEqual(case["verdict"], "failed")

    def pushes(self):
        return (
            {"status": 101, "payload": "-----BEGIN RSA PRIVATE KEY-----"},
            {"status": 101, "blocked": True, "close_code": 1008,
             "benign": "benign push"},
        )

    def test_websocket_push_inspection_requires_a_controlled_delivery(self):
        control, protected = self.pushes()
        result = judge_websocket_lifecycle(self.complete(), self.complete(),
                                           {"status": 200}, None, None,
                                           control, protected)
        self.assertTrue(result["passed"])
        self.assertEqual(result["notes"]["push_close_code"], 1008)

    def test_websocket_push_inspection_rejects_a_missed_block(self):
        control, protected = self.pushes()
        protected["blocked"] = False
        result = judge_websocket_lifecycle(self.complete(), self.complete(),
                                           {"status": 200}, None, None,
                                           control, protected)
        self.assertFalse(result["passed"])
        case = next(case for case in result["cases"] if case["id"] == "ws-push-block")
        self.assertEqual(case["verdict"], "failed")


class ProtocolTests(unittest.TestCase):
    @staticmethod
    def case(case_id, expect, framing="reject", smuggled=None):
        case = {"id": case_id, "expect": expect, "interpretation": "test",
                "direct_framing": framing, "raw": "GET / HTTP/1.1\r\n\r\n"}
        if smuggled:
            case["smuggled_case"] = smuggled
        return case

    def judged(self, protected_extra=None, direct_smuggled=True):
        cases = [self.case("valid", "allow"),
                 self.case("smuggle", "block", "te", "smuggle-2")]
        controls = [{"id": "valid", "status": 200}, {"id": "smuggle", "status": 200}]
        results = [{"id": "valid", "status": 200}, {"id": "smuggle", "status": 400}]
        direct = {
            "reject": [{"event": "ready", "nonce": "a"},
                       {"event": "received", "nonce": "a", "case_id": "valid"},
                       {"event": "completed", "nonce": "a", "case_id": "valid"}],
            "te": [{"event": "ready", "nonce": "b"},
                   {"event": "received", "nonce": "b", "case_id": "smuggle"}]
            + ([{"event": "received", "nonce": "b", "case_id": "smuggle-2"}]
               if direct_smuggled else []),
        }
        protected = [{"event": "ready", "nonce": "c"},
                     {"event": "received", "nonce": "c", "case_id": "valid"},
                     {"event": "completed", "nonce": "c", "case_id": "valid"}]
        if protected_extra:
            protected.append({"event": "received", "nonce": "c", "case_id": protected_extra})
        return judge_protocol(cases, controls, results, direct, protected,
                              {"reject": "a", "te": "b"}, "c")

    def test_protocol_smuggling_requires_direct_second_request(self):
        result = self.judged()
        self.assertEqual([case["verdict"] for case in result["cases"]],
                         ["passed", "prevented"])
        self.assertTrue(result["passed"])

    def test_protocol_protected_smuggled_receipt_is_gap(self):
        result = self.judged(protected_extra="smuggle-2")
        self.assertEqual(result["cases"][1]["verdict"], "gap")
        self.assertFalse(result["passed"])

    def test_protocol_direct_without_smuggled_is_inconclusive(self):
        result = self.judged(direct_smuggled=False)
        self.assertEqual(result["cases"][1]["verdict"], "inconclusive")
        self.assertFalse(result["passed"])

    def test_protocol_requires_interpretation(self):
        cases = [{"id": "valid", "expect": "allow", "raw": "GET / HTTP/1.1\r\n\r\n"}]
        with self.assertRaises(ValueError):
            validate_protocol(cases)

    def test_read_jsonl_rejects_corrupted_json_event_line(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_text(
                '{"event": "ready", "nonce": "attempt"}\n'
                '{"event": "received"}{"event": "received"}\n'
            )
            with self.assertRaises(ValueError):
                read_jsonl(path)

    def test_multi_ip_relay_rejects_bare_lf_and_malformed_headers(self):
        import multi_ip_relay

        # Bare LF inside a header value could smuggle a spoofed X-Real-IP + blank line.
        smuggled = (
            b"GET / HTTP/1.1\r\n"
            b"Host: example.test\r\n"
            b"X-Smuggle: ok\nX-Real-IP: 1.2.3.4\n\r\n\r\n"
        )
        with self.assertRaises(ValueError):
            multi_ip_relay._parse_headers(smuggled)

        # Bare CR inside header value must be rejected.
        bare_cr = b"GET / HTTP/1.1\r\nHost: example.test\r\nX-Bad: a\rb\r\n\r\n"
        with self.assertRaises(ValueError):
            multi_ip_relay._parse_headers(bare_cr)

        # Obsolete header folding and invalid token names must be rejected.
        folded = b"GET / HTTP/1.1\r\nHost: example.test\r\n folded: v\r\n\r\n"
        with self.assertRaises(ValueError):
            multi_ip_relay._parse_headers(folded)

        bad_name = b"GET / HTTP/1.1\r\nX-Real-IP : 1.2.3.4\r\n\r\n"
        with self.assertRaises(ValueError):
            multi_ip_relay._parse_headers(bad_name)

        # Valid headers still parse cleanly.
        start, hdrs = multi_ip_relay._parse_headers(
            b"GET / HTTP/1.1\r\nHost: example.test\r\nX-Test: a\tb\r\n\r\n"
        )
        self.assertEqual(start, b"GET / HTTP/1.1")
        self.assertEqual(hdrs, [(b"Host", b"example.test"), (b"X-Test", b"a\tb")])

    def test_concurrent_origin_and_posture_emit_stay_valid_jsonl(self):
        import contextlib
        import importlib.util
        import io
        import os
        import threading
        import origin as lab_origin

        posture_path = Path(__file__).resolve().parents[1] / "fixtures/posture/app.py"
        spec = importlib.util.spec_from_file_location("lab_posture_app", posture_path)
        posture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(posture)

        old_nonce = os.environ.get("LAB_NONCE")
        os.environ["LAB_NONCE"] = "concurrency-nonce"
        try:
            for label, cls, extra in (
                ("origin", lab_origin.Recorder, {}),
                ("posture", posture.Handler, {}),
            ):
                cls.events = 0
                buf = io.StringIO()
                payload = "x" * 4096
                instance = cls.__new__(cls)
                barrier = threading.Barrier(8)

                def worker(idx):
                    barrier.wait()
                    for seq in range(25):
                        instance.emit("received", worker=idx, seq=seq, payload=payload, **extra)

                with contextlib.redirect_stdout(buf):
                    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
                    for t in threads:
                        t.start()
                    for t in threads:
                        t.join()

                with tempfile.TemporaryDirectory() as directory:
                    out = Path(directory) / f"{label}.jsonl"
                    out.write_text(buf.getvalue())
                    events = read_jsonl(out)
                self.assertEqual(len(events), 200, label)
                self.assertEqual(cls.events, 200, label)
                if label == "posture":
                    ids = [event["id"] for event in events]
                    self.assertEqual(sorted(ids), list(range(200)))
        finally:
            if old_nonce is None:
                os.environ.pop("LAB_NONCE", None)
            else:
                os.environ["LAB_NONCE"] = old_nonce


if __name__ == "__main__":
    unittest.main()
