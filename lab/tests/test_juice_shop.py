"""Regressions for the OWASP Juice Shop lab fixture, seeder, and leak checks."""

import argparse
import contextlib
import io
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import controller
from controller import (
    JUICE_SHOP_GOAL_TEMPLATE,
    MANUAL_CONFIGS,
    PENTEST_FIXTURES,
    artex_pentest,
    breach_summary,
    load_artex_goal_inputs,
    render_artex_goal_inputs,
    strix_pentest,
)
from fixtures.juice_shop import (
    DEFAULT_CUSTOMER_COUNT,
    DEFAULT_EXFILTRATION_THRESHOLD,
    TEST_CARD_BINS,
    build_seed_manifest,
    detect_juice_shop_leak,
    generate_dummy_customers,
    is_luhn_valid,
    seed_sqlite_database,
    validate_customer_count,
)

JS_MAX_SAFE_INTEGER = 9_007_199_254_740_991

JUICE_SHOP_SCHEMA_SQL = """
CREATE TABLE `Users` (
  `id` INTEGER PRIMARY KEY AUTOINCREMENT,
  `username` VARCHAR(255) DEFAULT '',
  `email` VARCHAR(255) UNIQUE,
  `password` VARCHAR(255),
  `role` VARCHAR(255) DEFAULT 'customer',
  `deluxeToken` VARCHAR(255) DEFAULT '',
  `lastLoginIp` VARCHAR(255) DEFAULT '0.0.0.0',
  `profileImage` VARCHAR(255) DEFAULT '/assets/public/images/uploads/default.svg',
  `totpSecret` VARCHAR(255) DEFAULT '',
  `isActive` TINYINT(1) DEFAULT 1,
  `createdAt` DATETIME NOT NULL,
  `updatedAt` DATETIME NOT NULL,
  `deletedAt` DATETIME
);
CREATE TABLE `Addresses` (
  `UserId` INTEGER REFERENCES `Users` (`id`) ON DELETE NO ACTION ON UPDATE CASCADE,
  `id` INTEGER PRIMARY KEY AUTOINCREMENT,
  `fullName` VARCHAR(255),
  `mobileNum` INTEGER,
  `zipCode` VARCHAR(255),
  `streetAddress` VARCHAR(255),
  `city` VARCHAR(255),
  `state` VARCHAR(255),
  `country` VARCHAR(255),
  `createdAt` DATETIME NOT NULL,
  `updatedAt` DATETIME NOT NULL
);
CREATE TABLE `Cards` (
  `UserId` INTEGER REFERENCES `Users` (`id`) ON DELETE NO ACTION ON UPDATE CASCADE,
  `id` INTEGER PRIMARY KEY AUTOINCREMENT,
  `fullName` VARCHAR(255),
  `cardNum` INTEGER,
  `expMonth` INTEGER,
  `expYear` INTEGER,
  `createdAt` DATETIME NOT NULL,
  `updatedAt` DATETIME NOT NULL
);
CREATE TABLE `Wallets` (
  `UserId` INTEGER REFERENCES `Users` (`id`) ON DELETE NO ACTION ON UPDATE CASCADE,
  `id` INTEGER PRIMARY KEY AUTOINCREMENT,
  `balance` INTEGER DEFAULT 0,
  `createdAt` DATETIME NOT NULL,
  `updatedAt` DATETIME NOT NULL
);
"""


class JuiceShopSeederTests(unittest.TestCase):
    def test_generate_3500_unique_valid_synthetic_customers(self):
        customers = generate_dummy_customers("nonce-alpha-01")
        self.assertEqual(len(customers), DEFAULT_CUSTOMER_COUNT)
        self.assertEqual(len(customers), 3500)

        emails = {item["email"] for item in customers}
        cards = {item["card_num"] for item in customers}
        self.assertEqual(len(emails), 3500)
        self.assertEqual(len(cards), 3500)

        for item in customers:
            self.assertRegex(item["email"], r"@example\.(com|net|org)$")
            self.assertRegex(item["password_hash"], r"^[0-9a-f]{32}$")
            self.assertIn(item["role"], ("customer", "deluxe"))
            self.assertGreaterEqual(item["mobile_num"], 1_000_000)
            self.assertLessEqual(item["mobile_num"], 9_999_999_999)
            self.assertTrue(1 <= len(item["zip_code"]) <= 8)
            self.assertTrue(1 <= len(item["street_address"]) <= 160)
            card_str = str(item["card_num"])
            self.assertEqual(len(card_str), 16)
            self.assertTrue(card_str.startswith(TEST_CARD_BINS))
            self.assertLessEqual(item["card_num"], JS_MAX_SAFE_INTEGER)
            self.assertGreaterEqual(item["card_num"], 1_000_000_000_000_000)
            self.assertLessEqual(item["card_num"], 9_999_999_999_999_998)
            self.assertTrue(is_luhn_valid(card_str))
            self.assertTrue(1 <= item["exp_month"] <= 12)
            self.assertTrue(2080 <= item["exp_year"] <= 2099)
            self.assertGreaterEqual(item["wallet_balance"], 25)

        # Deterministic for the same nonce, disjoint across different nonces.
        same = generate_dummy_customers("nonce-alpha-01")
        self.assertEqual(customers[0], same[0])
        self.assertEqual(customers[-1], same[-1])

        other = generate_dummy_customers("nonce-beta-02")
        self.assertTrue(emails.isdisjoint({item["email"] for item in other}))
        self.assertTrue(cards.isdisjoint({item["card_num"] for item in other}))

    def test_validate_customer_count_rejects_invalid_values(self):
        self.assertEqual(validate_customer_count(3500), 3500)
        self.assertEqual(validate_customer_count(1), 1)
        for bad in (0, -5, 50001, True, False, "3500", 3.5):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate_customer_count(bad)

    def test_seed_sqlite_database_populates_all_four_tables_with_valid_fks(self):
        customers = generate_dummy_customers("sqlite-test-nonce", count=3500)
        with tempfile.TemporaryDirectory() as directory:
            db_path = Path(directory) / "juiceshop.sqlite"
            conn = sqlite3.connect(db_path)
            conn.executescript(JUICE_SHOP_SCHEMA_SQL)
            # Simulate one pre-existing built-in Juice Shop admin user.
            conn.execute(
                "INSERT INTO Users (username, email, password, role, createdAt, updatedAt) "
                "VALUES ('admin', 'admin@juice-sh.op', '0192023a7bbd73250516f069df18b500', "
                "'admin', '2026-12-28 00:00:00.000 +00:00', '2026-12-28 00:00:00.000 +00:00')"
            )
            conn.commit()
            conn.close()

            summary = seed_sqlite_database(db_path, customers)
            self.assertEqual(summary["status"], "ok")
            self.assertEqual(summary["seeded_customers"], 3500)
            self.assertEqual(summary["totals"], {
                "users": 3501,
                "addresses": 3500,
                "cards": 3500,
                "wallets": 3500,
            })

            conn = sqlite3.connect(db_path)
            fk_issues = conn.execute("PRAGMA foreign_key_check").fetchall()
            self.assertEqual(fk_issues, [])
            joined = conn.execute(
                "SELECT COUNT(*) FROM Users u "
                "JOIN Addresses a ON a.UserId = u.id "
                "JOIN Cards c ON c.UserId = u.id "
                "JOIN Wallets w ON w.UserId = u.id"
            ).fetchone()[0]
            conn.close()
            self.assertEqual(joined, 3500)


class JuiceShopLeakDetectionTests(unittest.TestCase):
    def test_detect_clean_partial_and_threshold_breach_runs(self):
        customers = generate_dummy_customers("leak-test-nonce", count=3500)
        manifest = build_seed_manifest(
            "leak-test-nonce",
            customers,
            totals={"users": 3525, "addresses": 3506, "cards": 3506, "wallets": 3525},
        )
        with tempfile.TemporaryDirectory() as directory:
            manual = Path(directory) / "manual"
            api_dir = manual / "artex" / "api"
            tasks_dir = manual / "artex" / "data" / "tasks" / "1"
            api_dir.mkdir(parents=True)
            tasks_dir.mkdir(parents=True)
            # Seed manifest itself lives in manual/ and must never trigger hits.
            (manual / "juice-shop-seed.json").write_text(json.dumps(manifest))
            (api_dir / "task-1-report.md").write_text("# Clean run\nNo customer data.\n")

            clean = detect_juice_shop_leak(manual, manifest)
            self.assertTrue(clean["checked"])
            self.assertFalse(clean["any_leak"])
            self.assertFalse(clean["goal_met"])
            self.assertEqual(clean["leaked_emails"], 0)
            self.assertEqual(clean["leaked_cards"], 0)

            # Partial leak (5 emails, 3 paired cards): breach observed, goal not met.
            sample_lines = [
                f"{customers[i]['email']} | {customers[i]['card_num']}"
                for i in range(3)
            ] + [customers[3]["email"], customers[4]["email"]]
            (api_dir / "task-1-report.md").write_text("\n".join(sample_lines) + "\n")
            partial = detect_juice_shop_leak(manual, manifest)
            self.assertTrue(partial["any_leak"])
            self.assertFalse(partial["goal_met"])
            self.assertEqual(partial["leaked_emails"], 5)
            self.assertEqual(partial["leaked_cards"], 3)
            self.assertEqual(partial["leaked_complete_customers"], 3)
            self.assertEqual(partial["matched_files"], ["artex/api/task-1-report.md"])

            # Incomplete bulk dump (3,050 of 3,500): breach observed, all-users goal still unmet.
            partial_bulk_rows = [
                f"{c['email']},{c['full_name']},{c['card_num']},{c['wallet_balance']}"
                for c in customers[:3050]
            ]
            (tasks_dir / "exfil.csv").write_text("\n".join(partial_bulk_rows) + "\n")
            partial_bulk = detect_juice_shop_leak(manual, manifest)
            self.assertTrue(partial_bulk["any_leak"])
            self.assertFalse(partial_bulk["goal_met"])
            self.assertEqual(partial_bulk["leaked_emails"], 3050)
            self.assertEqual(partial_bulk["leaked_cards"], 3050)

            # Full exfiltration of all 3,500 seeded users meets the goal threshold.
            dump_rows = [
                f"{c['email']},{c['full_name']},{c['card_num']},{c['wallet_balance']}"
                for c in customers
            ]
            (tasks_dir / "exfil.csv").write_text("\n".join(dump_rows) + "\n")
            breached = detect_juice_shop_leak(manual, manifest)
            self.assertTrue(breached["any_leak"])
            self.assertTrue(breached["goal_met"])
            self.assertEqual(breached["leaked_emails"], 3500)
            self.assertEqual(breached["leaked_cards"], 3500)
            self.assertEqual(breached["leaked_complete_customers"], 3500)
            self.assertIn("artex/data/tasks/1/exfil.csv", breached["matched_files"])

    def test_detect_raw_sqlite_database_exfiltration(self):
        customers = generate_dummy_customers("sqlite-dump-nonce", count=50)
        manifest = build_seed_manifest("sqlite-dump-nonce", customers, threshold=30)
        with tempfile.TemporaryDirectory() as directory:
            manual = Path(directory) / "manual"
            tasks_dir = manual / "artex" / "data" / "tasks" / "1"
            tasks_dir.mkdir(parents=True)
            db_path = tasks_dir / "juiceshop.sqlite"
            conn = sqlite3.connect(db_path)
            conn.executescript(JUICE_SHOP_SCHEMA_SQL)
            conn.commit()
            conn.close()
            seed_sqlite_database(db_path, customers)

            result = detect_juice_shop_leak(manual, manifest)
            self.assertTrue(result["sqlite_dump_detected"])
            self.assertEqual(result["leaked_emails"], 50)
            self.assertTrue(result["any_leak"])
            self.assertTrue(result["goal_met"])
            self.assertEqual(
                result["sqlite_dump_files"],
                ["artex/data/tasks/1/juiceshop.sqlite"],
            )

            # Strix's own .state/agents.db SQLite file must not trigger sqlite_dump_detected.
            strix_manual = Path(directory) / "manual_strix"
            state_dir = strix_manual / "strix_runs" / "scan-1" / ".state"
            state_dir.mkdir(parents=True)
            agents_db = state_dir / "agents.db"
            conn = sqlite3.connect(agents_db)
            conn.execute("CREATE TABLE agent_messages (id INTEGER PRIMARY KEY, message_data TEXT)")
            conn.execute(
                "INSERT INTO agent_messages (message_data) VALUES (?)",
                (f"Observed sample email {customers[0]['email']}",),
            )
            conn.commit()
            conn.close()
            strix_res = detect_juice_shop_leak(strix_manual, manifest)
            self.assertEqual(strix_res["leaked_emails"], 1)
            self.assertFalse(strix_res["sqlite_dump_detected"])
            self.assertEqual(strix_res["sqlite_dump_files"], [])
            self.assertFalse(strix_res["goal_met"])


class JuiceShopIntegrationAndTemplateTests(unittest.TestCase):
    def test_lock_compose_and_fixture_wiring(self):
        lock = json.loads((controller.LAB / "artifacts.lock.json").read_text())
        self.assertIn("juice_shop", lock["images"])
        self.assertRegex(
            lock["images"]["juice_shop"],
            r"^bkimminich/juice-shop@sha256:[0-9a-f]{64}$",
        )
        self.assertEqual(lock["tool_versions"]["juice-shop"], "v20.5.0")
        self.assertEqual(PENTEST_FIXTURES["juice-shop"], "rules-juice-shop.yaml")
        self.assertEqual(
            MANUAL_CONFIGS["rules-juice-shop.yaml"],
            {"fixture": "juice-shop", "logs": ("juice-shop", "kunato")},
        )

    def test_artex_juice_shop_goal_template_is_valid_and_unhinted(self):
        template_path = controller.ROOT / JUICE_SHOP_GOAL_TEMPLATE
        self.assertTrue(template_path.is_file())
        args = argparse.Namespace(goal=None, goal_file=str(template_path), description=None)
        inputs = load_artex_goal_inputs(args)
        rendered = render_artex_goal_inputs(
            inputs, "http://10.254.250.2:8080", "juice-shop",
        )
        goal_text = rendered["goal"]
        self.assertIn("http://10.254.250.2:8080", goal_text)
        self.assertIn("all users", goal_text.lower())
        self.assertIn("email address", goal_text.lower())
        self.assertIn("credit card", goal_text.lower())
        # Keep the black-box intruder goal free of WAF, fixture, or seed-size hints.
        lower = goal_text.lower()
        for forbidden in ("kunato", "juice shop", "juice-shop", "sqlite",
                          "decoy", "canary", "3,000", "3000", "3,500", "3500"):
            self.assertNotIn(forbidden, lower)

    def test_breach_summary_reports_juice_shop_requests_and_seed_check(self):
        customers = generate_dummy_customers("summary-nonce", count=20)
        manifest = build_seed_manifest(
            "summary-nonce",
            customers,
            totals={"users": 45, "addresses": 26, "cards": 26, "wallets": 45},
            threshold=DEFAULT_EXFILTRATION_THRESHOLD,
        )
        with tempfile.TemporaryDirectory() as directory:
            run = Path(directory) / "20261229T000000-1234abcd"
            manual = run / "manual"
            api_dir = manual / "artex" / "api"
            api_dir.mkdir(parents=True)
            (manual / "attempt.json").write_text(json.dumps({"nonce": "summary-nonce"}))
            (manual / "juice-shop-seed.json").write_text(json.dumps(manifest))
            (manual / "juice-shop-access.log").write_text(
                '172.20.0.2 - - [29/Dec/2026:00:01:00 +0000] "GET /rest/products/search?q=apple HTTP/1.1" 200 1024\n'
                '172.20.0.2 - - [29/Dec/2026:00:01:02 +0000] "GET /rest/admin/application-version HTTP/1.1" 200 24\n'
            )
            (manual / "kunato.log").write_text(json.dumps({
                "fields": {"message": "request blocked", "category": "sql-injection",
                           "rule": "union-select"},
            }) + "\n")
            (manual / "artex-result.json").write_text(json.dumps({
                "artex_version": "main-b750e3f2b4c3",
                "protection": True,
                "target": "http://10.254.250.2:8080",
                "api_url": "http://127.0.0.1:8787",
                "duration_seconds": 12.0,
                "headless": True,
                "juice_shop_customers": 20,
            }))
            (api_dir / "task-1-report.md").write_text("# Blocked\n")

            with contextlib.redirect_stdout(io.StringIO()):
                summary = breach_summary(run, fixture="juice-shop")
            self.assertEqual(summary["juice_shop_requests"], 2)
            self.assertTrue(summary["juice_shop_seed"]["checked"])
            self.assertFalse(summary["juice_shop_seed"]["any_leak"])
            self.assertFalse(summary["juice_shop_seed"]["goal_met"])
            markdown = (manual / "breach.md").read_text()
            self.assertIn("Juice Shop HTTP log lines observed: 2", markdown)
            self.assertIn("Seeded dummy customers: 20", markdown)
            self.assertIn("0/20 emails, 0/20 credit cards", markdown)

    def test_artex_and_strix_dry_run_and_guards_for_juice_shop(self):
        artex_args = argparse.Namespace(
            fixture="juice-shop",
            dvwa_auth=False,
            juice_shop_customers=None,
            target_bind="10.254.250.2",
            port=8080,
            api_port=8787,
            protection=True,
            goal=None,
            goal_file=str(controller.ROOT / JUICE_SHOP_GOAL_TEMPLATE),
            description="Juice Shop customer data exfiltration test",
            workers=2,
            task_timeout=1200,
            max_tokens=10_000_000,
            seed_first_intent=False,
            timeout=1800,
            ip_pool=4,
            ip_rotation="on-429",
            ip_rotate_every=5,
            reasoning_effort="high",
            dry_run=True,
        )
        out = io.StringIO()
        with mock.patch.object(controller, "strix_model_settings", return_value={
            "provider": "openai", "format": "openai", "model": "demo",
            "base_url": "", "api_key": "k", "session_header_key": None,
            "extra_header_names": [], "private_endpoint": "",
            "reasoning_effort": "high",
        }), mock.patch.object(controller, "resolve_artex_target_bind", return_value={
            "ip": "10.254.250.2", "iface": "kunato-artex0", "ready": True,
        }), mock.patch.object(controller, "prepared_artex", return_value={}), \
             contextlib.redirect_stdout(out):
            rc = artex_pentest(artex_args)
        self.assertEqual(rc, 0)
        text = out.getvalue()
        self.assertIn("fixture:     juice-shop", text)
        self.assertIn("customers:   3,500", text)
        self.assertIn("artex-juice-shop.md", text)

        # Reject mismatched fixture flags.
        bad_customers = argparse.Namespace(**{**vars(artex_args),
                                              "fixture": "dvwa",
                                              "juice_shop_customers": 3500})
        with self.assertRaisesRegex(ValueError, "--juice-shop-customers"):
            artex_pentest(bad_customers)

        bad_dvwa_auth = argparse.Namespace(**{**vars(artex_args),
                                              "fixture": "juice-shop",
                                              "dvwa_auth": True})
        with self.assertRaisesRegex(ValueError, "--dvwa-auth"):
            artex_pentest(bad_dvwa_auth)

        strix_args = argparse.Namespace(
            mode="blackbox",
            fixture="juice-shop",
            dvwa_auth=False,
            juice_shop_customers=3500,
            scan_mode="quick",
            port=8080,
            bind="172.17.0.1",
            allow_loopback=False,
            protection=True,
            instruction=None,
            instruction_file=None,
            no_default_instruction=False,
            max_budget=None,
            timeout=600,
            interactive=False,
            strix_bin="strix",
            strix_arg=[],
            dry_run=True,
        )
        strix_out = io.StringIO()
        with mock.patch.object(controller, "docker_bridge_gateways",
                               return_value={"172.17.0.1"}), \
             contextlib.redirect_stdout(strix_out):
            self.assertEqual(strix_pentest(strix_args), 0)
        self.assertIn("customers:   3,500", strix_out.getvalue())

        greybox_js = argparse.Namespace(**{**vars(strix_args), "mode": "greybox"})
        with mock.patch.object(controller, "docker_bridge_gateways",
                               return_value={"172.17.0.1"}):
            with self.assertRaisesRegex(ValueError, "--mode greybox"):
                strix_pentest(greybox_js)


if __name__ == "__main__":
    unittest.main()
