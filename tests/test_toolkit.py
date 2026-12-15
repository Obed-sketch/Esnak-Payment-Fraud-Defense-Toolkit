"""Tests for the Esnak Payment Fraud Defense Toolkit.

Written with unittest so they run anywhere with no installs:
    python -m unittest discover -s tests
They also run under pytest if you have it:
    python -m pytest
"""

import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from esnak_payment_fraud import (  # noqa: E402
    agent_guardrails, ale_calculator, email_auth, invoice_analyzer,
    lookalike, payment_policy, tabletop, vendor_verification,
)
from esnak_payment_fraud.payment_policy import Outcome, PaymentRequest  # noqa: E402
from esnak_payment_fraud.vendor_verification import WorkflowError  # noqa: E402


class TestEmailAuth(unittest.TestCase):
    def test_strong_domain_scores_high(self):
        dns = {
            "example.com": ["v=spf1 include:_spf.google.com -all"],
            "google._domainkey.example.com": ["v=DKIM1; k=rsa; p=abc"],
            "_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:d@example.com"],
        }
        report = email_auth.check_domain(
            "example.com", resolver=lambda n: dns.get(n, []))
        self.assertEqual(report.score, 100)
        self.assertEqual(report.grade, "A")

    def test_missing_records_score_zero(self):
        report = email_auth.check_domain(
            "example.com", resolver=lambda n: [])
        self.assertEqual(report.score, 0)
        self.assertTrue(all(f.remediation for f in report.findings))

    def test_weak_dmarc_and_spf_warn(self):
        dns = {
            "example.com": ["v=spf1 include:_spf.google.com ~all"],
            "_dmarc.example.com": ["v=DMARC1; p=none"],
        }
        report = email_auth.check_domain(
            "example.com", resolver=lambda n: dns.get(n, []))
        statuses = {f.check: f.status for f in report.findings}
        self.assertEqual(statuses["SPF"], "warn")
        self.assertEqual(statuses["DMARC"], "warn")
        self.assertEqual(statuses["DKIM"], "fail")


class TestLookalike(unittest.TestCase):
    def test_generates_expected_techniques(self):
        variants = lookalike.generate_variants("esnak.com")
        domains = {v.domain for v in variants}
        techniques = {v.technique for v in variants}
        self.assertNotIn("esnak.com", domains)
        self.assertIn("esnak.co", domains)            # tld swap
        self.assertIn("esnak-secure.com", domains)    # affix
        self.assertTrue({"omission", "transposition", "homoglyph",
                         "tld-swap", "affix"} <= techniques)

    def test_check_variants_returns_only_live(self):
        variants = lookalike.generate_variants("esnak.com")
        live = lookalike.check_variants(
            variants,
            resolver=lambda d: ["203.0.113.1"] if d == "esnak.co" else [])
        self.assertEqual([r.variant.domain for r in live], ["esnak.co"])


class TestVendorVerification(unittest.TestCase):
    def setUp(self):
        self.wf = vendor_verification.VendorChangeWorkflow(freeze_days=3)
        self.change = self.wf.request_change(
            "Acme", "GB29...", requested_by="clerk",
            known_phone="+1-555-0100")

    def _verify_and_approve(self):
        self.wf.record_callback(self.change.id, "+1 (555) 0100",
                                "Acme desk", verified_by="lead")
        self.wf.approve(self.change.id, "mgr")
        self.wf.approve(self.change.id, "controller")

    def test_callback_must_use_number_on_file(self):
        with self.assertRaises(WorkflowError):
            self.wf.record_callback(self.change.id, "+1-555-9999",
                                    "someone", verified_by="lead")

    def test_requester_cannot_verify_or_approve(self):
        with self.assertRaises(WorkflowError):
            self.wf.record_callback(self.change.id, "+1-555-0100",
                                    "desk", verified_by="clerk")
        self.wf.record_callback(self.change.id, "+1-555-0100",
                                "desk", verified_by="lead")
        with self.assertRaises(WorkflowError):
            self.wf.approve(self.change.id, "clerk")

    def test_same_approver_twice_refused(self):
        self.wf.record_callback(self.change.id, "+1-555-0100",
                                "desk", verified_by="lead")
        self.wf.approve(self.change.id, "mgr")
        with self.assertRaises(WorkflowError):
            self.wf.approve(self.change.id, "mgr")

    def test_freeze_blocks_early_activation(self):
        self._verify_and_approve()
        with self.assertRaises(WorkflowError):
            self.wf.activate(self.change.id)
        later = datetime.now(timezone.utc) + timedelta(days=4)
        activated = self.wf.activate(self.change.id, when=later)
        self.assertEqual(activated.state.value, "active")
        self.assertGreaterEqual(len(self.wf.audit_log), 5)


class TestPaymentPolicy(unittest.TestCase):
    def setUp(self):
        self.policy = payment_policy.PaymentPolicy(code_word="blue-harbour")

    def test_deepfake_voice_request_denied_without_code_word(self):
        decision = self.policy.evaluate(PaymentRequest(
            amount=500, payee="X", requested_by="clerk", channel="video"))
        self.assertEqual(decision.outcome, Outcome.DENY)

    def test_code_word_allows_voice_request(self):
        decision = self.policy.evaluate(PaymentRequest(
            amount=500, payee="X", requested_by="clerk", channel="voice",
            code_word_given="Blue-Harbour"))
        self.assertEqual(decision.outcome, Outcome.ALLOW)

    def test_large_new_payee_escalates(self):
        decision = self.policy.evaluate(PaymentRequest(
            amount=250_000, payee="Land Seller", requested_by="clerk",
            approvers=["mgr"], payee_known_days=0,
            wiring_change_requested=True))
        self.assertEqual(decision.outcome, Outcome.ESCALATE)
        self.assertGreaterEqual(len(decision.reasons), 3)

    def test_routine_payment_allowed(self):
        decision = self.policy.evaluate(PaymentRequest(
            amount=900, payee="Acme", requested_by="clerk",
            channel="portal", payee_known_days=400))
        self.assertEqual(decision.outcome, Outcome.ALLOW)


class TestInvoiceAnalyzer(unittest.TestCase):
    def test_fraudulent_invoice_scores_high(self):
        result = invoice_analyzer.analyze_invoice(
            {"From": "billing@acme-supplles.com",
             "Reply-To": "pay@acme-secure.com",
             "Subject": "URGENT wire transfer",
             "Authentication-Results": "dmarc=fail"},
            "Dear customer, we changed our bank account. Wire transfer "
            "immediately to the new bank account below.",
            expected_domain="acme-supplies.com")
        self.assertGreaterEqual(result.score, 60)
        names = {f.name for f in result.flags}
        self.assertIn("lookalike-sender", names)
        self.assertIn("bank-change-request", names)

    def test_clean_invoice_scores_low(self):
        result = invoice_analyzer.analyze_invoice(
            {"From": "billing@acme-supplies.com",
             "Subject": "Invoice INV-1042 for March supplies"},
            "Hello Obed, invoice INV-1042 is attached, due in 30 days "
            "on the usual account. Thank you.",
            expected_domain="acme-supplies.com",
            expected_invoice_prefix="INV-")
        self.assertEqual(result.score, 0)


class TestAgentGuardrails(unittest.TestCase):
    def setUp(self):
        self.guard = agent_guardrails.AgentPaymentGuard(
            agent_id="ap-1",
            allowed_payees={"Acme": "GB29 NWBK 6016 1331 9268 19"},
            per_transaction_limit=5_000, daily_limit=6_000,
            human_approval_threshold=2_500)
        self.today = date(2026, 12, 15)

    def test_allowed_payment(self):
        d = self.guard.authorize("Acme", "GB29NWBK60161331926819", 1_000,
                                 today=self.today)
        self.assertTrue(d.allowed)

    def test_redirected_account_refused(self):
        d = self.guard.authorize("Acme", "GB00EVIL00000000000000", 1_000,
                                 today=self.today)
        self.assertFalse(d.allowed)

    def test_unknown_payee_refused(self):
        d = self.guard.authorize("Stranger", "GB29...", 100, today=self.today)
        self.assertFalse(d.allowed)

    def test_human_threshold_and_daily_limit(self):
        d = self.guard.authorize("Acme", "GB29NWBK60161331926819", 4_000,
                                 today=self.today)
        self.assertFalse(d.allowed)
        self.assertTrue(d.requires_human_approval)
        d = self.guard.authorize("Acme", "GB29NWBK60161331926819", 4_000,
                                 human_approved_by="controller",
                                 today=self.today)
        self.assertTrue(d.allowed)
        d = self.guard.authorize("Acme", "GB29NWBK60161331926819", 2_500,
                                 human_approved_by="controller",
                                 today=self.today)
        self.assertFalse(d.allowed)  # daily limit would be exceeded

    def test_kill_switch_and_audit_chain(self):
        self.guard.authorize("Acme", "GB29NWBK60161331926819", 100,
                             today=self.today)
        self.guard.engage_kill_switch()
        d = self.guard.authorize("Acme", "GB29NWBK60161331926819", 100,
                                 today=self.today)
        self.assertFalse(d.allowed)
        self.assertTrue(self.guard.verify_audit_chain())
        self.guard.audit_log[0].amount = 999_999  # tamper
        self.assertFalse(self.guard.verify_audit_chain())


class TestAleCalculator(unittest.TestCase):
    def test_video_example_numbers(self):
        result = ale_calculator.dental_practice_example()
        self.assertEqual(result.sle_before, 120_000)
        self.assertEqual(result.ale_before, 30_000)
        self.assertEqual(result.ale_after, 4_000)
        self.assertEqual(result.net_benefit, 14_000)
        self.assertEqual(result.residual_risk, 4_000)
        self.assertTrue(result.worth_it)

    def test_validation(self):
        with self.assertRaises(ValueError):
            ale_calculator.single_loss_expectancy(100, 1.5)


class TestTabletop(unittest.TestCase):
    def test_all_scenarios_complete(self):
        self.assertEqual(len(tabletop.list_scenarios()), 5)
        for scenario_id in tabletop.list_scenarios():
            scenario = tabletop.get_scenario(scenario_id)
            self.assertTrue(scenario.injects)
            self.assertTrue(scenario.expected_controls)
            self.assertEqual(scenario.max_score, 100)
            guide = scenario.facilitator_guide()
            self.assertIn(scenario.title, guide)

    def test_scoring(self):
        scenario = tabletop.get_scenario("deepfake-voice-approval")
        result = scenario.score({"code_word": True, "no_bypass": True})
        self.assertEqual(result["earned"], 60)
        self.assertEqual(result["percent"], 60)
        self.assertEqual(len(result["missed"]), 2)


if __name__ == "__main__":
    unittest.main()
