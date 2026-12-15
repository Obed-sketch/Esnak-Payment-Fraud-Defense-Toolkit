"""Runnable demo of every module in the toolkit.

Run from the repository root:  python examples/demo.py
Everything here runs offline: DNS answers are faked with injected
resolvers so you can see the logic without touching the network.
"""

import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from esnak_payment_fraud import (  # noqa: E402
    agent_guardrails, ale_calculator, email_auth, invoice_analyzer,
    lookalike, payment_policy, tabletop, vendor_verification,
)


def demo_email_auth() -> None:
    print("=" * 70)
    print("1. EMAIL AUTHENTICATION (SPF / DKIM / DMARC)")
    print("=" * 70)
    fake_dns = {
        "acme-supplies.com": ["v=spf1 include:_spf.google.com ~all"],
        "google._domainkey.acme-supplies.com": ["v=DKIM1; k=rsa; p=MIGf..."],
        "_dmarc.acme-supplies.com": ["v=DMARC1; p=none; rua=mailto:dmarc@acme-supplies.com"],
    }
    report = email_auth.check_domain(
        "acme-supplies.com", resolver=lambda name: fake_dns.get(name, []))
    print(report.summary())
    print()


def demo_lookalike() -> None:
    print("=" * 70)
    print("2. LOOKALIKE DOMAINS")
    print("=" * 70)
    variants = lookalike.generate_variants("acme-supplies.com")
    print(f"Generated {len(variants)} lookalike variants of acme-supplies.com")
    fake_live = {"acme-supplies-secure.com", "acme-supplles.com"}
    live = lookalike.check_variants(
        variants,
        resolver=lambda d: ["203.0.113.10"] if d in fake_live else [])
    for result in live:
        print(f"  LIVE: {result.variant.domain} "
              f"({result.variant.technique}) -> {result.addresses}")
    print("  A resolving lookalike is registered and pointed at a server:")
    print("  monitor it, warn staff, consider takedown.")
    print()


def demo_vendor_verification() -> None:
    print("=" * 70)
    print("3. VENDOR BANK-DETAIL CHANGE WORKFLOW")
    print("=" * 70)
    workflow = vendor_verification.VendorChangeWorkflow(freeze_days=3)
    change = workflow.request_change(
        "Acme Supplies", "GB29 NWBK 6016 1331 9268 19",
        requested_by="ap.clerk", known_phone="+1-555-0100")
    print(f"Change {change.id} requested for {change.vendor_name}")
    try:
        workflow.record_callback(change.id, called_number="+1-555-9999",
                                 spoke_with="someone", verified_by="ap.lead")
    except vendor_verification.WorkflowError as exc:
        print(f"  Callback to a number from the email refused: {exc}")
    workflow.record_callback(change.id, called_number="+1-555-0100",
                             spoke_with="Acme accounts desk",
                             verified_by="ap.lead")
    print("  Callback to the number on file verified.")
    workflow.approve(change.id, approver="finance.mgr")
    workflow.approve(change.id, approver="controller")
    print("  Dual approval complete; freeze period running.")
    try:
        workflow.activate(change.id)
    except vendor_verification.WorkflowError as exc:
        print(f"  Early activation refused: {exc}")
    after_freeze = datetime.now(timezone.utc) + timedelta(days=4)
    workflow.activate(change.id, when=after_freeze)
    print(f"  Activated after freeze. State: {change.state.value}")
    print(f"  Audit log entries: {len(workflow.audit_log)}")
    print()


def demo_payment_policy() -> None:
    print("=" * 70)
    print("4. PAYMENT POLICY ENGINE (incl. deepfake code word)")
    print("=" * 70)
    policy = payment_policy.PaymentPolicy(code_word="blue-harbour")
    deepfake_attempt = payment_policy.PaymentRequest(
        amount=85_000, payee="Acquisition Target LLC",
        requested_by="finance.clerk", channel="video",
        approvers=["finance.mgr"], code_word_given=None)
    print("Video-call request, no code word:")
    print(" ", policy.evaluate(deepfake_attempt))
    closing_wire = payment_policy.PaymentRequest(
        amount=250_000, payee="Land Seller LLC", requested_by="clerk",
        channel="email", approvers=["finance.mgr", "controller"],
        payee_known_days=0, wiring_change_requested=True)
    print("Large closing wire, new payee, changed instructions:")
    print(" ", policy.evaluate(closing_wire))
    routine = payment_policy.PaymentRequest(
        amount=1_450, payee="Acme Supplies", requested_by="ap.clerk",
        channel="portal", payee_known_days=400)
    print("Routine supplier payment:")
    print(" ", policy.evaluate(routine))
    print()


def demo_invoice_analyzer() -> None:
    print("=" * 70)
    print("5. INVOICE EMAIL RED FLAGS")
    print("=" * 70)
    headers = {
        "From": "Acme Supplies <billing@acme-supplles.com>",
        "Reply-To": "payments@acme-supplies-secure.com",
        "Subject": "URGENT: Updated bank details - invoice due today",
        "Authentication-Results": "dmarc=fail spf=fail",
    }
    body = ("Dear customer,\n\nWe have changed our bank account. Please "
            "wire transfer the amount for invoice 8841 to the new bank "
            "account below immediately. Do not delay.\n\nAcme Supplies")
    result = invoice_analyzer.analyze_invoice(
        headers, body, expected_domain="acme-supplies.com",
        expected_invoice_prefix="INV-")
    print(result.summary())
    print()


def demo_agent_guardrails() -> None:
    print("=" * 70)
    print("6. AI AGENT PAYMENT GUARDRAILS")
    print("=" * 70)
    guard = agent_guardrails.AgentPaymentGuard(
        agent_id="ap-agent-1",
        allowed_payees={"Acme Supplies": "GB29 NWBK 6016 1331 9268 19"},
        per_transaction_limit=5_000, daily_limit=20_000,
        human_approval_threshold=2_500)
    print("Normal payment:",
          guard.authorize("Acme Supplies", "GB29NWBK60161331926819", 1_200).allowed)
    print("Redirected account:",
          guard.authorize("Acme Supplies", "GB00 EVIL 0000 0000 0000 00", 1_200).reasons[0])
    print("Above human threshold:",
          guard.authorize("Acme Supplies", "GB29NWBK60161331926819", 4_000).reasons[0])
    print("With human approval:",
          guard.authorize("Acme Supplies", "GB29NWBK60161331926819", 4_000,
                          human_approved_by="controller").allowed)
    guard.engage_kill_switch()
    print("Kill switch engaged:",
          guard.authorize("Acme Supplies", "GB29NWBK60161331926819", 100).reasons[0])
    print("Audit chain valid:", guard.verify_audit_chain(),
          f"({len(guard.audit_log)} records)")
    print()


def demo_ale() -> None:
    print("=" * 70)
    print("7. ALE MATH — pricing the safeguard")
    print("=" * 70)
    print(ale_calculator.dental_practice_example().summary())
    print()


def demo_tabletop() -> None:
    print("=" * 70)
    print("8. TABLETOP EXERCISES")
    print("=" * 70)
    print("Scenarios:", ", ".join(tabletop.list_scenarios()))
    scenario = tabletop.get_scenario("supplier-bank-change")
    result = scenario.score({
        "callback_to_known_number": True,
        "dual_approval_freeze": True,
        "separation_of_duties": True,
        "detection": False,
    })
    print(f"'{scenario.title}' sample score: "
          f"{result['earned']}/{result['max']} ({result['percent']}%)")
    print("Missed:", result["missed"])
    print()
    print("Run any scenario's facilitator guide with:")
    print("  tabletop.get_scenario('wiring-instructions-closing')"
          ".facilitator_guide()")


if __name__ == "__main__":
    demo_email_auth()
    demo_lookalike()
    demo_vendor_verification()
    demo_payment_policy()
    demo_invoice_analyzer()
    demo_agent_guardrails()
    demo_ale()
    demo_tabletop()
