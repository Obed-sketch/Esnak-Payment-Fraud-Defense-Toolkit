"""Esnak Payment Fraud Defense Toolkit.

Practical, runnable defenses against payment fraud — business email
compromise, fraudulent wiring instructions, fake invoices, deepfake
approvals and AI agents that pay — by Obed Mireku / Esnak.

Modules:
    email_auth          SPF / DKIM / DMARC checker and scorer
    lookalike           lookalike-domain generator and registration check
    vendor_verification bank-detail change workflow (callback, dual
                        approval, freeze, audit log)
    payment_policy      payment approval policy engine (thresholds,
                        code word, cooling-off, freeze)
    invoice_analyzer    invoice email red-flag scorer
    agent_guardrails    guardrails for AI agents that make payments
    ale_calculator      ALE math for pricing safeguards
    tabletop            payment-fraud tabletop exercise scenarios
"""

__version__ = "1.0.0"
__author__ = "Obed Mireku"
