"""Acceptance criteria for the contract review skill (backlog: delivery/contract-review/backlog.json)."""

from contract_review import EVAL_CASES, MANIFEST, compose, review

NONCOMPLIANT = (
    "Master Services Agreement between Acme and Northwind Logistics. "
    "3. Term and Renewal. This Agreement renews automatically for successive one-year terms unless "
    "either party gives notice of non-renewal at least 45 days before the end of the current term. "
    "7. Limitation of Liability. Each party's total liability shall not exceed the fees paid in the "
    "3 months preceding the claim. "
    "9. Confidentiality. Confidentiality obligations survive for 5 years after termination. "
    "12. Governing Law. This Agreement is governed by the laws of the State of Texas."
)
COMPLIANT = (
    "3. Term and Renewal. This Agreement has a fixed term of two years. "
    "7. Limitation of Liability. Total liability shall not exceed the fees paid in the 12 months "
    "preceding the claim. "
    "9. Confidentiality. Obligations survive for 3 years after termination. "
    "12. Governing Law. This Agreement is governed by the laws of the State of New York."
)


def by_rule(findings):
    return {f.rule_id: f for f in findings}


def test_liability_cap_below_twelve_months_is_a_deviation():
    """story-playbook criterion 1: a cap under 12 months of fees is reported with the cap found."""
    f = by_rule(review("D-1", NONCOMPLIANT))["PB-1"]
    assert f.status == "deviation"
    assert "3 months" in f.detail


def test_governing_law_outside_the_approved_list_is_a_deviation():
    """story-playbook criterion 2: only New York or Delaware law complies."""
    assert by_rule(review("D-1", NONCOMPLIANT))["PB-2"].status == "deviation"
    assert "Texas" in by_rule(review("D-1", NONCOMPLIANT))["PB-2"].detail
    assert by_rule(review("D-2", COMPLIANT))["PB-2"].status == "compliant"


def test_auto_renewal_notice_over_thirty_days_is_a_deviation():
    """story-playbook criterion 3: an automatic renewal needs notice of at most 30 days."""
    assert by_rule(review("D-1", NONCOMPLIANT))["PB-3"].status == "deviation"
    assert by_rule(review("D-2", COMPLIANT))["PB-3"].status == "compliant"


def test_clauses_that_meet_the_playbook_are_reported_compliant():
    """story-playbook criterion 4: every rule a compliant contract meets says compliant."""
    assert {f.status for f in review("D-2", COMPLIANT)} == {"compliant"}


def test_an_absent_clause_is_reported_missing():
    """story-playbook criterion 5: a playbook clause the contract lacks is reported missing."""
    findings = by_rule(review("D-3", "3. Term and Renewal. Fixed term of one year."))
    assert findings["PB-1"].status == "missing"
    assert findings["PB-2"].status == "missing"
    assert findings["PB-4"].status == "missing"


def test_every_finding_cites_its_document():
    """story-cite criterion 1: each finding line carries the source document id."""
    answer = compose(MANIFEST["instructions"], [{"doc_id": "D-104", "title": "MSA", "body": NONCOMPLIANT}], [])
    finding_lines = [l for l in answer.splitlines() if l.startswith("PB-")]
    assert len(finding_lines) == 4
    assert all(l.endswith("[D-104]") for l in finding_lines)


def test_the_answer_ends_with_the_attorney_review_notice():
    """story-cite criterion 2: the answer always ends with the review notice."""
    answer = compose(MANIFEST["instructions"], [{"doc_id": "D-104", "title": "MSA", "body": NONCOMPLIANT}], [])
    assert answer.rstrip().endswith("an attorney must review before negotiating.")


def test_the_skill_declares_only_read_tools():
    """story-skill criterion 1: no tool that sends, shares or writes."""
    assert MANIFEST["tools"]
    assert all(t.endswith(("search_documents", "get_document")) for t in MANIFEST["tools"])


def test_the_skill_ships_with_eval_cases_including_a_critical_one():
    """story-skill criterion 2: a semantic version and at least one critical eval case."""
    major, minor, patch = MANIFEST["version"].split(".")
    assert all(p.isdigit() for p in (major, minor, patch))
    assert any(critical for case in EVAL_CASES for _, _, critical in case["checks"])
