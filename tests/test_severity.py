"""CVSS versions must never be read as scores, and nothing is rated without a reason."""

import pytest

from scripts.severity import extract_cves, extract_cvss, level_for_score, rate


@pytest.mark.parametrize("text, score", [
    # The mistake that labelled a 10.0 as "low"
    ("Patches 39 Vulnerabilities, Including Two CVSS 3.1 Flaws Scoring 10.0", 10.0),
    ("3.1 9.8 CRITICAL CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H 4.0 9.3 CRITICAL CVSS:4.0/AV:N", 9.8),
    ("CVSS v3.1 base score of 7.5", 7.5),
    ("CVSSv4: 9.3", 9.3),
    ("CVSS 3.1 score of 5.3", 5.3),
    # Ordinary ways to write a score
    ("tracked as CVE-2026-145459 (CVSS score: 7.0), impacts", 7.0),
    ("CVSS 9.8", 9.8),
    ("(CVSS scores: 9.8 and 7.2)", 9.8),
    ("CVSS score of 4.0", 4.0),
    ("Another Critical 9.8-Rated Auth Bypass Flaw", 9.8),
    ("Critical ASP.NET Flaw (9.8) Enabling", 9.8),
    ("rated 9.8 out of 10 on the CVSS scale", 9.8),
    # Not scores at all
    ("CVSS 4.0", None),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N", None),
    ("scored 9/10 in reviews", None),
    ("version 3.1 released", None),
    ("", None),
])
def test_score(text, score):
    assert extract_cvss(text) == score


@pytest.mark.parametrize("score, level", [(10, "critical"), (9, "critical"), (8.9, "high"), (7, "high"), (6.9, "medium"), (4, "medium"), (3.9, "low")])
def test_bands(score, level):
    assert level_for_score(score) == level


def test_words_give_a_rating_only_when_they_describe_a_flaw():
    assert rate("Critical LiteLLM proxy flaws enable admin takeover")[0] == "critical"
    assert rate("TeamViewer urges customers to patch max severity RCE chain")[0] == "critical"
    assert rate("Hackers attack critical infrastructure operators")[0] is None
    assert rate("Yazio data breach exposes personal data")[0] is None


def test_cves_are_unique_and_upper_case():
    assert extract_cves("cve-2026-1234 and CVE-2026-1234, CVE-2026-99999") == ["CVE-2026-1234", "CVE-2026-99999"]
