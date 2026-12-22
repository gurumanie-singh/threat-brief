from datetime import timedelta

from conftest import NOW

from scripts import vulns

RECORD = {"containers": {
    "cna": {"affected": [{"vendor": "Danfoss", "product": "AK-SM 8xxA"}],
            "metrics": [{"cvssV4_0": {"baseScore": 9.3}}, {"cvssV3_1": {"baseScore": 9.8}}]},
    "adp": [{"metrics": [{"other": {"type": "ssvc", "content": {"options": [{"Exploitation": "active"}]}}}]}],
}}
KEV = {"vulnerabilities": [{"cveID": "CVE-2026-1111", "vendorProject": "Acme", "product": "Box",
                            "dateAdded": "2026-12-20", "dueDate": "2027-01-10", "knownRansomwareCampaignUse": "Known"}]}


def fetch(url):
    return KEV if "known_exploited" in url else RECORD


def test_reads_score_product_and_attack_status():
    facts = vulns.refresh(["CVE-2026-1111"], {}, now=NOW, fetch=fetch)["CVE-2026-1111"]
    assert facts["score"] == 9.8 and facts["level"] == "critical"
    assert facts["exploited"] and facts["kev"]["due"] == "2027-01-10" and facts["kev"]["ransomware"]


def test_keeps_cached_facts_when_the_network_is_down():
    cached = vulns.refresh(["CVE-2026-1111"], {}, now=NOW, fetch=fetch)

    def down(url):
        raise OSError

    later = vulns.refresh(["CVE-2026-1111"], cached, now=NOW + timedelta(days=3), fetch=down)
    assert later["CVE-2026-1111"]["score"] == 9.8 and later["CVE-2026-1111"]["exploited"]


def test_record_address():
    assert vulns.cve_url("CVE-2026-129713").endswith("/cves/2026/129xxx/CVE-2026-129713.json")
    assert vulns.cve_url("CVE-2026-0042").endswith("/cves/2026/0xxx/CVE-2026-0042.json")
