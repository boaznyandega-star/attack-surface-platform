from app.correlator import correlate_asset
from app.models import Asset, Vulnerability


def test_correlate_asset_matches_vendor_case_insensitive():
    asset = Asset(hostname="edge-fw-01", ip_address="10.0.0.1", vendor="Cisco", product="IOS XE", version="17.9", operating_system="IOS XE", owner_team="NetSec", criticality="Critical", internet_facing=True)
    vulns = [Vulnerability(cve_id="CVE-2023-20198", vendor="cisco", product="IOS XE", cvss_score=10.0, kev_flag=True, ransomware_flag=True, description="Web UI privilege escalation"), Vulnerability(cve_id="CVE-2024-0001", vendor="Microsoft", product="Windows", cvss_score=7.5, description="Other")]
    matches = correlate_asset(asset, vulns)
    assert len(matches) == 1
    assert matches[0].cve_id == "CVE-2023-20198"
