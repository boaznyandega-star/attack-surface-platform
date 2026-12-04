from app.risk_engine import calculate_risk, classify_risk


def test_risk_calculation_and_classification():
    score = calculate_risk(9.8, kev=True, ransomware=True, internet_facing=True, criticality="Critical")
    assert score == 49.8
    assert classify_risk(score) == "CRITICAL"
    assert classify_risk(5.0) == "LOW"
