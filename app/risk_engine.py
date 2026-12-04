def calculate_risk(
    cvss,
    kev,
    ransomware,
    internet_facing,
    criticality,
):
    score = float(cvss)

    if kev:
        score += 10

    if ransomware:
        score += 15

    if internet_facing:
        score += 10

    if criticality == "Critical":
        score += 5

    return score


def classify_risk(score):
    if score >= 30:
        return "CRITICAL"

    if score >= 20:
        return "HIGH"

    if score >= 10:
        return "MEDIUM"

    return "LOW"
