def correlate_asset(asset, vulnerabilities):
    matches = []

    for vuln in vulnerabilities:
        if (
            (vuln.vendor or "").lower()
            == (asset.vendor or "").lower()
        ):
            matches.append(vuln)

    return matches
