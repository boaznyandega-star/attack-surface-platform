from sqlmodel import Session, select

from app.cisa_client import fetch_kev
from app.database import engine
from app.models import Vulnerability


def sync_kev():
    items = fetch_kev()

    created = 0

    with Session(engine) as session:

        for item in items:

            cve_id = item.get("cveID")

            existing = session.exec(
                select(Vulnerability).where(
                    Vulnerability.cve_id == cve_id
                )
            ).first()

            if existing:
                continue

            vuln = Vulnerability(
                cve_id=cve_id,
                vendor=item.get(
                    "vendorProject",
                    "Unknown",
                ),
                product=item.get(
                    "product",
                    "Unknown",
                ),
                cvss_score=0.0,
                kev_flag=True,
                ransomware_flag=(
                    item.get(
                        "knownRansomwareCampaignUse",
                        ""
                    ).lower()
                    == "known"
                ),
                description=item.get(
                    "vulnerabilityName",
                    "",
                ),
            )

            session.add(vuln)
            created += 1

        session.commit()

    return created
