from pathlib import Path

Path("app/database.py").write_text(
"""import os
from dotenv import load_dotenv
from sqlmodel import SQLModel, create_engine

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./attack_surface.db")
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args)


def init_db() -> None:
SQLModel.metadata.create_all(engine)
""",
encoding="utf-8",
)

Path("app/risk_engine.py").write_text(
"""def calculate_risk(cvss, kev, ransomware, internet_facing, criticality):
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
""",
encoding="utf-8",
)

Path("app/correlator.py").write_text(
"""def correlate_asset(asset, vulnerabilities):
matches = []
for vuln in vulnerabilities:
    if (vuln.vendor or "").lower() == (asset.vendor or "").lower():
        matches.append(vuln)
return matches
""",
encoding="utf-8",
)

Path("app/api.py").write_text(
"""from typing import List
from fastapi import FastAPI, HTTPException
from sqlmodel import Session, select
from app.correlator import correlate_asset
from app.database import engine, init_db
from app.models import Asset, Vulnerability
from app.risk_engine import calculate_risk, classify_risk
from app.schemas import AssetCreate, AssetRead, AssetRiskResponse, VulnerabilityRead

app = FastAPI(title="Exposure Management Platform", version="1.0.0")


@app.on_event("startup")
def on_startup():
init_db()


@app.get("/")
def root():
return {"application": "Exposure Management Platform"}


@app.get("/health")
def health():
return {"status": "healthy"}


@app.get("/assets", response_model=List[AssetRead])
def get_assets():
with Session(engine) as session:
    return session.exec(select(Asset)).all()


@app.post("/assets", response_model=AssetRead, status_code=201)
def create_asset(payload: AssetCreate):
with Session(engine) as session:
    asset = Asset(**payload.model_dump())
    session.add(asset)
    session.commit()
    session.refresh(asset)
    return asset


@app.get("/vulnerabilities", response_model=List[VulnerabilityRead])
def get_vulnerabilities():
with Session(engine) as session:
    return session.exec(select(Vulnerability)).all()


@app.get("/vulnerabilities/kev", response_model=List[VulnerabilityRead])
def get_kev_vulnerabilities():
with Session(engine) as session:
    return session.exec(select(Vulnerability).where(Vulnerability.kev_flag == True)).all()


@app.get("/assets/{asset_id}/risk", response_model=AssetRiskResponse)
def get_asset_risk(asset_id: int):
with Session(engine) as session:
    asset = session.get(Asset, asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    vulns = session.exec(select(Vulnerability)).all()
    matches = correlate_asset(asset, vulns)
    if not matches:
        score = 0.0
    else:
        score = max(
            calculate_risk(
                v.cvss_score,
                v.kev_flag,
                v.ransomware_flag,
                asset.internet_facing,
                asset.criticality,
            )
            for v in matches
        )
    return AssetRiskResponse(
        asset_id=asset.id,
        hostname=asset.hostname,
        matched_cves=[v.cve_id for v in matches],
        risk_score=score,
        severity=classify_risk(score),
    )


@app.get("/dashboard")
def dashboard():
with Session(engine) as session:
    assets = session.exec(select(Asset)).all()
    vulns = session.exec(select(Vulnerability)).all()
    kev_count = sum(1 for v in vulns if v.kev_flag)
    ransomware_count = sum(1 for v in vulns if v.ransomware_flag)
    critical_assets = 0
    for asset in assets:
        matches = correlate_asset(asset, vulns)
        if matches:
            top_score = max(
                calculate_risk(
                    v.cvss_score,
                    v.kev_flag,
                    v.ransomware_flag,
                    asset.internet_facing,
                    asset.criticality,
                )
                for v in matches
            )
            if classify_risk(top_score) == "CRITICAL":
                critical_assets += 1
    return {
        "total_assets": len(assets),
        "total_vulnerabilities": len(vulns),
        "kev_vulnerabilities": kev_count,
        "ransomware_linked_vulnerabilities": ransomware_count,
        "critical_risk_assets": critical_assets,
    }
""",
encoding="utf-8",
)

print("WROTE_APP_FILES")
