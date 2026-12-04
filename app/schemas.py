from typing import List

from pydantic import BaseModel


class AssetCreate(BaseModel):
    hostname: str
    ip_address: str

    vendor: str
    product: str
    version: str

    operating_system: str

    owner_team: str

    criticality: str

    internet_facing: bool = False


class AssetRead(AssetCreate):
    id: int


class VulnerabilityRead(BaseModel):
    id: int

    cve_id: str

    vendor: str

    product: str

    cvss_score: float

    kev_flag: bool

    ransomware_flag: bool

    description: str


class AssetRiskResponse(BaseModel):
    asset_id: int

    hostname: str

    matched_cves: List[str]

    risk_score: float

    severity: str


class TokenResponse(BaseModel):
    access_token: str

    token_type: str = "bearer"
