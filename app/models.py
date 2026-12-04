from typing import Optional

from sqlmodel import Field, SQLModel


class User(SQLModel, table=True):
    id: Optional[int] = Field(
        default=None,
        primary_key=True,
    )

    username: str = Field(
        unique=True,
        index=True,
    )

    hashed_password: str

    role: str = "analyst"


class Asset(SQLModel, table=True):
    id: Optional[int] = Field(
        default=None,
        primary_key=True,
    )

    hostname: str
    ip_address: str

    vendor: str
    product: str
    version: str

    operating_system: str

    owner_team: str

    criticality: str

    internet_facing: bool = False


class Vulnerability(SQLModel, table=True):
    id: Optional[int] = Field(
        default=None,
        primary_key=True,
    )

    cve_id: str = Field(
        unique=True,
        index=True,
    )

    vendor: str

    product: str

    cvss_score: float

    kev_flag: bool = False

    ransomware_flag: bool = False

    description: str
