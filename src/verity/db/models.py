"""SQLAlchemy 2.0 ORM schema mirroring alembic/versions/0001_initial_schema_and_rls.sql."""
from datetime import date, datetime
from decimal import Decimal
import uuid

try:
    from sqlalchemy import BigInteger, Boolean, Date, DateTime, ForeignKey, Integer, Numeric, String, Text
    from sqlalchemy.dialects.postgresql import UUID as PGUUID
    from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
except ImportError:
    DeclarativeBase = None

if DeclarativeBase is not None:
    class Base(DeclarativeBase):
        pass

    class TenantORM(Base):
        __tablename__ = "tenants"
        id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
        business_name: Mapped[str] = mapped_column(String(128), nullable=False)
        is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    class ApiKeyORM(Base):
        __tablename__ = "api_keys"
        id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
        tenant_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("tenants.id"), nullable=False)
        key_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
        revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    class AuditRunORM(Base):
        __tablename__ = "audit_runs"
        id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
        tenant_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), ForeignKey("tenants.id"), nullable=False)
        period_start: Mapped[date] = mapped_column(Date, nullable=False)
        period_end: Mapped[date] = mapped_column(Date, nullable=False)
        total_orders_audited: Mapped[int] = mapped_column(Integer, nullable=False)
        total_leakage_idr: Mapped[Decimal] = mapped_column(Numeric(18, 2), nullable=False)
        status: Mapped[str] = mapped_column(String(32), nullable=False)
        fencing_token: Mapped[int] = mapped_column(BigInteger, nullable=False)
        evidence_bundle_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
        dispute_claim_csv: Mapped[str | None] = mapped_column(Text, nullable=True)
