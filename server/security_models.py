"""SQLAlchemy 2.0 models for the security foundation (Project 1, issues #9-#12).

These models are the persistence layer for authentication, RBAC, organisation
isolation, approved scan scopes, approvals, and the append-only audit log.

Design rules (see docs/RBAC.md and issue #2):
- Deny by default: every org-scoped query filters by ``organisation_id``.
- Sessions are stored server-side (revocable); only a SHA-256 hash of the
  session token is persisted, never the raw cookie value.
- Audit events are append-only: the API never updates or deletes rows here.
- Passwords are stored as werkzeug scrypt hashes, never in plaintext.

The engine factory reads ``SECURITY_DATABASE_URL`` (falling back to
``DATABASE_URL``) so production points at MySQL while local development and
the test suite can use SQLite without touching the prisma/MySQL stack that
backs the scanner features.
"""

from __future__ import annotations

import hashlib
import os
import secrets
from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    create_engine,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, sessionmaker

UTC = timezone.utc

ROLES = ("viewer", "operator", "admin")
SCAN_PROFILES = ("passive", "active", "intrusive")
SESSION_COOKIE = "iot_session"
SESSION_TTL_HOURS = 12


def utcnow() -> datetime:
    return datetime.now(tz=UTC)


class Base(DeclarativeBase):
    pass


class Organisation(Base):
    __tablename__ = "organisations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    users: Mapped[list["User"]] = relationship(back_populates="organisation")
    scopes: Mapped[list["ApprovedScope"]] = relationship(back_populates="organisation")


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    organisation_id: Mapped[int] = mapped_column(
        ForeignKey("organisations.id"), nullable=False, index=True
    )
    username: Mapped[str] = mapped_column(String(80), unique=True, nullable=False)
    # werkzeug scrypt hash — never store or log plaintext.
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    role: Mapped[str] = mapped_column(String(20), nullable=False, default="viewer")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    organisation: Mapped[Organisation] = relationship(back_populates="users")

    def set_password(self, raw: str) -> None:
        from werkzeug.security import generate_password_hash

        self.password_hash = generate_password_hash(raw)

    def check_password(self, raw: str) -> bool:
        from werkzeug.security import check_password_hash

        try:
            return check_password_hash(self.password_hash, raw)
        except ValueError:
            return False


class AuthSession(Base):
    """Server-side sessions: revocable, expiring, hashed token at rest."""

    __tablename__ = "auth_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    created_ip: Mapped[str] = mapped_column(String(64), nullable=False, default="unknown")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    @property
    def is_live(self) -> bool:
        now = utcnow()
        expires = self.expires_at if self.expires_at.tzinfo else self.expires_at.replace(tzinfo=UTC)
        revoked = self.revoked_at
        if revoked is not None and revoked.tzinfo is None:
            revoked = revoked.replace(tzinfo=UTC)
        return revoked is None and expires > now


    @staticmethod
    def new_token() -> str:
        """Return (raw_token, token_hash). Only the hash is ever stored."""
        raw = secrets.token_urlsafe(32)
        return raw, hashlib.sha256(raw.encode()).hexdigest()


class ApprovedScope(Base):
    """An explicitly approved network range an organisation may scan."""

    __tablename__ = "approved_scopes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    organisation_id: Mapped[int] = mapped_column(
        ForeignKey("organisations.id"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    # JSON list of CIDR strings, e.g. ["192.168.1.0/24", "10.0.0.5/32"]
    networks: Mapped[list] = mapped_column(JSON, nullable=False)
    # JSON list of permitted profiles for this scope, subset of SCAN_PROFILES
    allowed_profiles: Mapped[list] = mapped_column(JSON, nullable=False)
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    organisation: Mapped[Organisation] = relationship(back_populates="scopes")
    approvals: Mapped[list["ScanApproval"]] = relationship(back_populates="scope")


class ScanApproval(Base):
    """Explicit, expiring authorisation to run a (usually intrusive) profile
    against a scope. Granted by an administrator; audited on creation."""

    __tablename__ = "scan_approvals"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scope_id: Mapped[int] = mapped_column(
        ForeignKey("approved_scopes.id"), nullable=False, index=True
    )
    profile: Mapped[str] = mapped_column(String(20), nullable=False)
    approved_by_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    justification: Mapped[str] = mapped_column(Text, nullable=False, default="")
    granted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    scope: Mapped[ApprovedScope] = relationship(back_populates="approvals")

    @property
    def is_live(self) -> bool:
        now = utcnow()
        expires = self.expires_at if self.expires_at.tzinfo else self.expires_at.replace(tzinfo=UTC)
        revoked = self.revoked_at
        if revoked is not None and revoked.tzinfo is None:
            revoked = revoked.replace(tzinfo=UTC)
        return revoked is None and expires > now


class ScanRequest(Base):
    """A scan request that was validated against an approved scope."""

    __tablename__ = "scan_requests"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    organisation_id: Mapped[int] = mapped_column(
        ForeignKey("organisations.id"), nullable=False, index=True
    )
    scope_id: Mapped[int] = mapped_column(ForeignKey("approved_scopes.id"), nullable=False)
    profile: Mapped[str] = mapped_column(String(20), nullable=False)
    target_network: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="accepted")
    requested_by_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    approval_id: Mapped[int | None] = mapped_column(ForeignKey("scan_approvals.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AuditEvent(Base):
    """Append-only, attributable audit trail. Code only ever INSERTs here."""

    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    organisation_id: Mapped[int | None] = mapped_column(
        ForeignKey("organisations.id"), nullable=True, index=True
    )
    actor_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True, index=True)
    action: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    target: Mapped[str] = mapped_column(String(160), nullable=False, default="")
    # Redacted JSON payload (sensitive keys stripped before insert).
    detail: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    source_ip: Mapped[str] = mapped_column(String(64), nullable=False, default="unknown")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


def resolve_security_database_url() -> tuple[str, bool]:
    """Return (url, is_production). Prefers SECURITY_DATABASE_URL over DATABASE_URL.

    - production: must be set explicitly, otherwise we fail closed.
    - development: falls back to a local SQLite file that is gitignored.
    - ``mysql://`` URLs are translated to ``mysql+pymysql://`` so SQLAlchemy
      picks up the pure-python driver shipped in requirements.txt.
    """
    url = os.getenv("SECURITY_DATABASE_URL") or os.getenv("DATABASE_URL") or ""
    is_prod = os.getenv("FLASK_ENV", "development") == "production"
    if url:
        if url.startswith("mysql://"):
            url = url.replace("mysql://", "mysql+pymysql://", 1)
        return url, is_prod
    if is_prod:
        raise RuntimeError(
            "SECURITY_DATABASE_URL (or DATABASE_URL) must be set in production. "
            "See server/.env.example."
        )
    return "sqlite:///./security_dev.db", False


def make_engine(url: str):
    if url.startswith("sqlite"):
        return create_engine(url, connect_args={"check_same_thread": False})
    return create_engine(url, pool_pre_ping=True)


def make_session_factory(engine) -> sessionmaker:
    return sessionmaker(bind=engine, expire_on_commit=False)
