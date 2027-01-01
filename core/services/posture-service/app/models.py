"""posture-service schema (DB seyalrun_posture).

Generic SQLAlchemy types only, so the same schema runs on PostgreSQL and MySQL
(libs/dbcore). host_id is inventory-service's host id — posture never invents
its own host identity, it annotates inventory's.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from libs.dbcore import Base
from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    Float,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSON
from sqlalchemy.orm import Mapped, mapped_column

# BIGINT on Postgres/MySQL, INTEGER on SQLite — autoincrement works on all three.
_BigId = BigInteger().with_variant(Integer(), "sqlite")


def _now() -> datetime:
    return datetime.now(UTC)


def _uuid() -> str:
    return str(uuid.uuid4())


class PostureHost(Base):
    __tablename__ = "posture_hosts"

    host_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    # linux | windows. Carried from day one so a Windows collector is new code,
    # not a migration.
    os_family: Mapped[str] = mapped_column(String(16), nullable=False, default="linux")
    distro: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    distro_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    distro_family: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    distro_version: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    kernel: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    arch: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    pkg_manager: Mapped[str] = mapped_column(String(16), nullable=False, default="")
    packages_installed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    pending_updates: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    security_updates: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    reboot_required: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    reboot_method: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    warnings: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    collected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Outcome of the most recent attempt: "" (none yet) | ok | failed.
    last_result: Mapped[str] = mapped_column(String(16), nullable=False, default="")
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    # idle | queued | running | awaiting_approval — the in-flight facts run, if any.
    collect_state: Mapped[str] = mapped_column(String(24), nullable=False, default="idle")
    last_job_run_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    last_requested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_requested_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)


class PostureInstalledPackage(Base):
    __tablename__ = "posture_installed_packages"
    __table_args__ = (Index("ix_posture_installed_host_name", "host_id", "name"),)

    id: Mapped[int] = mapped_column(_BigId, primary_key=True, autoincrement=True)
    host_id: Mapped[str] = mapped_column(String(36), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    version: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    arch: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    # Debian family: the source package and its version (advisories name
    # source packages). Empty on RPM hosts and on facts from before M2.
    source: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    source_version: Mapped[str] = mapped_column(String(255), nullable=False, default="")


class PosturePendingUpdate(Base):
    __tablename__ = "posture_pending_updates"
    __table_args__ = (Index("ix_posture_pending_host", "host_id"),)

    id: Mapped[int] = mapped_column(_BigId, primary_key=True, autoincrement=True)
    host_id: Mapped[str] = mapped_column(String(36), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    arch: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    current: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    available: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    security: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    source: Mapped[str] = mapped_column(String(128), nullable=False, default="")


class FeedSnapshot(Base):
    """One imported, signature-verified feed bundle. Immutable once ready:
    nothing updates its rows; a newer bundle is a new snapshot."""

    __tablename__ = "posture_feed_snapshots"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    version: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    generated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    imported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    imported_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    imported_by_name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    signed_by_key: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    bundle_sha256: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    manifest: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    # importing | ready | failed. Only a ready snapshot can be activated.
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="importing")
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    # {"osv": {"entries": n, "rows": m}, ...}
    stats: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    activated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    activated_by: Mapped[str | None] = mapped_column(String(36), nullable=True)


class FeedOsv(Base):
    __tablename__ = "posture_feed_osv"
    __table_args__ = (
        Index("ix_posture_osv_snap_pkg", "snapshot_id", "ecosystem", "package"),
        Index("ix_posture_osv_snap_cve", "snapshot_id", "cve_id"),
    )

    id: Mapped[int] = mapped_column(_BigId, primary_key=True, autoincrement=True)
    snapshot_id: Mapped[str] = mapped_column(String(36), nullable=False)
    vuln_id: Mapped[str] = mapped_column(String(128), nullable=False)
    cve_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    ecosystem: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    package: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    range_type: Mapped[str] = mapped_column(String(16), nullable=False, default="")
    introduced: Mapped[str | None] = mapped_column(String(255), nullable=True)
    fixed: Mapped[str | None] = mapped_column(String(255), nullable=True)
    last_affected: Mapped[str | None] = mapped_column(String(255), nullable=True)
    severity: Mapped[str | None] = mapped_column(String(32), nullable=True)
    modified: Mapped[str | None] = mapped_column(String(40), nullable=True)
    cvss: Mapped[float | None] = mapped_column(Float, nullable=True)
    summary: Mapped[str | None] = mapped_column(String(255), nullable=True)


class FeedEpss(Base):
    __tablename__ = "posture_feed_epss"
    __table_args__ = (Index("ix_posture_epss_snap_cve", "snapshot_id", "cve_id"),)

    id: Mapped[int] = mapped_column(_BigId, primary_key=True, autoincrement=True)
    snapshot_id: Mapped[str] = mapped_column(String(36), nullable=False)
    cve_id: Mapped[str] = mapped_column(String(32), nullable=False)
    score: Mapped[float] = mapped_column(Float, nullable=False)
    percentile: Mapped[float] = mapped_column(Float, nullable=False)


class FeedKev(Base):
    __tablename__ = "posture_feed_kev"
    __table_args__ = (Index("ix_posture_kev_snap_cve", "snapshot_id", "cve_id"),)

    id: Mapped[int] = mapped_column(_BigId, primary_key=True, autoincrement=True)
    snapshot_id: Mapped[str] = mapped_column(String(36), nullable=False)
    cve_id: Mapped[str] = mapped_column(String(32), nullable=False)
    date_added: Mapped[str | None] = mapped_column(String(10), nullable=True)
    due_date: Mapped[str | None] = mapped_column(String(10), nullable=True)
    ransomware: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    vendor: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    product: Mapped[str] = mapped_column(String(255), nullable=False, default="")


class FeedOval(Base):
    __tablename__ = "posture_feed_oval"
    __table_args__ = (
        Index("ix_posture_oval_snap_pkg", "snapshot_id", "package"),
        Index("ix_posture_oval_snap_cve", "snapshot_id", "cve_id"),
    )

    id: Mapped[int] = mapped_column(_BigId, primary_key=True, autoincrement=True)
    snapshot_id: Mapped[str] = mapped_column(String(36), nullable=False)
    definition_id: Mapped[str] = mapped_column(String(128), nullable=False)
    cve_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    platform: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    package: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    fixed_version: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    severity: Mapped[str | None] = mapped_column(String(32), nullable=True)
    cvss: Mapped[float | None] = mapped_column(Float, nullable=True)
    summary: Mapped[str | None] = mapped_column(String(255), nullable=True)


# ── M2: findings ─────────────────────────────────────────────────────────────

class PostureFinding(Base):
    """One vulnerability on one host. Dedupe key (host_id, cve_id, package)."""

    __tablename__ = "posture_findings"
    __table_args__ = (
        UniqueConstraint("host_id", "cve_id", "package", name="uq_posture_finding_key"),
        Index("ix_posture_findings_status_risk", "status", "risk_score"),
        Index("ix_posture_findings_host_status", "host_id", "status"),
        Index("ix_posture_findings_cve", "cve_id"),
        Index("ix_posture_findings_last_seen", "last_seen"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    host_id: Mapped[str] = mapped_column(String(36), nullable=False)
    cve_id: Mapped[str] = mapped_column(String(64), nullable=False)
    package: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    installed_version: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    fixed_version: Mapped[str | None] = mapped_column(String(255), nullable=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="unknown")
    cvss: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_percentile: Mapped[float | None] = mapped_column(Float, nullable=True)
    kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    sources: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    references: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    # open | fixed | accepted
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="open")
    status_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    fixed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)


class PostureFindingEvent(Base):
    """A finding's history: detected, reported by another scanner, fixed,
    reopened, status changes. Written on changes only, never per sighting."""

    __tablename__ = "posture_finding_events"
    __table_args__ = (Index("ix_posture_finding_events_finding", "finding_id", "at"),)

    id: Mapped[int] = mapped_column(_BigId, primary_key=True, autoincrement=True)
    finding_id: Mapped[str] = mapped_column(String(36), nullable=False)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    event: Mapped[str] = mapped_column(String(64), nullable=False)
    by: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    details: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)


class PostureScan(Base):
    """One scanner run: a native match of one host, or one imported file."""

    __tablename__ = "posture_scans"
    __table_args__ = (Index("ix_posture_scans_scanner_started", "scanner", "started_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scanner: Mapped[str] = mapped_column(String(64), nullable=False)
    kind: Mapped[str] = mapped_column(String(16), nullable=False, default="import")  # import | native
    host_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    filename: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # running | ok | failed | skipped
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="running")
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    findings_created: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    findings_updated: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    findings_fixed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    unmatched: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    requested_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    requested_by_name: Mapped[str] = mapped_column(String(200), nullable=False, default="")


class PostureUnmatched(Base):
    """Results for a host posture could not correlate to inventory. Kept until
    an admin assigns them to a host; never dropped."""

    __tablename__ = "posture_unmatched"
    __table_args__ = (Index("ix_posture_unmatched_status_received", "status", "received_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(String(36), nullable=False)
    scanner: Mapped[str] = mapped_column(String(64), nullable=False)
    reported_host: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    reported_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    reported_ref: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    cve_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    # pending | assigned
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    assigned_host_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    assigned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    assigned_by: Mapped[str | None] = mapped_column(String(36), nullable=True)


class PostureUnmatchedItem(Base):
    __tablename__ = "posture_unmatched_items"
    __table_args__ = (Index("ix_posture_unmatched_items_parent", "unmatched_id"),)

    id: Mapped[int] = mapped_column(_BigId, primary_key=True, autoincrement=True)
    unmatched_id: Mapped[str] = mapped_column(String(36), nullable=False)
    cve_id: Mapped[str] = mapped_column(String(64), nullable=False)
    package: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    installed_version: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    fixed_version: Mapped[str | None] = mapped_column(String(255), nullable=True)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    cvss: Mapped[float | None] = mapped_column(Float, nullable=True)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    references: Mapped[list] = mapped_column(JSON, nullable=False, default=list)


# ── M3/M4: packages and patch rollouts ───────────────────────────────────────

class PatchRepo(Base):
    """An internal mirror SeyalRun writes to the hosts of some groups. Always signed."""

    __tablename__ = "posture_patch_repos"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    slug: Mapped[str] = mapped_column(String(40), nullable=False, unique=True)
    family: Mapped[str] = mapped_column(String(8), nullable=False)          # deb | rpm | zypp
    base_url: Mapped[str] = mapped_column(String(500), nullable=False)
    suite: Mapped[str] = mapped_column(String(80), nullable=False, default="")
    components: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    gpg_key: Mapped[str] = mapped_column(Text, nullable=False)
    group_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    # The package proxy the mirror is reached through; None = direct.
    proxy_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    editor_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)


class PatchProxy(Base):
    """An HTTP(S) proxy the hosts' package manager (apt, dnf/yum, zypper) goes through.
    Hosts in group_ids or matching tag_selectors use it by default; a rollout may
    override it. mode keep = the setting stays on the host; rollout = written for a
    rollout and removed after it."""

    __tablename__ = "posture_patch_proxies"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(40), nullable=False, unique=True)
    url: Mapped[str] = mapped_column(String(500), nullable=False)
    families: Mapped[list] = mapped_column(JSON, nullable=False, default=list)      # apt | dnf | zypper
    no_proxy: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    # A username/password credential in the SeyalRun vault (inventory-service); None = no login.
    credential_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    mode: Mapped[str] = mapped_column(String(16), nullable=False, default="keep")   # keep | rollout
    group_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    tag_selectors: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    editor_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)


class PackageOp(Base):
    """One package operation an admin asked for on one host, outside a rollout."""

    __tablename__ = "posture_package_ops"
    __table_args__ = (Index("ix_posture_pkgops_host", "host_id", "created_at"),
                      Index("ix_posture_pkgops_status", "status"))

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    host_id: Mapped[str] = mapped_column(String(36), nullable=False)
    op: Mapped[str] = mapped_column(String(20), nullable=False)
    args: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    # queued | running | awaiting_approval | ok | failed
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="queued")
    job_run_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    result: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    requested_by: Mapped[str] = mapped_column(String(36), nullable=False)
    requested_by_name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class PatchWindow(Base):
    __tablename__ = "posture_patch_windows"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(200), nullable=False, unique=True)
    timezone: Mapped[str] = mapped_column(String(64), nullable=False, default="Asia/Kolkata")
    days: Mapped[list] = mapped_column(JSON, nullable=False, default=list)  # 0 = Monday
    start: Mapped[str] = mapped_column(String(5), nullable=False)
    duration_minutes: Mapped[int] = mapped_column(Integer, nullable=False)
    # The servers this window covers (groups include child groups). A server belongs
    # to at most one window.
    group_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    editor_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)


class PatchBaseline(Base):
    """Reusable rollout settings. A rollout freezes a copy; editing a baseline never
    changes a rollout that already exists."""

    __tablename__ = "posture_patch_baselines"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(200), nullable=False, unique=True)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    group_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    config: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    editor_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)


class PatchRollout(Base):
    __tablename__ = "posture_rollouts"
    __table_args__ = (Index("ix_posture_rollouts_status", "status"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    baseline_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    # pending_approval | rejected | approved | running | paused | halted | completed | cancelled
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending_approval")
    status_reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # Frozen at creation; plan_hash is what an approver signs off on.
    plan: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    plan_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    current_wave: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    soak_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    waiting: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    created_by: Mapped[str] = mapped_column(String(36), nullable=False)
    created_by_name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    accountable_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    approved_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    approved_by_name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    feed_version: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class RolloutHost(Base):
    __tablename__ = "posture_rollout_hosts"
    __table_args__ = (
        UniqueConstraint("rollout_id", "host_id", name="uq_posture_rollout_host"),
        # A host is in at most one live rollout: set while live, NULL after (NULLs
        # do not collide on PostgreSQL or MySQL).
        UniqueConstraint("active_host_id", name="uq_posture_rollout_active_host"),
        Index("ix_posture_rollout_hosts_status", "status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    rollout_id: Mapped[str] = mapped_column(String(36), nullable=False)
    host_id: Mapped[str] = mapped_column(String(36), nullable=False)
    active_host_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    wave: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # pending | running | done | failed | skipped | cancelled | rolled_back
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    step: Mapped[str] = mapped_column(String(24), nullable=False, default="")
    step_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    attempt: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    error: Mapped[str] = mapped_column(Text, nullable=False, default="")
    drained: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    maintenance_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    changed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # {step: {"run_id", "status", "tries", "at"}}
    runs: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    # {"snapshot_before", "snapshot_after", "problems_before", "changes", "held", "reboot"}
    data: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    checks: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class RolloutEvent(Base):
    __tablename__ = "posture_rollout_events"
    __table_args__ = (Index("ix_posture_rollout_events", "rollout_id", "id"),)

    id: Mapped[int] = mapped_column(_BigId, primary_key=True, autoincrement=True)
    rollout_id: Mapped[str] = mapped_column(String(36), nullable=False)
    host_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    event: Mapped[str] = mapped_column(String(64), nullable=False)
    by: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    detail: Mapped[str] = mapped_column(Text, nullable=False, default="")


# ── M5: server policy ────────────────────────────────────────────────────────

class Policy(Base):
    """A named desired state for Linux hosts. Its content lives in versions; host
    groups are assigned to the policy and always get its CURRENT version."""

    __tablename__ = "posture_policies"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(200), nullable=False, unique=True)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # report: drift waits for an admin's Fix | auto_fix: a check that finds drift asks for the fix itself
    drift_action: Mapped[str] = mapped_column(String(16), nullable=False, default="report")
    current_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_by: Mapped[str] = mapped_column(String(36), nullable=False)
    created_by_name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    editor_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)


class PolicyVersion(Base):
    """Immutable. An edit adds a version; nothing ever updates one."""

    __tablename__ = "posture_policy_versions"
    __table_args__ = (UniqueConstraint("policy_id", "version", name="uq_posture_policy_version"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    policy_id: Mapped[str] = mapped_column(String(36), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    content: Mapped[dict] = mapped_column(JSON, nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    drift_action: Mapped[str] = mapped_column(String(16), nullable=False, default="report")
    note: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_by: Mapped[str] = mapped_column(String(36), nullable=False)
    created_by_name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class PolicyAssignment(Base):
    """policy ↔ host group. A group covers its child groups (host tree)."""

    __tablename__ = "posture_policy_assignments"
    __table_args__ = (UniqueConstraint("policy_id", "group_id", name="uq_posture_policy_assignment"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    policy_id: Mapped[str] = mapped_column(String(36), nullable=False)
    group_id: Mapped[str] = mapped_column(String(36), nullable=False)
    created_by: Mapped[str] = mapped_column(String(36), nullable=False)
    created_by_name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class PolicyHost(Base):
    """The last check of one host against one policy."""

    __tablename__ = "posture_policy_hosts"
    __table_args__ = (UniqueConstraint("policy_id", "host_id", name="uq_posture_policy_host"),
                      Index("ix_posture_policy_hosts_status", "status"))

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    policy_id: Mapped[str] = mapped_column(String(36), nullable=False)
    host_id: Mapped[str] = mapped_column(String(36), nullable=False)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    # unknown | compliant | drift | error
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="unknown")
    version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    # [{section, key, status, expected, actual, note}]: drift, errors and warnings only
    items: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    unmanaged: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    error: Mapped[str] = mapped_column(Text, nullable=False, default="")
    checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    applied_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class PolicyRequest(Base):
    """An apply or fix someone (or auto-fix) asked for, on some hosts. An admin's is
    approved at once; anyone else's waits for an admin. Bound to one version's hash."""

    __tablename__ = "posture_policy_requests"
    __table_args__ = (Index("ix_posture_policy_requests_status", "status"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    policy_id: Mapped[str] = mapped_column(String(36), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)          # apply | fix | auto_fix
    host_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    # pending_approval | approved | rejected | cancelled | done
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending_approval")
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    requested_by: Mapped[str] = mapped_column(String(36), nullable=False)
    requested_by_name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    accountable_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    approved_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    approved_by_name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    decided_reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class PolicyRun(Base):
    """One policy_check or policy_apply run on one host."""

    __tablename__ = "posture_policy_runs"
    __table_args__ = (Index("ix_posture_policy_runs_status", "status", "not_before"),
                      Index("ix_posture_policy_runs_host", "policy_id", "host_id", "created_at"))

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    policy_id: Mapped[str] = mapped_column(String(36), nullable=False)
    host_id: Mapped[str] = mapped_column(String(36), nullable=False)
    request_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    kind: Mapped[str] = mapped_column(String(8), nullable=False)            # check | apply
    # manual | nightly | after_apply | apply
    trigger: Mapped[str] = mapped_column(String(16), nullable=False, default="manual")
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    # scheduled | queued | awaiting_approval | running | ok | failed | cancelled
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="scheduled")
    not_before: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    job_run_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    tries: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    requested_by: Mapped[str] = mapped_column(String(36), nullable=False)
    requested_by_name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    result: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    error: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class PolicyEvent(Base):
    """History: edits, assignments, requests, approvals, status changes, applies."""

    __tablename__ = "posture_policy_events"
    __table_args__ = (Index("ix_posture_policy_events", "policy_id", "id"),)

    id: Mapped[int] = mapped_column(_BigId, primary_key=True, autoincrement=True)
    policy_id: Mapped[str] = mapped_column(String(36), nullable=False)
    host_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    event: Mapped[str] = mapped_column(String(64), nullable=False)
    by: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    detail: Mapped[str] = mapped_column(Text, nullable=False, default="")


# ── 4.3: compliance ──────────────────────────────────────────────────────────

class BenchmarkContent(Base):
    """The rules of one benchmark + profile as a scan file described them, in rule-id order:
    [[rule id, title, severity, [[kind, number], ...]], ...]. Shared by every run with the
    same content. Mapped to controls when read (libs/compliance.map_rule)."""

    __tablename__ = "posture_benchmark_contents"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    benchmark_id: Mapped[str] = mapped_column(String(255), nullable=False)
    rules: Mapped[list] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class BenchmarkRun(Base):
    """One imported scan of one host. The newest evaluated_at per host + benchmark +
    profile is the current one; importing an older file never replaces it."""

    __tablename__ = "posture_benchmark_runs"
    __table_args__ = (UniqueConstraint("host_id", "sha256", name="uq_posture_benchmark_run_file"),
                      Index("ix_posture_benchmark_runs_host", "host_id", "evaluated_at"))

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    host_id: Mapped[str] = mapped_column(String(36), nullable=False)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    content_id: Mapped[str] = mapped_column(String(36), nullable=False)
    benchmark_id: Mapped[str] = mapped_column(String(255), nullable=False)
    benchmark_version: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    profile_id: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    profile_title: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    level: Mapped[int | None] = mapped_column(Integer, nullable=True)
    tool: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    target: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    evaluated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    counts: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    # one letter per rule of the content, in its order (compliance_engine.LETTERS)
    results: Mapped[str] = mapped_column(Text, nullable=False)
    imported_by: Mapped[str] = mapped_column(String(36), nullable=False)
    imported_by_name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    imported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class ComplianceScope(Base):
    """framework ↔ host group: the hosts a framework applies to. No row = every Linux host."""

    __tablename__ = "posture_compliance_scopes"
    __table_args__ = (UniqueConstraint("framework", "group_id", name="uq_posture_compliance_scope"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    framework: Mapped[str] = mapped_column(String(300), nullable=False)
    group_id: Mapped[str] = mapped_column(String(36), nullable=False)
    created_by: Mapped[str] = mapped_column(String(36), nullable=False)
    created_by_name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class ComplianceRecord(Base):
    """What a person recorded on one control: its owner, that it does not apply, an attestation
    or an exception. Never deleted: a replaced or withdrawn one is ended and stays as history."""

    __tablename__ = "posture_compliance_records"
    __table_args__ = (Index("ix_posture_compliance_records_framework", "framework"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    framework: Mapped[str] = mapped_column(String(300), nullable=False)
    control_id: Mapped[str] = mapped_column(String(255), nullable=False)
    title: Mapped[str] = mapped_column(String(500), nullable=False, default="")     # of the control, as it was
    kind: Mapped[str] = mapped_column(String(16), nullable=False)       # libs/compliance.RECORD_KINDS
    state: Mapped[str] = mapped_column(String(16), nullable=False)      # pending | active | rejected | ended
    text: Mapped[str] = mapped_column(Text, nullable=False)
    evidence: Mapped[str] = mapped_column(Text, nullable=False)
    valid_until: Mapped[str | None] = mapped_column(String(10), nullable=True)      # YYYY-MM-DD, UTC, inclusive
    created_by: Mapped[str] = mapped_column(String(36), nullable=False)
    created_by_name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    decided_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    decided_by_name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    decided_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ended_by_name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ComplianceSnapshot(Base):
    """One framework as it stood at one moment, for an auditor. Never changed."""

    __tablename__ = "posture_compliance_snapshots"
    __table_args__ = (Index("ix_posture_compliance_snapshots_framework", "framework"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    framework: Mapped[str] = mapped_column(String(300), nullable=False)
    label: Mapped[str] = mapped_column(String(300), nullable=False)
    note: Mapped[str] = mapped_column(Text, nullable=False)
    summary: Mapped[dict] = mapped_column(JSON, nullable=False)     # the counts, the hosts in scope, the scans used
    items: Mapped[list] = mapped_column(JSON, nullable=False)       # the controls, as GET /frameworks/{key} gave them
    created_by: Mapped[str] = mapped_column(String(36), nullable=False)
    created_by_name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


# ── 3.0: change requests ─────────────────────────────────────────────────────

class ChangePolicy(Base):
    """Who raises, owns, is consulted on, approves and is told about a change, per
    activity and host group. The first enabled policy that matches a CR applies;
    its people are frozen onto the CR when it is submitted."""

    __tablename__ = "posture_change_policies"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(200), nullable=False, unique=True)
    # reboot | patching | policy | playbook | manual | any
    activity: Mapped[str] = mapped_column(String(16), nullable=False, default="any")
    group_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)   # empty = every host
    required: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    allowed_types: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    notice_hours: Mapped[int] = mapped_column(Integer, nullable=False, default=24)
    expiry_hours: Mapped[int] = mapped_column(Integer, nullable=False, default=72)
    consult_hours: Mapped[int] = mapped_column(Integer, nullable=False, default=24)
    # {"user_ids": [...], "group_ids": [...]} for raisers, owners, consulted, notify;
    # approver_steps is [{"name", "user_ids", "group_ids"}] in order.
    raisers: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    owners: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    consulted: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    approver_steps: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    notify: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    # {event: [role, ...]} with roles raiser | owner | approvers | consulted | notify
    mail_events: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)


class ChangeRequest(Base):
    __tablename__ = "posture_change_requests"
    __table_args__ = (Index("ix_posture_change_requests_status", "status"),)

    # The CR number people quote ("CR #1042").
    id: Mapped[int] = mapped_column(_BigId, primary_key=True, autoincrement=True)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    activity: Mapped[str] = mapped_column(String(16), nullable=False, default="manual")
    change_type: Mapped[str] = mapped_column(String(16), nullable=False, default="normal")
    # draft | review | approval | scheduled | in_progress | completed | failed | rejected | cancelled
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="draft")
    status_reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    risk: Mapped[str] = mapped_column(String(8), nullable=False, default="medium")
    users_notice: Mapped[str] = mapped_column(String(16), nullable=False, default="internal")
    purpose: Mapped[str] = mapped_column(Text, nullable=False, default="")
    services: Mapped[str] = mapped_column(Text, nullable=False, default="")
    downtime_required: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    downtime: Mapped[str] = mapped_column(Text, nullable=False, default="")
    plan: Mapped[str] = mapped_column(Text, nullable=False, default="")
    pre_check: Mapped[str] = mapped_column(Text, nullable=False, default="")
    post_check: Mapped[str] = mapped_column(Text, nullable=False, default="")
    health_check: Mapped[str] = mapped_column(Text, nullable=False, default="")
    rollback: Mapped[str] = mapped_column(Text, nullable=False, default="")
    window_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    planned_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    planned_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    host_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    group_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    policy_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    owner_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    owner_name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    raised_by: Mapped[str] = mapped_column(String(36), nullable=False)
    raised_by_name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    # Frozen at submit: {"owner": [...], "consulted": [...], "steps": [{"name", "users": [...]}],
    # "notify": [...], "raiser": [...], "mail_events": {...}}; users are {"id", "name", "email"}.
    people: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    current_step: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # Bumped by every edit after submit: links and decisions are bound to one revision.
    revision: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    linked_rollout_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    result: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    submitted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    review_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    reminded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)


class ChangeEvent(Base):
    """Audit trail of one CR. Each row's hash covers the previous row's hash, so a
    changed or removed row breaks every hash after it."""

    __tablename__ = "posture_change_events"
    __table_args__ = (Index("ix_posture_change_events", "change_id", "id"),)

    id: Mapped[int] = mapped_column(_BigId, primary_key=True, autoincrement=True)
    change_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    event: Mapped[str] = mapped_column(String(48), nullable=False)
    by: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    detail: Mapped[str] = mapped_column(Text, nullable=False, default="")
    data: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")


class ChangeDecision(Base):
    __tablename__ = "posture_change_decisions"
    __table_args__ = (Index("ix_posture_change_decisions", "change_id"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    change_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    revision: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    step: Mapped[int] = mapped_column(Integer, nullable=False, default=0)   # -1 = L3 consult
    user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    user_name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    # approve | reject | propose | no_objection | objection
    decision: Mapped[str] = mapped_column(String(16), nullable=False)
    note: Mapped[str] = mapped_column(Text, nullable=False, default="")
    proposed_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    via: Mapped[str] = mapped_column(String(8), nullable=False, default="mail")
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class ChangeToken(Base):
    """One mailed link: one person, one action, one revision of one CR. Only its
    SHA-256 is stored; using one burns every other link of that step."""

    __tablename__ = "posture_change_tokens"
    __table_args__ = (Index("ix_posture_change_tokens_change", "change_id"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    change_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    revision: Mapped[int] = mapped_column(Integer, nullable=False)
    step: Mapped[int] = mapped_column(Integer, nullable=False)
    user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    action: Mapped[str] = mapped_column(String(16), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class ChangeUpdate(Base):
    """A progress note the owner sent to the team while the change ran."""

    __tablename__ = "posture_change_updates"
    __table_args__ = (Index("ix_posture_change_updates", "change_id"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    change_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    status: Mapped[str] = mapped_column(String(8), nullable=False, default="info")  # ok | warn | bad | info
    message: Mapped[str] = mapped_column(Text, nullable=False)
    by: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    roles: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    recipients: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class ChangeMail(Base):
    """What was mailed for a CR, for the CR page's 'Mails sent' list."""

    __tablename__ = "posture_change_mails"
    __table_args__ = (Index("ix_posture_change_mails", "change_id"),)

    id: Mapped[int] = mapped_column(_BigId, primary_key=True, autoincrement=True)
    change_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    subject: Mapped[str] = mapped_column(String(400), nullable=False, default="")
    sent: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    detail: Mapped[str] = mapped_column(Text, nullable=False, default="")
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class ComplianceScan(Base):
    """One CIS scan of one host that SeyalRun runs itself (scan_engine)."""

    __tablename__ = "posture_compliance_scans"
    __table_args__ = (Index("ix_posture_compliance_scans_status", "status", "not_before"),
                      Index("ix_posture_compliance_scans_host", "host_id", "created_at"))

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    host_id: Mapped[str] = mapped_column(String(36), nullable=False)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    level: Mapped[int] = mapped_column(Integer, nullable=False)
    trigger: Mapped[str] = mapped_column(String(16), nullable=False)        # manual | schedule
    # scheduled | queued | awaiting_approval | running | done | failed | cancelled
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="scheduled")
    not_before: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    tries: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    job_run_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    run_id: Mapped[str | None] = mapped_column(String(36), nullable=True)   # the stored result (BenchmarkRun)
    error: Mapped[str] = mapped_column(Text, nullable=False, default="")
    requested_by: Mapped[str] = mapped_column(String(36), nullable=False)
    requested_by_name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ComplianceSchedule(Base):
    """When SeyalRun scans by itself. One row, id "default"."""

    __tablename__ = "posture_compliance_schedule"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False)
    level: Mapped[int] = mapped_column(Integer, nullable=False)
    group_ids: Mapped[list] = mapped_column(JSON, nullable=False)           # empty = every enabled Linux host
    every_days: Mapped[int] = mapped_column(Integer, nullable=False)
    hour: Mapped[int] = mapped_column(Integer, nullable=False)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_by: Mapped[str] = mapped_column(String(36), nullable=False)
    updated_by_name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
