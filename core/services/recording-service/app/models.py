from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, Float, Integer, String, Text
from sqlalchemy.types import JSON

from libs.dbcore import Base


class ZARecording(Base):
    __tablename__ = "za_recordings"

    id: str = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    session_id: str = Column(String(36), nullable=False, unique=True)
    format: str = Column(String(20), nullable=False, default="frames_v1")
    frames = Column(JSON, nullable=False, default=list)
    duration_seconds: float = Column(Float, nullable=False, default=0.0)
    size_bytes: int = Column(Integer, nullable=False, default=0)
    storage_location: str = Column(String(20), nullable=False, default="local")  # local|s3|elasticsearch (v1.1)
    storage_key: str = Column(Text, nullable=False, default="")  # S3 key / ES doc id when tiered (v1.1)
    tiered_at = Column(DateTime(timezone=True), nullable=True)  # v1.1
    # SHA-256 over the canonical frame JSON, written once at ingest. Without it a
    # recording could be altered or swapped with nothing to detect it, while the
    # audit row that references the session stays hash-chained (R-4). Nullable so
    # recordings written before this column existed stay readable — they simply
    # cannot be integrity-checked, which /verify reports rather than hides.
    frames_sha256: str = Column(String(64), nullable=True)
    # Who ran the session and on which host, written at ingest (4.1). Reads
    # authorize from these instead of asking terminal-service once per row.
    # Nullable: rows written before 4.1, or by a writer that does not send them,
    # fall back to the terminal-service lookup (fail closed) and are filled then.
    owner_user_id = Column(String(36), nullable=True, index=True)
    host_id = Column(String(36), nullable=True, index=True)
    session_meta = Column(JSON, nullable=True)  # terminal-service session info, as served in session_info
    created_at: datetime = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
