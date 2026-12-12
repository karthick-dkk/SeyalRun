"""The audit chain check ops/rebaseline-identity-db.sh fed to `python -` in the Python identity image
(before the image became distroless). Reference side for `identity-service audit-verify`."""
import asyncio, sys
sys.path.insert(0, "/app")
from sqlalchemy import select
from app.database import SessionLocal
from app.models import ZAAuditLog
from app.audit import audit_payload
from libs.audithash import verify_chain

async def main():
    async with SessionLocal() as s:
        rows = (await s.execute(
            select(ZAAuditLog).where(ZAAuditLog.seq.isnot(None)).order_by(ZAAuditLog.seq)
        )).scalars().all()
        result = verify_chain([{
            "seq": r.seq, "prev_hash": r.prev_hash, "entry_hash": r.entry_hash,
            "payload": audit_payload(r.user_id, r.username, r.action, r.resource_type,
                                     r.resource_id, r.details, r.ip_address, r.created_at,
                                     session_id=r.session_id, result=r.result),
        } for r in rows])
        print(f"rows={len(rows)} verify_chain={result}")
        sys.exit(0 if result["ok"] else 1)

asyncio.run(main())
