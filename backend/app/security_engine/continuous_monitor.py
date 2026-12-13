from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from app.database.session import SessionLocal
from app.models.security_entities import SecurityAuditLog, SecurityPolicy
from app.security_engine.risk_and_score import calculate_security_score
from app.security_engine.vulnerability_scanner import run_vulnerability_scan
from app.simulator.ws_manager import ws_manager


class ContinuousMonitorService:
    """Runs non-destructive periodic security scans and score updates for networks with Continuous Monitoring enabled."""

    def __init__(self) -> None:
        self._task: asyncio.Task | None = None
        self._running = False

    def start(self) -> None:
        if not self._running:
            self._running = True
            self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        self._running = False
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass

    async def _loop(self) -> None:
        while self._running:
            try:
                db = SessionLocal()
                try:
                    policies = (
                        db.query(SecurityPolicy)
                        .filter(SecurityPolicy.continuous_monitoring_enabled.is_(True))
                        .all()
                    )
                    now = datetime.now(timezone.utc)
                    for pol in policies:
                        last = pol.last_continuous_scan_at
                        if last is not None and last.tzinfo is None:
                            last = last.replace(tzinfo=timezone.utc)
                        elapsed = (now - last).total_seconds() if last else 999999
                        if elapsed >= max(pol.scan_interval_seconds, 15):
                            scan = run_vulnerability_scan(db, pol.network_id, scan_type="continuous")
                            score = calculate_security_score(db, pol.network_id, persist=True)
                            pol.last_continuous_scan_at = now
                            db.add(
                                SecurityAuditLog(
                                    network_id=pol.network_id,
                                    action="continuous_security_scan",
                                    target_resource=scan.scan_uid,
                                    status="success",
                                    details=f"Periodic scan found {scan.vulnerabilities_found} open issue(s); score {score.overall_score}/100.",
                                )
                            )
                            db.commit()
                            await ws_manager.broadcast(
                                {
                                    "type": "continuous_security_update",
                                    "network_id": pol.network_id,
                                    "scan_uid": scan.scan_uid,
                                    "vulnerabilities_found": scan.vulnerabilities_found,
                                    "overall_score": score.overall_score,
                                    "timestamp": now.isoformat(),
                                }
                            )
                finally:
                    db.close()
            except asyncio.CancelledError:
                break
            except Exception:
                pass
            await asyncio.sleep(5.0)


continuous_monitor = ContinuousMonitorService()
