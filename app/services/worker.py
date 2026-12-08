from __future__ import annotations

import asyncio
import contextlib
import logging

from sqlalchemy import text

from ..config import get_settings
from ..db import SessionLocal, utcnow
from ..metrics import metrics
from .orchestrator import execute_scan

log = logging.getLogger(__name__)

CLAIM_SQL = text(
    """
    UPDATE scans
       SET status = 'running', started_at = :now, stage = 'claimed'
     WHERE id IN (
           SELECT id FROM scans
            WHERE status = 'queued' AND cancel_requested = 0
            ORDER BY created_at
            LIMIT :limit
     )
    RETURNING id
    """
)

REQUEUE_SQL = text(
    """
    UPDATE scans
       SET status = 'queued', stage = 'queued', progress = 0
     WHERE status = 'running'
    """
)

QUEUE_DEPTH_SQL = text("SELECT COUNT(*) FROM scans WHERE status = 'queued'")


class ScanWorker:
    """In-process queue consumer.

    Claiming is a single atomic UPDATE ... RETURNING, so running several API
    processes against one database is safe as long as each starts its own
    worker (or set ``TP_WORKER_ENABLED=false`` and scale workers separately).
    """

    def __init__(self, concurrency: int | None = None) -> None:
        settings = get_settings()
        self.concurrency = concurrency or settings.worker_concurrency
        self.poll_seconds = settings.worker_poll_seconds
        self._stop = asyncio.Event()
        self._task: asyncio.Task | None = None
        self._running: set[asyncio.Task] = set()

    async def start(self) -> None:
        self._recover()
        self._stop.clear()
        self._task = asyncio.create_task(self._loop(), name="scan-worker")
        log.info("scan worker started (concurrency=%s)", self.concurrency)

    @property
    def running(self) -> bool:
        return self._task is not None and not self._task.done()

    async def stop(self) -> None:
        self._stop.set()
        if self._task:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
        for task in list(self._running):
            task.cancel()
        if self._running:
            await asyncio.gather(*self._running, return_exceptions=True)
        self._running.clear()

    # ------------------------------------------------------------------
    def _recover(self) -> None:
        """Anything left 'running' by a crashed process goes back in the queue."""
        with SessionLocal() as db:
            result = db.execute(REQUEUE_SQL)
            db.commit()
            if result.rowcount:
                log.warning("requeued %s orphaned scan(s)", result.rowcount)

    def _claim(self, limit: int) -> list[str]:
        with SessionLocal() as db:
            rows = db.execute(CLAIM_SQL, {"now": utcnow(), "limit": limit}).all()
            db.commit()
        return [row[0] for row in rows]

    def _queue_depth(self) -> int:
        with SessionLocal() as db:
            return int(db.execute(QUEUE_DEPTH_SQL).scalar() or 0)

    async def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self._drain_finished()
                free = self.concurrency - len(self._running)
                if free > 0:
                    for scan_id in self._claim(free):
                        task = asyncio.create_task(self._run(scan_id), name=f"scan:{scan_id}")
                        self._running.add(task)
                        task.add_done_callback(self._running.discard)

                metrics.gauge("tracepoint_queue_depth", self._queue_depth())
                metrics.gauge("tracepoint_active_scans", len(self._running))
            except Exception:
                log.exception("scan worker tick failed")

            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self.poll_seconds)
            except TimeoutError:
                continue

    async def _run(self, scan_id: str) -> None:
        try:
            await execute_scan(scan_id)
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("unhandled error executing scan %s", scan_id)

    def _drain_finished(self) -> None:
        finished = {task for task in self._running if task.done()}
        self._running -= finished
