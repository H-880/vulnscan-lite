"""Job runner.  In-process worker threads consume a queue; the SQLite `scans`
table is the source of truth for job state (queued/running/completed/failed).
Swap `JobRunner` for the RQ/Celery adapter in app/rq_adapter.py for Redis."""
import logging
import queue
import threading
import time

log = logging.getLogger("vulnscan.jobs")


class ScanFailure(Exception):
    """Carries a message that is safe to show to the user."""


class JobRunner:
    def __init__(self, store, scan_fn, workers=2, max_attempts=2, retry_delay=0.5, inline=False):
        self.store, self.scan_fn, self.inline = store, scan_fn, inline
        self.max_attempts, self.retry_delay = max_attempts, retry_delay
        self.q = queue.Queue(maxsize=100)  # bounded: submit() raises queue.Full when saturated
        self.threads = [threading.Thread(target=self._loop, daemon=True, name=f"scan-worker-{i}") for i in range(workers)]
        self._started = False

    def start(self):
        if not self._started:
            self._started = True
            for t in self.threads:
                t.start()

    def submit(self, scan_id):
        if self.inline:                      # no background thread needed: do the work right now
            for _ in range(self.max_attempts + 1):
                try:
                    self._run_one(scan_id)
                except Exception:
                    log.exception("inline job error job=%s", scan_id)
                    return
                if self.store.get_scan_internal(scan_id)["state"] != "queued":   # queued again = retry requested
                    return
            return
        self.q.put_nowait(scan_id)

    def wait_idle(self, timeout=10.0):
        end = time.monotonic() + timeout
        while self.q.unfinished_tasks and time.monotonic() < end:
            time.sleep(0.01)
        return self.q.unfinished_tasks == 0

    def _loop(self):
        while True:
            scan_id = self.q.get()
            try:
                self._run_one(scan_id)
            except Exception:  # never let a worker die
                log.exception("worker error job=%s", scan_id)
            finally:
                self.q.task_done()

    def _run_one(self, scan_id):
        self.store.transition(scan_id, "queued", "running")
        row = self.store.get_scan_internal(scan_id)
        log.info("job=%s running", scan_id)  # no URLs with secrets, no tokens in logs
        try:
            report = self.scan_fn(row["url"])
        except ScanFailure as e:
            self.store.fail(scan_id, "running", str(e))
            return
        except Exception:
            log.exception("job=%s internal error", scan_id)
            if row["attempts"] < self.max_attempts:  # bounded retry
                time.sleep(self.retry_delay)
                self.store.transition(scan_id, "running", "queued")
                if not self.inline:
                    self.q.put_nowait(scan_id)
            else:
                self.store.fail(scan_id, "running", "internal error while scanning")
            return
        self.store.complete(scan_id, report)
