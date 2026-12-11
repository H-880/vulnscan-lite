"""OPTIONAL Redis/RQ adapter -- NOT exercised by the bundled tests (needs a Redis server
and `pip install rq redis`).  Run a worker with:  rq worker vulnscan

    from app.rq_adapter import RQRunner
    runner = RQRunner(store, redis_url="redis://localhost:6379/0")
"""


def run_job(db_path, scan_id, live_cfg=None):
    """Executed inside the RQ worker process."""
    from .store import Store
    from .jobs import JobRunner
    from .api import build_scan_fn, Config
    store = Store(db_path)
    JobRunner(store, build_scan_fn(live_cfg or Config()), workers=0)._run_one(scan_id)


class RQRunner:
    def __init__(self, store, redis_url, db_path, queue_name="vulnscan"):
        import redis
        from rq import Queue
        self.q = Queue(queue_name, connection=redis.from_url(redis_url), default_timeout=60)
        self.db_path = db_path

    def start(self):
        pass

    def submit(self, scan_id):
        self.q.enqueue(run_job, self.db_path, scan_id, job_timeout=60)
