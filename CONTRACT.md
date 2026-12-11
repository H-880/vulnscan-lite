# Implementation contract

job states queued/running/completed/failed; finding {check_id,status:pass|fail|unknown,evidence,remediation}; version the scoring scheme; unknown is not pass.

Validate inputs, enforce resource ownership, use opaque identifiers, keep secrets out of logs, and define bounded timeouts and retries. Persist UTC timestamps and distinguish fixture observation time from processing time.
