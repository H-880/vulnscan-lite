"""Recorded observations (fixtures) are judged as of the time they were recorded, not today.
Without this, the demo certificate (valid until 2027-01-01) would slowly turn into "expiring" and then "expired"."""
FIXTURE_OBSERVED_AT = "2026-12-01T00:00:00Z"


def stamp(obs):
    """Return a copy of a recorded observation with a default observed_at (an explicit value is kept)."""
    out = dict(obs)
    out.setdefault("observed_at", FIXTURE_OBSERVED_AT)
    return out
