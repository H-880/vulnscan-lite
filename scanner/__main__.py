"""CLI:  python -m scanner --fixture h1
        python -m scanner --file observation.json
        python -m scanner --url https://myblog.com --live     (only scan sites you own!)"""
import argparse
import json
import sys
from .week1 import scan_to_json
from .urlguard import URLRejected

BANNER = "Only scan websites you own. This tool performs passive analysis only."


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m scanner", description=BANNER)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--fixture", help="id from fixtures/http_observations.json (offline)")
    g.add_argument("--file", help="JSON file containing one observation object (offline)")
    g.add_argument("--url", help="URL to scan live (requires --live)")
    ap.add_argument("--live", action="store_true", help="allow network requests (you confirm you own the target)")
    ap.add_argument("-o", "--output", help="write JSON to this file instead of stdout")
    a = ap.parse_args(argv)
    try:
        if a.fixture:
            from starter.core import load_fixture
            obs = next((o for o in load_fixture("fixtures/http_observations.json") if o["id"] == a.fixture), None)
            if obs is None:
                ap.error(f"no fixture with id {a.fixture!r}")
            from .fixtures import stamp
            result = scan_to_json(observation=stamp(obs))
        elif a.file:
            result = scan_to_json(observation=json.load(open(a.file, encoding="utf-8")))
        else:
            if not a.live:
                ap.error("--url needs --live (network access must be explicit)")
            print(BANNER, file=sys.stderr)
            result = scan_to_json(url=a.url, live=True)
    except (URLRejected, ValueError) as e:
        print(json.dumps({"error": str(e)}), file=sys.stderr)
        return 2
    text = json.dumps(result, indent=2)
    if a.output:
        open(a.output, "w", encoding="utf-8").write(text + "\n")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
