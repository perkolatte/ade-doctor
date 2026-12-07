"""ade-doctor: find Apple devices that will fail zero-touch enrollment."""

from __future__ import annotations

import argparse
import http.client
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .abm import AbmClient
from .checks import ERROR, diagnose
from .fleet import FleetClient
from .http import ApiError
from .mdm import normalize_server_id
from .report import as_json, as_text

EXIT_OK, EXIT_ERROR, EXIT_USAGE, EXIT_PROBLEMS = 0, 1, 2, 3

EPILOG = """\
credentials come from the environment, so they stay out of shell history:
  ABM_CLIENT_ID   Apple Business API account client ID (BUSINESSAPI.…)
  ABM_KEY_ID      its key ID
  ABM_KEY_FILE    path to its private key (.pem)
  FLEET_URL       Fleet server URL (optional; without it only Apple Business is checked)
  FLEET_API_TOKEN Fleet API-only user token

exit status: 0 no problems, 1 API or setup error, 2 bad arguments,
3 problems found (warnings count unless --fail-on error)
"""


def _days(value: str) -> int:
    n = int(value)
    if not 0 <= n <= 3650:
        raise argparse.ArgumentTypeError("must be between 0 and 3650")
    return n


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ade-doctor",
        description="Cross-check Apple Business device assignments against your MDM and report "
        "devices that will skip or fail automated enrollment.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("--json", action="store_true", help="print the report as JSON")
    p.add_argument(
        "--warn-days", type=_days, default=30, help="warn when a token expires within this many days (0-3650)"
    )
    p.add_argument(
        "--fail-on",
        choices=["warning", "error"],
        default="warning",
        help="lowest severity that makes the exit status 3 (default: warning)",
    )
    p.add_argument(
        "--fleet-service",
        action="append",
        default=[],
        metavar="SERVICE_ID",
        help="Apple Business device management service ID that is Fleet, if Fleet's token doesn't match one",
    )
    p.add_argument("--demo", action="store_true", help="run against a built-in fake org (no credentials needed)")
    return p


def _clients(args):
    if args.demo:
        from . import demo

        pem, public = demo.demo_key()
        backend = demo.scenario(public_key=public)
        abm = AbmClient(
            demo.CLIENT_ID, demo.KEY_ID, pem, api_url=demo.ABM_URL, token_url=demo.TOKEN_URL, transport=backend
        )
        return abm, FleetClient(demo.FLEET_URL, "fleet-demo-token", transport=backend), lambda: backend.now
    env = os.environ
    missing = [v for v in ("ABM_CLIENT_ID", "ABM_KEY_ID", "ABM_KEY_FILE") if not env.get(v)]
    if missing:
        raise ApiError(f"set {', '.join(missing)} (or try --demo)")
    abm = AbmClient.from_key_file(env["ABM_CLIENT_ID"], env["ABM_KEY_ID"], Path(env["ABM_KEY_FILE"]).expanduser())
    fleet = None
    if env.get("FLEET_URL"):
        if not env.get("FLEET_API_TOKEN"):
            raise ApiError("FLEET_URL is set but FLEET_API_TOKEN isn't")
        fleet = FleetClient(env["FLEET_URL"], env["FLEET_API_TOKEN"])
    return abm, fleet, lambda: datetime.now(timezone.utc)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.fleet_service and not (args.demo or os.environ.get("FLEET_URL")):
        print("ade-doctor: --fleet-service needs FLEET_URL", file=sys.stderr)
        return EXIT_USAGE
    try:
        abm, fleet, clock = _clients(args)
        snapshot = abm.snapshot()
        views = [fleet.view()] if fleet else []
    except (ApiError, OSError, http.client.HTTPException, ValueError) as e:
        print(f"ade-doctor: {e}", file=sys.stderr)
        return EXIT_ERROR
    known = {normalize_server_id(s.id) for s in snapshot.servers}
    unknown = [x for x in args.fleet_service if normalize_server_id(x) not in known]
    if unknown:
        print(
            f"ade-doctor: no device management service in Apple Business has ID {', '.join(unknown)}", file=sys.stderr
        )
        return EXIT_USAGE
    # Read the clock after collecting, so a token that expired mid-run counts as expired.
    report = diagnose(snapshot, views, clock(), args.warn_days, {"Fleet": set(args.fleet_service)})
    print(as_json(report) if args.json else as_text(report))
    worst = report.worst()
    if worst is None or (args.fail_on == "error" and worst != ERROR):
        return EXIT_OK
    return EXIT_PROBLEMS


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
