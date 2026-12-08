"""ade-doctor: find Apple devices that will fail zero-touch enrollment."""

from __future__ import annotations

import argparse
import http.client
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, fix
from .abm import AbmClient
from .checks import ERROR, diagnose
from .fleet import FleetClient
from .http import ApiError
from .iru import IruClient
from .jamf import JamfClient
from .mdm import normalize_server_id
from .report import as_json, as_text

EXIT_OK, EXIT_ERROR, EXIT_USAGE, EXIT_PROBLEMS = 0, 1, 2, 3

EPILOG = """\
credentials come from the environment, so they stay out of shell history:
  ABM_CLIENT_ID   Apple Business API account client ID (BUSINESSAPI.…)
  ABM_KEY_ID      its key ID
  ABM_KEY_FILE    path to its private key (.pem)
  FLEET_URL       Fleet server URL (optional)
  FLEET_API_TOKEN Fleet API-only user token
  JAMF_URL        Jamf Pro URL (optional), e.g. https://acme.jamfcloud.com
  JAMF_CLIENT_ID  Jamf Pro API client ID
  JAMF_CLIENT_SECRET  its secret
  IRU_API_URL     Iru (Kandji) API URL (optional), e.g. https://acme.api.kandji.io
  IRU_API_TOKEN   Iru API token
with no MDM set, only Apple Business is checked.

exit status: 0 no problems, 1 API or setup error, 2 bad arguments,
3 problems found (warnings count unless --fail-on error)
"""


MDMS = {"fleet": "Fleet", "jamf": "Jamf Pro", "iru": "Iru"}  # --<key>-service -> view name
MDM_ENV = {
    "fleet": ("FLEET_URL", "FLEET_API_TOKEN"),
    "jamf": ("JAMF_URL", "JAMF_CLIENT_ID", "JAMF_CLIENT_SECRET"),
    "iru": ("IRU_API_URL", "IRU_API_TOKEN"),
}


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
    for key, name in MDMS.items():
        p.add_argument(
            f"--{key}-service",
            action="append",
            default=[],
            metavar="SERVICE_ID",
            help=f"Apple Business device management service ID that is {name}, if {name}'s token doesn't match one",
        )
    p.add_argument(
        "--fix",
        metavar="RULES.json",
        type=Path,
        help="assign unassigned devices to services by the rules in this file (prints the plan; see --apply)",
    )
    p.add_argument("--apply", action="store_true", help="with --fix, make the assignments in Apple Business")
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
        mdms = {
            "fleet": FleetClient(demo.FLEET_URL, "fleet-demo-token", transport=backend),
            "jamf": JamfClient(demo.JAMF_URL, demo.JAMF_CLIENT_ID, demo.JAMF_SECRET, transport=backend),
            "iru": IruClient(demo.IRU_URL, demo.IRU_TOKEN, transport=backend),
        }
        return abm, mdms, lambda: backend.now
    env = os.environ
    missing = [v for v in ("ABM_CLIENT_ID", "ABM_KEY_ID", "ABM_KEY_FILE") if not env.get(v)]
    if missing:
        raise ApiError(f"set {', '.join(missing)} (or try --demo)")
    abm = AbmClient.from_key_file(env["ABM_CLIENT_ID"], env["ABM_KEY_ID"], Path(env["ABM_KEY_FILE"]).expanduser())
    mdms = {}
    for key, (url_var, *secret_vars) in MDM_ENV.items():
        if not env.get(url_var):
            continue
        unset = [v for v in secret_vars if not env.get(v)]
        if unset:
            raise ApiError(f"{url_var} is set but {' and '.join(unset)} {'is' if len(unset) == 1 else 'are'}n't")
        if key == "fleet":
            mdms[key] = FleetClient(env[url_var], env["FLEET_API_TOKEN"])
        elif key == "jamf":
            mdms[key] = JamfClient(env[url_var], env["JAMF_CLIENT_ID"], env["JAMF_CLIENT_SECRET"])
        else:
            mdms[key] = IruClient(env[url_var], env["IRU_API_TOKEN"])
    return abm, mdms, lambda: datetime.now(timezone.utc)


def _run_fix(args, abm: AbmClient) -> int:
    try:
        snapshot = abm.snapshot()
        rules = fix.load_rules(args.fix, snapshot.servers)
    except fix.RuleError as e:
        print(f"ade-doctor: {e}", file=sys.stderr)
        return EXIT_USAGE
    plan = fix.plan(snapshot, rules)
    print(fix.describe(plan))
    if not plan.assignments:
        return EXIT_OK
    if not args.apply:
        print("\nDry run: nothing was changed. Run again with --apply to make these assignments.")
        return EXIT_OK
    print()
    failed = False
    sleep = (lambda s: None) if args.demo else time.sleep

    def started(server, act, n):
        print(f"{server.name}: Apple accepted activity {act.id} for {n} device{'s' * (n != 1)}", flush=True)

    for server, act in fix.apply(abm, plan, sleep=sleep, on_started=started):
        status = act.sub_status or act.status
        print(f"{server.name}: activity {act.id} {status}" + (f" (log: {act.log_url})" if act.log_url else ""))
        if act.finished and not act.succeeded:
            failed = True
        elif not act.finished:
            print(f"  still processing; Apple Business keeps activity {act.id} for 30 days")
    return EXIT_ERROR if failed else EXIT_OK


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.apply and not args.fix:
        print("ade-doctor: --apply needs --fix RULES.json", file=sys.stderr)
        return EXIT_USAGE
    for key, (url_var, *_) in MDM_ENV.items():
        if getattr(args, f"{key}_service") and not (args.demo or os.environ.get(url_var)):
            print(f"ade-doctor: --{key}-service needs {url_var}", file=sys.stderr)
            return EXIT_USAGE
    try:
        abm, mdms, clock = _clients(args)
        if args.fix:
            return _run_fix(args, abm)
        snapshot = abm.snapshot()
        views = [m.view() for m in mdms.values()]
    except (ApiError, OSError, http.client.HTTPException, ValueError) as e:
        print(f"ade-doctor: {e}", file=sys.stderr)
        return EXIT_ERROR
    known = {normalize_server_id(s.id) for s in snapshot.servers}
    extra = {MDMS[k]: set(getattr(args, f"{k}_service")) for k in MDMS}
    unknown = [x for ids in extra.values() for x in ids if normalize_server_id(x) not in known]
    if unknown:
        print(
            f"ade-doctor: no device management service in Apple Business has ID {', '.join(unknown)}", file=sys.stderr
        )
        return EXIT_USAGE
    # Read the clock after collecting, so a token that expired mid-run counts as expired.
    report = diagnose(snapshot, views, clock(), args.warn_days, extra)
    print(as_json(report) if args.json else as_text(report))
    worst = report.worst()
    if worst is None or (args.fail_on == "error" and worst != ERROR):
        return EXIT_OK
    return EXIT_PROBLEMS


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
