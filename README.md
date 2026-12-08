# ade-doctor

Find the Apple devices that will fail zero-touch enrollment before they reach a user.

Zero-touch (Automated Device Enrollment) breaks quietly. A Mac ships, skips enrollment and arrives unmanaged because:

- it was never assigned to a device management service in Apple Business;
- it is assigned, but the MDM never picked it up or couldn't give it an enrollment profile;
- the MDM's Apple Business token expired, or Apple's terms changed and nobody accepted them.

Apple Business only sees its half, and the MDM only sees its half. ade-doctor reads both and reports where they disagree.

**Status: v0.1, built against Apple's and Fleet's published API docs and tested against an in-process fake of both. It hasn't run against a real Apple Business org yet (that needs a D-U-N-S-verified organization).** Reports from real orgs are very welcome.

## Try it

```
pip install ade-doctor
ade-doctor --demo
```

`--demo` runs against a built-in fake org with one of each problem:

```
Checked 8 devices in Apple Business (Fleet: 6, Jamf Pro: 1, unassigned: 1).
Not cross-checked (no MDM connection given for it): Jamf Pro.

ERROR    missing_in_mdm      DMPMISS00004  assigned to Fleet in Apple Business, but Fleet has no record of it: check that Fleet's token is syncing (iPad Air 11-inch, order ORD-1002, added 2026-11-02)
ERROR    profile_error       C02PROF00005  Fleet couldn't assign its enrollment profile, so Setup Assistant won't enroll it
ERROR    unassigned          C02NOSVC0003  not assigned to any device management service, so it will skip automated enrollment (MacBook Air 13-inch, order ORD-1002, added 2026-11-02)
ERROR    unsupported_family  DY3ATV000007  assigned to Fleet, but Fleet can't manage AppleTV devices (Apple TV 4K, order ORD-1004, added 2026-11-02)
WARNING  manual_enrollment   F2LMANU00006  enrolled in Fleet manually, not through automated enrollment: the user can remove management
WARNING  stale_pending       C02OLD000011  Fleet still lists it as pending automated enrollment, but it's no longer in Apple Business
WARNING  token_expiring      Fleet token   Example Inc. / ade@example.com expires 2026-12-18 (in 12 days)

4 errors, 3 warnings.
```

## What it checks

| Code | Severity | Meaning |
| --- | --- | --- |
| `unassigned` | error | In Apple Business but not assigned to any device management service, so it skips automated enrollment. |
| `missing_in_mdm` | error | Assigned to the MDM in Apple Business, but the MDM has no record of it (token not syncing). |
| `profile_error` | error | The MDM couldn't assign its enrollment profile, so Setup Assistant won't enroll it. |
| `unsupported_family` | error | Assigned to an MDM that can't manage that kind of device (for example an Apple TV assigned to Fleet). |
| `token_expired`, `token_problem` | error | The MDM's Apple Business token expired, is invalid, or Apple's terms need accepting. New devices stop syncing. |
| `token_expiring` | warning | The token expires within `--warn-days` (default 30). |
| `token_unmatched` | warning | The MDM's token doesn't match any device management service in this Apple Business org. |
| `manual_enrollment` | warning | Enrolled, but manually rather than through automated enrollment, so the user can remove management. |
| `unenrolled` | warning | Assigned to the MDM, which lists it as not enrolled. |
| `personal_enrollment` | warning | Company-owned in Apple Business but enrolled as a personal device (user enrollment). |
| `assignment_unknown` | warning | Apple Business marks it assigned, but no service lists it (usually a change mid-run; run again). |
| `stale_pending` | warning | The MDM is waiting for a device that left Apple Business or is now assigned to another service. (Skipped for devices missing from Apple Business when the MDM is connected to more than one Apple Business org.) |

Apple Watch isn't checked (it doesn't use automated enrollment), and neither are devices released from the organization.

## Use it

1. **Apple Business:** create an API account in Apple Business, download its private key, and note the client ID and key ID.
2. **Fleet** (optional; needs Fleet Premium): create an API-only user with the global admin role (observers can't read Apple Business tokens, and GitOps users can't list hosts), and copy its token.

Credentials come from the environment rather than flags, so they don't show up in `ps` or in shell history:

```
export ABM_CLIENT_ID=BUSINESSAPI.…
export ABM_KEY_ID=…
export ABM_KEY_FILE=~/keys/apple-business.pem
export FLEET_URL=https://fleet.example.com
read -rs FLEET_API_TOKEN && export FLEET_API_TOKEN   # paste the token; it isn't echoed or saved in history
ade-doctor
```

Without `FLEET_URL`, it still reports unassigned devices and how many are assigned to each service.

Options:

- `--json`: print the report as JSON.
- `--warn-days N`: warn when a token expires within N days (default 30).
- `--fail-on error`: only errors make the exit status nonzero (by default warnings do too).
- `--fleet-service SERVICE_ID`: treat this Apple Business service as Fleet. By default ade-doctor matches Fleet's token to a service by the token's server UUID, which Fleet gets from Apple's device enrollment API. Apple doesn't document that this equals the Apple Business API's service ID (they look the same: a UUID, written without dashes by the newer API). If they don't match, the `token_unmatched` warning lists every service's name and ID to pass here.

Exit status: 0 no problems, 1 API or setup error, 2 bad arguments, 3 problems found. That makes it easy to run on a schedule (cron, GitHub Actions) and alert on failure.

## How it works

- **Apple Business API** (read-only): signs a client assertion with the API account's P-256 key (ES256), exchanges it for a one-hour access token, then reads `/v1/orgDevices`, `/v1/mdmServers` and each service's `/relationships/devices`, following `links.next` for pagination. It retries 429s and server errors (honoring `Retry-After`), gets a new token once on a 401, never sends the token anywhere but Apple's API host (no redirects; page links are resolved against that host), and treats a malformed page as an error rather than an empty one.
- **Fleet:** reads `/api/v1/fleet/ab_tokens` (falling back to `abm_tokens` on older servers) and the Apple hosts from `/api/v1/fleet/hosts`, sorted by ID. Fleet pages by offset, so a host deleted mid-run can push another host off its page; before reporting a device as `missing_in_mdm`, ade-doctor looks it up by serial (`/api/v1/fleet/hosts/identifier/:serial`, at most 50 per run).
- The checks are pure functions over those two snapshots. Each MDM is an adapter that produces the same small view (tokens and hosts by serial), so adding Jamf Pro or Iru doesn't touch the checks.

## Roadmap

- Run against a real Apple Business org.
- Jamf Pro adapter (prestage scope, ADE instance token expiry), then Iru.
- `--fix`: assign new purchases to a service by rule (order number, model, serial list), dry run by default.

## Develop

```
python -m venv .venv && .venv/bin/pip install -e ".[dev]"
.venv/bin/pytest -q && .venv/bin/ruff check . && .venv/bin/ruff format --check .
```

MIT licensed.
