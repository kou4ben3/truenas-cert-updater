# TrueNAS Certificate AutoUpdate

This repo contains scripts that automate TrueNAS UI certificate updates using
the JSON-RPC 2.0 WebSocket API. It does not change application certificate assignments.

`renew_update_cert.py` automates the process of generating a new Tailscale certificate and applying it to the TrueNAS UI.

## What it does

The script will:

1. Read configuration values from a YAML or JSON file.
2. Authenticate to TrueNAS and find the running Tailscale container.
3. Request a certificate with enough time remaining and validate the returned pair.
   If that leaf is already active, exit successfully without changing TrueNAS.
4. Import the certificate or reuse a matching TrueNAS record.
5. Set the new certificate as the TrueNAS UI certificate.
6. Restart the TrueNAS UI to apply the change.
7. Reconnect, verify the certificate and load the TrueNAS UI page before deleting
   the previously active UI certificate.

## Requirements

- TrueNAS 25.04 or later with the JSON-RPC API and `auth.login_with_api_key` support
- Python 3.11+
- Python packages:
  - `websocket-client` (included with the TrueNAS API client; Python import: `websocket`)
  - `PyYAML` (included in TrueNas SCALE)
  - `docker` (included in TrueNas SCALE)
  - `cryptography` 42+ for UTC certificate dates and key matching
- A running Tailscale app connected to your tailnet
  - The Docker container needs `tailscale cert --min-validity` and `timeout -s KILL`.

## Upgrading an existing installation

Back up the script and configuration. Check that the cron interpreter has the
required modules with `python3 -c "import docker, websocket, yaml, cryptography; print(cryptography.__version__)"`.
Check `tailscale cert --help` in the container for `--min-validity`. If a dependency
is missing, use a supported environment before upgrading. The updater installs nothing.

Review the [schedule](#renewal-schedule), then replace only `renew_update_cert.py`.
Keep your existing configuration, API key and cron command. The `update_cert.py`
compatibility entry point still works. The updater authenticates **before**
requesting a certificate. If an expired certificate blocks a verified management
connection, restore trusted management access separately. Keep TLS verification enabled
where configured.

The existing default `https://127.0.0.1/api/v2.0` is automatically translated to
`wss://127.0.0.1/api/current`. Custom hosts, ports, and reverse-proxy path prefixes
are preserved. HTTP URLs become `ws://` URLs; explicit JSON-RPC `ws://` and `wss://`
URLs are also accepted. No REST authentication or REST fallback is used.

TrueNAS 24.10 and earlier are no longer supported by this version.

## Configuration

Create a YAML config file, for example `.config.yaml`, with the following values:

```yaml 
api_key: "<API_KEY>" 
hostname: "hostname.tailnet-name.ts.net" 
# optional parameters
api_base_url: "https://127.0.0.1/api/v2.0" 
tailscale_container_name_pattern: "tailscale" 
certificate_name_prefix: "tailscale-ui" 
verify_ssl: false
min_validity_days: 65
```

### Configuration fields

- `api_key`
  - TrueNAS API key used for authentication.
- `hostname`
  - The Tailscale hostname to pass to `tailscale cert`.
- `api_base_url` (optional)
  - Existing TrueNAS HTTP(S) API base URL or a JSON-RPC WebSocket endpoint.
  - Default: `https://127.0.0.1/api/v2.0`
  - Translated to the WebSocket endpoint automatically; no config edit required.
- `tailscale_container_name_pattern` (optional)
  - Pattern used to locate the Tailscale container.
  - Default: `tailscale`
- `certificate_name_prefix` (optional)
  - Prefix used when naming the imported certificate.
  - Default: `tailscale-ui`
- `verify_ssl` (optional)
  - Whether to verify TLS when calling the TrueNAS API.
  - Default: `false`
- `min_validity_days` (optional)
  - Minimum whole days of remaining validity required from Tailscale. Defaults to 65.
    Use a positive integer.

## Renewal schedule

With the default minimum of 65 days (1,560 hours), schedule runs **at most 62 days
apart**. For example, the first day of every other month fits with about three
days of margin. A certificate with 75 days left can be used from cache. One with
40 days left must be renewed even though it is still valid today.

Choose a minimum longer than the longest gap between runs, with time to investigate
failures, and comfortably below the lifetime the issuer can supply. For example,
with 45-day certificates, switch to weekly runs and set `min_validity_days` to 14.
Shorten the schedule **before** lowering the minimum. A threshold near or above the
issued lifetime can trigger repeated issuance across runs and hit issuer limits.
Monitor nonzero exits and investigate promptly. A missed run can exhaust the margin.

## Usage

1. `git clone https://github.com/kou4ben3/truenas-cert-updater.git`
2. Create a config file `.config.yaml` as described above.
3. Create a cronjob that runs the script periodically.
    - Select the `root` user for the cronjob.
    - Set the interval according to the [renewal schedule](#renewal-schedule).
    - Set the command to:
    ```bash
    python3 /path/to/renew_update_cert.py
    ```
4. (Optional) Test the script by running it directly.

By default, configuration is read from `.config.yaml` beside the script. Set
`TRUENAS_CERT_CONFIG` to use another path. If that path is missing, the script tries
the same filename with `.yaml`, `.yml`, then `.json`, as in the previous version.

## Behavior details

- The script searches for a container whose image or name matches the Tailscale pattern.
- By default it runs `tailscale cert --min-validity=1560h --cert-file ... --key-file ... <hostname>`
  once, with a 180-second CLI timeout. This lets Tailscale wait for renewal when
  the cache is too old. A timeout, unsupported flag or stale result stops the run
  before any TrueNAS write. There is no fallback to an unrestricted request.
- Before import the updater checks the UTC validity window, remaining lifetime,
  exact DNS subject alternative name and matching private key. A different leaf
  for the same hostname must extend the current expiry. Over WSS the initial
  endpoint must serve the selected record or the updater stops for inspection.
- Certificates are named `<certificate_name_prefix>-YYYYMMDD` using the local date.
  A matching leaf can be reused regardless of chain formatting. A different leaf
  at that name triggers a suffix of 12 hex digits from the candidate's SHA-256
  fingerprint. A second conflict stops the run. The updater checks the stored
  leaf against the candidate before switching.
- The script authenticates once per WebSocket connection. Certificate imports and
  deletions wait for job completion, with a 300-second deadline. Ordinary API calls
  have a 60-second deadline.
- The old UI certificate is deleted only after:
  1. the new certificate has been set,
  2. TrueNAS acknowledges the restart request,
  3. a fresh authenticated connection reports `READY` and the intended certificate ID, and
  4. a fresh HTTPS connection serves the validated leaf and returns the complete
     TrueNAS UI page with HTTP 200.
- A repeat run checks the same HTTPS leaf and page before reporting that the
  selected certificate is already active. A failed restart can leave the new ID
  selected while HTTPS still serves the old leaf. In that case inspect the UI
  before retrying. The updater leaves both records in place.
- For plain loopback WS the updater still waits for the old session to disconnect.
  It checks HTTPS directly on the same loopback host at the `ui_httpsport` returned
  by TrueNAS, using `/ui/`. A missing or invalid port stops the run. There is no
  HTTP fallback. WSS connections must also serve the validated leaf.
- The probe reads up to 128 KiB of HTML and requires the full declared content
  length or a completed chunked response. It checks the UI shell including its
  closing tags. It does not execute JavaScript.
- Restart recovery is bounded to 60 seconds. Failed imports, activation, or restart
  verification stop the script with a nonzero exit status and retain the old certificate
  record. This does not automatically roll back an already-applied UI setting.
- Mutating calls are never replayed after an ambiguous disconnect. Old-certificate
  deletion failures are logged but remain nonfatal; deletion is never forced.
- Errors omit server payloads, API keys, and private keys. Consult the TrueNAS logs
  for server-side failure details.

## Notes

- The script assumes TrueNAS is reachable on localhost unless you override `api_base_url`.
- SSL verification is disabled by default for convenience in local TrueNAS setups.
- Make sure the Tailscale container can write certificate files to the temporary directory used by the script.
- When using a TLS-terminating reverse proxy, its served certificate must match the
  selected TrueNAS UI certificate for restart verification to succeed. Otherwise,
  the script retains the old certificate and reports verification failure.
- A WSS proxy must serve the UI under the same prefix as the API. For example,
  `/nas/api/current` is checked alongside `/nas/ui/`. The page request sends no
  API key, follows no redirects and expects the TrueNAS `<ix-root>` element.
- API changes in future TrueNAS releases may require updates. In particular,
  TrueNAS documents removal of `auth.login_with_api_key` in version 27; this script
  preserves existing key-only configuration using that method.

## Offline tests

On a development machine:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m unittest discover -s tests -v
```

On Windows, use `.venv\Scripts\python.exe` instead of `.venv/bin/python`.
These tests use local WebSocket/TLS servers and mocked Docker execution. They do
not renew a real certificate or contact TrueNAS.

## Verify or roll back an upgrade

Run the existing cron command when a brief UI interruption is acceptable. Check
for exit status zero and confirm the selected TrueNAS record. Open a new HTTPS
connection to the configured UI hostname and port with normal trust and hostname
checks enabled. Compare the served leaf's SHA-256 fingerprint and expiry with the
logged candidate. Check cleanup of the prior record where permitted. An immediate
repeat should leave the UI untouched. Offline tests cannot confirm these live checks.

If the result is uncertain, inspect the selected record and served leaf before
retrying. Restore the backed-up script and configuration to revert the software.
That leaves the UI selection unchanged. If necessary, separately select a known
good certificate in TrueNAS and verify it again. Successful cleanup may already
have removed the prior record.

## References

- [TrueNAS JSON-RPC API](https://api.truenas.com/v25.10/jsonrpc.html)
- [TrueNAS job semantics](https://api.truenas.com/v25.10/jobs.html)
- [TrueNAS WebSocket client](https://github.com/truenas/api_client)
- [API-key authentication compatibility](https://api.truenas.com/v25.10/api_methods_auth.login_with_api_key.html)
