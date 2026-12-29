# coalmine

A small [Traefik ForwardAuth](https://doc.traefik.io/traefik/reference/routing-configuration/http/middlewares/forwardauth/) service that refuses requests by what they ask for, and bans the clients that send them.

- **Canaries.** A request for something no site here has, such as `/.env` or `/wp-login.php`, bans the client at once.
- **Scores.** Weaker signals add points. A client that collects 10 points within 24 hours is banned.
- **Bans.** 1 hour, then 24 hours, then 7 days for repeat offences within 30 days. IPv6 clients are banned by /64.

It needs no outside service. Decisions use memory only, and take about 0.05 ms.

## Traefik

Attach the middleware to the public entrypoints, so that it also sees requests for unknown hosts:

```yaml
- --entrypoints.websecure.http.middlewares=coalmine@docker
```

```yaml
- traefik.http.middlewares.coalmine.forwardauth.address=http://coalmine:8080/check
- traefik.http.middlewares.coalmine.forwardauth.trustforwardheader=false
- traefik.http.middlewares.coalmine.forwardauth.authrequestheaders=User-Agent,Referer,Cf-Connecting-Ip,Sec-Fetch-Site,Sec-Fetch-Mode,Sec-Fetch-Dest,Sec-Purpose
```

`trustforwardheader` must be `false`. Otherwise a client can choose the address that gets banned.

## Rules

Everything lives in one file. [`rules.yaml`](rules.yaml) is the commented set that runs on nulteck.com. To use it elsewhere, change `known_hosts`, `own_domain`, `allow_hostnames` and the first rule. The guard reloads it within 5 seconds of a change. A file with a mistake is rejected and the old rules stay in force.

```bash
coalmine validate rules.yaml
```

`mode` controls what happens to the result:

| Mode | Effect |
|---|---|
| `off` | No rule runs |
| `observe` | Rules run and are logged, every request is allowed |
| `enforce` | Blocks and bans apply |

A single rule can also set `mode: observe`, to try it while the rest enforce. Bans seen in observe mode never become real when you switch to enforce.

Each rule needs an `id`, an `action` and a `match`. All fields in a `match` must match.

| Field | Matches |
|---|---|
| `host`, `host_known`, `host_in_own_domain` | Exact hostnames, or whether the host is in `known_hosts` or under `own_domain` |
| `scheme`, `method`, `not_method` | `http` or `https`; method lists |
| `path`, `not_path`, `path_set` | Regular expressions on the decoded path |
| `uri` | A regular expression on the decoded path and query |
| `header` | Header name and regular expression. Traefik must forward the header, see `authRequestHeaders`. |
| `source`, `proxied` | Client address ranges; whether the request came through a trusted proxy |

| Action | Effect | Later rules run |
|---|---|---|
| `allow` | Let the request through and drop points it collected so far | No |
| `log` | Report the match | Yes |
| `score` | Add `points` | Yes |
| `block` | Refuse this request | No |
| `ban` | Refuse this request and ban the client | No |

## Settings

| Variable | Default | Purpose |
|---|---|---|
| `RULES_FILE` | `/etc/coalmine/rules.yaml` | Mount the directory, not the file, or edits that replace the file are not seen |
| `VALKEY_URL` | empty | `redis://host:6379/0`. Keeps bans across restarts. Optional, and never used while deciding. |
| `LISTEN_ADDR` | `:8080` | ForwardAuth on `/check`, health on `/healthz` |
| `METRICS_ADDR` | `:9090` | Prometheus metrics on `/metrics` |
| `ADMIN_ADDR` | `127.0.0.1:9091` | Used by the commands below. Loopback only. |
| `LOG_LEVEL` | `INFO` | `WARN` keeps bans and drops the `decision` lines |

## Bans

```bash
docker exec <container> coalmine bans
docker exec <container> coalmine unban 203.0.113.7
```

`unban` also clears the client's history. To exempt an address for good, add it to `allow_cidrs`.

## When something fails

| Failure | Effect |
|---|---|
| The guard is stopped | Traefik answers every request on those entrypoints with 500 |
| Valkey is down | None, except that new bans are lost if the guard also restarts |
| The rules file is broken or missing at start | Everything is allowed and `coalmine_config_ok` is 0 |
| The guard hits a bug on one request | That request is allowed and `coalmine_errors_total` goes up |

## Development

```bash
go test -race ./...
TEST_VALKEY_URL=redis://127.0.0.1:6379/15 go test -run Store .   # writes to that database
docker build -t localhost/coalmine:test . && test/e2e/run.sh   # real Traefik and Valkey, about 25 s
go run ./cmd/replay -home <address> access-log.jsonl                # what the rules would have done to old traffic
```

Exports for `replay` hold visitor addresses. `.gitignore` keeps `*.jsonl` out of the repository.

Pushing a date tag such as `2027.01.05` publishes `ghcr.io/nulifyer/coalmine` with that tag and `latest`.
