---
title: "Server"
weight: 70
lede: "`pc-server` is pc as an HTTP service. A web frontend, such as the data portal, sends the name of a CKAN package and gets the result as JSON."
---

## What it does

The server has one job: analyse one CKAN package per request. It asks CKAN for the package, reads the resource files from the CKAN file store on disk, runs the same checks as the CLI and returns the result.

- It speaks JSON only.
- It runs one analysis at a time.
- It has no user accounts. Access to private packages is decided by CKAN, with the token the caller sends.
- It speaks plain HTTP. Put a proxy with HTTPS in front of it. See [Deployment](../deployment/).

## Build and start

```bash
go build -o pc-server ./cmd/pc-server
./pc-server -config ./pc.toml
```

The only flags are `-config PATH`, `-help` and `-version`. `-version` prints the version, e.g. `pc-server {{< version >}}`, and exits. Without `-config` the server reads `./pc.toml`. Every setting, also the listen address, comes from the `[server]` section of the file. The server checks the settings at start and does not start with a wrong value.

The server needs a `[collector.CkanCollector]` section with the CKAN address and the path of the file store. See [Configuration](../configuration/#ckancollector).

## Endpoints

| Method and path | Purpose |
|---|---|
| `GET /health` | Is the process alive? |
| `GET /ready` | Can the server do its work? Checks CKAN and the file store. |
| `POST /api/v1/analyze` | Analyse a package. |

Every response has an `X-Request-Id` header. Quote this id when you report a problem: the server log has the details under it.

### GET /health

Always answers `200` while the process runs. It does not contact CKAN or the disk. Use it to decide whether to restart the container.

```json {title="curl http://127.0.0.1:8080/health"}
{"status":"ok","timestamp":"2026-11-27T12:02:57Z"}
```

### GET /ready

Checks that the CKAN API answers and that the file store can be read. The answer is cached for about 5 seconds. If one of the two fails, the status is `503` with the code `service_not_ready`. Use it to decide whether to send traffic to the server. Do not restart the container because of it: the server recovers on its own when CKAN or the mount is back.

Both probes are exempt from the rate limits and from the allow-list.

### POST /api/v1/analyze

```bash
# public package
curl -X POST http://localhost:8080/api/v1/analyze \
  -H "Content-Type: application/json" \
  -d '{"package_id": "my-package"}'

# private package
curl -X POST http://localhost:8080/api/v1/analyze \
  -H "Authorization: Bearer <your-ckan-api-token>" \
  -H "Content-Type: application/json" \
  -d '{"package_id": "my-package"}'
```

**Request**

| Part | Value |
|---|---|
| Header `Content-Type` | `application/json` |
| Header `Authorization` | Optional. `Bearer <CKAN API token>`. Needed for private packages. |
| Body | `{"package_id": "<name of the CKAN package>"}` |

The body has no field for the CKAN address. The server always uses the address from its own configuration.

**Response**

Status `200` and the result document described under [Output format](../output/#json), in compact form, with one more key:

| Key | Meaning |
|---|---|
| `request_id` | The id of this request. The same as the `X-Request-Id` header. |

The result is the same as `pc -json` gives for the same CKAN package with the same `pc.toml`: the same findings, warnings, errors and [metadata](../checks/#metadata) findings. The server only adds `request_id`, as the first key.

What only the operator needs is in the server log, not in the response: the lines about the run as a whole, and the system's error text behind each warning or error that has one. Both are `scan_diagnostic` records with the `request_id`. See [Logs](../deployment/#logs).

A package that exists but has no uploaded files, for example only links, is not an error. The response is `200` with a normal result. A resource that is not an uploaded file, usually a link, is not checked. It gets a warning in `repository.warnings` that names it: `Resource skipped: 'DOI of the paper' is not an uploaded file (a link, for example).`

The header `X-PC-Cache` says `hit` or `miss` when the [result cache](#result-cache) is on.

## Authentication

The server passes the caller's token to CKAN and lets CKAN decide.

- With a token, every package that the token may read can be analysed.
- Without a token, only public packages can be analysed.
- An `Authorization` header in the wrong form is refused with `400 invalid_request`.

The token is never written to the log. The `token` under `[collector.CkanCollector]` in `pc.toml` is for the CLI only; the server does not use it.

Because the token travels in a header, callers must reach the server through HTTPS.

## Errors

Every error has this form:

```json {title="POST /api/v1/analyze with the body {}"}
{"error":{"code":"missing_package","message":"Please provide a dataset name.","contact":"If you can't resolve this yourself, please contact the operators of this service.","request_id":"01M8EE68D2XVQ98JDGYGY8FME2"}}
```

| Key | Meaning |
|---|---|
| `code` | A fixed word for the kind of error. Programs should test this. |
| `message` | A sentence for the user, in English, without technical detail. |
| `contact` | The text of `contactMessage` in `[server]`. The example shows the default. |
| `request_id` | The id of the request. |

| Status | Code | When |
|---|---|---|
| 400 | `missing_package` | The body has no `package_id`. |
| 400 | `invalid_package_name` | `package_id` contains characters that CKAN does not allow in a name. |
| 400 | `invalid_request` | The body is not valid, or the `Authorization` header has the wrong form. |
| 401 | `invalid_token` | CKAN did not accept the token. |
| 401 | `token_required` | The package needs a token and none was sent. |
| 403 | `access_denied` | The token may not read the package. |
| 403 | `client_not_allowed` | The caller's address is not in `allowedClients`. |
| 404 | `package_not_found` | There is no such package, or it is private and the caller may not see it. |
| 404 | `not_found` | There is no such path. |
| 405 | `method_not_allowed` | The path exists, but not for this method. The `Allow` header names the right one. |
| 422 | `malformed_resource` | A resource of the package is incomplete in CKAN. The message names the resource. |
| 429 | `rate_limited` | The hourly limit is used up. The `Retry-After` header says how long to wait. |
| 500 | `resource_unreadable` | A file could not be read from the file store. |
| 500 | `internal_error` | An unexpected error in the server. |
| 502 | `ckan_unavailable` | CKAN did not answer in time, or its answer could not be used. |
| 503 | `service_busy` | Another analysis is running. The `Retry-After` header says how long to wait. |
| 503 | `service_not_ready` | CKAN or the file store is not available. |
| 503 | `server_restarting` | The server is shutting down. Sent only on a connection that was already open; see [Readiness and shutdown](#readiness-and-shutdown). |
| 504 | `analysis_timeout` | The analysis took longer than `requestTimeoutSeconds` and was stopped. |

Two messages change from case to case: the one of `malformed_resource`, and the one of `internal_error`, which quotes the request id. All other messages are fixed texts. `internal_error` is also the only error without the `contact` key. Addresses, file paths and the answers of CKAN never appear in an error; they are in the server log.

## One analysis at a time

The server runs one analysis at a time. A second request waits up to `analysisBusyWaitSeconds` (default 2), and never past its `requestTimeoutSeconds`, for the first to finish. If it does not, the second request gets `503 service_busy`. The server does not queue requests. The caller should try again after the time in `Retry-After`. A request answered from the [result cache](#result-cache) does not wait: it is answered while an analysis runs.

Two time limits apply to each analysis:

- `ckanRequestTimeoutSeconds` (default 10) for the call to CKAN. After it: `502 ckan_unavailable`. The CLI reads this key too, for its own call to CKAN; there it ends with `collector_error`.
- `requestTimeoutSeconds` (default 300) for the whole request. After it the checks stop and the caller gets `504 analysis_timeout`.

## Rate limits

The server counts analyse requests per clock hour, in two ways:

| Key | Default | Meaning |
|---|---|---|
| `perIPRequestsPerHour` | 6 | Requests per client address. `0` means no limit. |
| `globalRequestsPerHour` | 30 | Requests from all clients together. `0` means no limit. |
| `maxTrackedRateKeys` | 10000 | The most client addresses counted separately in one hour. All further addresses share one counter, with the limit of one client (`perIPRequestsPerHour`). |

All counters start again at zero at the full hour. A request over a limit gets `429 rate_limited` with a `Retry-After` header: the seconds until the next full hour, rounded up. These requests do not count:

- a refused request (`429`);
- a request turned away because another analysis is running (`503 service_busy`), or whose client left while waiting;
- a request answered from the [result cache](#result-cache), up to 100 × `perIPRequestsPerHour` per client and hour (600 with the default). Further cache hits of that client count like other requests.

### Upgrading from an older version

- Remove `burstFactor`, `cachedRequestLimitFactor` and `trustProxyHeaders` from `[server]`. A leftover key stops the server at start.
- The limits used to get 50 % extra (`burstFactor = 0.5`). Now `perIPRequestsPerHour` and `globalRequestsPerHour` mean exactly the number you set. To keep the old limits, multiply your values by 1.5 (4 becomes 6, 20 becomes 30), or delete both keys to get the new defaults.
- `X-Real-IP` is now trusted from the proxies in `trustedProxies` alone. If you had `trustProxyHeaders = false` and a non-empty `trustedProxies`, the header used to be ignored; now it is used. Empty `trustedProxies` to keep ignoring it.
- `/health` and `/ready` no longer have a `version` field. Adapt monitoring that reads it. Only `pc-server -version` shows the version.
- Metadata checks are now rules of the check `MetadataField`. Without such a rule pc checks no metadata: copy the rules from `pc.toml.example` into the server's `pc.toml` and adapt them. See [Metadata rules](../configuration/#metadata-rules).
- In the JSON, the `check` of a metadata finding is now `MetadataField`; it was `Required`, `Equals`, `TitleFormat`, `AuthorFormat` or `DateExpired`. Its `priority` is the rule's, and `rules` names the rule. Adapt a portal that reads them.

The limits are low on purpose: an analysis reads whole packages and can take minutes. Raise them if your users need more.

Behind a proxy every request comes from the proxy's address. For the per-address limit to work, the server must learn the real client address from the `X-Real-IP` header, and it must know which proxy to trust. See [nginx](../deployment/#nginx). IPv6 clients are counted per `/64` network.

## Allow-list

`allowedClients` restricts who may call `POST /api/v1/analyze`. It is off by default.

```toml
[server]
allowedClients = ["192.0.2.0/24", "2001:db8:1::/48"]
```

- Each entry is a network in CIDR form. A single host is written as `192.0.2.7/32`. A bare address, a host name or an entry with host bits set, such as `192.0.2.7/24`, stops the server at start.
- A caller outside the list gets `403 client_not_allowed`.
- `/health` and `/ready` are not restricted.
- The list is checked before the rate limits. Callers on the list still have their limits.
- IPv4 and IPv6 are separate: `0.0.0.0/0` does not include IPv6 callers.
- An address the server cannot parse is refused. This includes IPv6 addresses with a zone, such as `fe80::1%eth0`.
- Only `POST` is restricted. A `GET` on the path gets `405` as usual, and a CORS preflight (`OPTIONS`) is answered before the list is checked.
- A `403` on this path can come from the list (`client_not_allowed`) or from CKAN (`access_denied`). The access log has no error code; use the `request_id` to find the cause.

{{< note kind="warn" title="Behind a proxy, list the proxy" >}}
The list is compared with the address of the connection, never with a header. Behind nginx, that address is the address of nginx. So the list decides which **hosts** may connect to the server, not which end users. To keep end users out, restrict them in the proxy.
{{< /note >}}

After you set the key, look for the line `client allow-list enabled` in the server's start log. It confirms that the list is active.

## Result cache

The cache stores the result for each package and returns it again while the package has not changed in CKAN. It is off by default. Only the server has it.

| Key | Default | Meaning |
|---|---|---|
| `resultCacheDir` | empty (off) | Absolute path of the cache folder. |
| `resultCacheMaxEntries` | 500 | The most packages kept. The oldest are removed first. |
| `resultCacheMaxAgeHours` | 0 (no limit) | Oldest allowed entry in hours. |

How it works:

1. After a successful analysis the server stores the response in a file. A result with a warning or an error that a retry may clear, for example a file that could not be read or the PDF reader not being available, is not stored. The file is named after the package and the time CKAN last changed it (`metadata_modified`).
2. On the next request for the package, the server asks CKAN for that time with one small search request.
3. If the time is the same, the server returns the stored response. It does not read the files again.
4. If the package has changed, the server analyses it again.

Things to know:

- **The cache is emptied at every start.** The server deletes the subfolder `entries` in `resultCacheDir` and creates it again. So a new program version or a changed `pc.toml` never returns old results. If the server cannot empty the folder, it does not start.
- **One server per folder.** A second server with the same folder would delete the first one's entries.
- **Private packages** are cached too. The check in step 2 is made with the caller's token, so a caller who may not read a package does not get its result from the cache.
- **Short delay after a change.** CKAN's search index is updated a few seconds after a change. In that time the server can return the old result. This also holds for a package that has just been made private.
- **A wrong token on a public package.** CKAN treats a token it does not know like no token. So a request with a wrong token for a public package that is in the cache gets the cached result. Public data can be read without a token anyway.
- The files can contain findings about private packages. Give the folder to the server's user only. The folder needs no backup: nothing in it has to survive a restart.
- pc touches only the subfolder `entries`. If a file or link with that name is in the way, the server does not start. Versions before this layout wrote `*.json` files directly into `resultCacheDir`; delete those once by hand.

## Readiness and shutdown

- `GET /ready` reports whether CKAN and the file store are reachable. See above.
- On `SIGTERM` or `SIGINT` the server closes its listening port at once and lets the running analysis finish, for at most `requestTimeoutSeconds` plus 30 seconds. New connections are refused from that moment, so `/health` and `/ready` no longer answer. Only a request that arrives on a connection that is already open gets `503 server_restarting`. Behind nginx without upstream keep-alive, callers see `502` from nginx instead. A second signal ends the process at once.
- If the listen address cannot be used at start, the server exits with an error.

## Alert mails

The server can send a mail to administrators when it answers with `internal_error` or `resource_unreadable`. Other errors send no mail.

```toml
[server.smtp]
host = "smtp.example.org"
port = 25
from = "pc-server@example.org"
to   = ["rdm@example.org"]
```

- Mails are off while `host` is empty.
- With `host` set, `to` needs at least one address. Without one the server does not start.
- With `host` set, the server checks the settings at start: `port` from 1 to 65535, valid addresses in `from` and `to`.
- The server uses a plain SMTP relay without login.
- A mail contains the request id, the error code, the method, the path and the package name. It contains no token and no file path.
- Every `internal_error` sends a mail. For `resource_unreadable` the server sends at most one mail per package per hour; the next mail says how many it left out. This count is kept in memory and is lost at a restart.
- Mails are sent in the background with a time limit of 10 seconds. A slow mail server does not hold up requests. A failed mail is logged as `admin_alert_failed`.

## Server settings

All keys of `[server]`. The keys for rate limits, the allow-list and the cache are explained above.

| Key | Default | Meaning |
|---|---|---|
| `listenAddress` | `127.0.0.1:8080` | Address and port the server listens on. In a container use `0.0.0.0:8080`. |
| `trustedProxies` | empty | Networks (CIDR) of the proxies that may set `X-Real-IP`. Empty trusts none: the server then uses the address of the connection. |
| `allowedClients` | empty | See [Allow-list](#allow-list). |
| `allowedOrigins` | empty | Web origins that may call the server from a browser (CORS), for example `https://frontend.example.org`. For these the server answers preflight requests and allows `GET`, `POST`, `OPTIONS` and the `Authorization` header. |
| `perIPRequestsPerHour` | 6 | See [Rate limits](#rate-limits). |
| `globalRequestsPerHour` | 30 | See [Rate limits](#rate-limits). |
| `maxTrackedRateKeys` | 10000 | See [Rate limits](#rate-limits). |
| `analysisBusyWaitSeconds` | 2 | How long a request waits for a running analysis before `service_busy`. |
| `requestTimeoutSeconds` | 300 | Time limit for a whole analysis. |
| `ckanRequestTimeoutSeconds` | 10 | Time limit for the call to CKAN. Must be larger than 0 and not larger than `requestTimeoutSeconds`. The CLI uses it too; there a timeout is a `collector_error`, and a value of 0 or less stops the CLI at start. |
| `contactMessage` | `If you can't resolve this yourself, please contact the operators of this service.` | The `contact` text in errors. |
| `logClientIP` | `true` | Write the client address to the access log. It is personal data. |
| `resultCacheDir` | empty | See [Result cache](#result-cache). |
| `resultCacheMaxEntries` | 500 | See [Result cache](#result-cache). |
| `resultCacheMaxAgeHours` | 0 | See [Result cache](#result-cache). |

A key the server does not know, such as `listenaddress` with a small `a`, stops the start with an error that names the key.
