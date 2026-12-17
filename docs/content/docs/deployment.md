---
title: "Deployment"
weight: 80
lede: "How to run `pc-server` in production: as a Docker container next to CKAN, behind nginx with HTTPS."
---

## Overview

The repository contains a `Dockerfile` and a `docker-compose.yml` for the server. The intended setup is:

- one container with `pc-server`, on the same host as CKAN or on a host that has the CKAN file store mounted;
- nginx in front of it, which handles HTTPS and passes requests on to `127.0.0.1:8080`;
- the configuration in one `pc.toml`, mounted into the container read-only.

pc-server is a beta service for a single instance. Run **one** server. It handles one analysis at a time by design, and the result cache does not work with two servers on one folder.

## What the server needs

**The CKAN file store on disk.** The server does not download resource files. It reads them from the folder set as `ckan_storage_path` under `[collector.CkanCollector]`, in CKAN's default layout (`resources/<3 characters>/<3 characters>/<rest of the id>`).

- Mount the file store read-only, at a path that is exactly `ckan_storage_path`.
- The user in the container must be able to read it.
- Cloud storage for CKAN (S3, Azure Blob) is not supported: there are no local files to read.

**The CKAN API.** The server calls it for the list of resources and for the metadata.

`GET /ready` tests both. If the mount is missing or stale, it answers `503 service_not_ready`.

## Docker image

The server in the image reads PDFs with native pdfium, about twice as fast and with half the memory of the released binaries, which carry pdfium as WebAssembly so that they are one self-contained file. The results are the same.

The `Dockerfile` builds in these stages:

1. **pdfium.** Downloads the pdfium library in a fixed version for the target system and checks its SHA-256 sum (build arguments `PDFIUM_VERSION`, `PDFIUM_SHA256_AMD64`, `PDFIUM_SHA256_ARM64`).
2. **Build.** Go 1.26.11 with a C compiler, the pdfium headers, the Go modules and the source. `server-build` compiles `pc-server` from it with the build tag `pdfium_native`.
3. **licenses.** Collects the licence texts of the Go modules compiled into each program (see [Licences](#licences)).
4. **betterleaks.** Downloads the secrets scanner in a fixed version and checks its SHA-256 sum. Version and sums are the build arguments `BETTERLEAKS_VERSION`, `BETTERLEAKS_SHA256_AMD64` and `BETTERLEAKS_SHA256_ARM64`.
5. **Runtime base.** An Alpine image with CA certificates, the pdfium library, betterleaks and their licences.
6. **Runtime.** The runtime base with `pc-server`, its licences and a user `pc` without root rights.

Three stages are not part of the server image: `native-pdf-test`, which the release pipelines build with `--target native-pdf-test` to test the PDF reader inside the image's system before they publish; and `cli-build` and `cli`, the [command-line image](../getting-started/#command-line-image).

The container starts `pc-server -config /etc/pc/pc.toml`.

| Build argument | Default | Meaning |
|---|---|---|
| `PC_UID` | 503 | User id of the `pc` user in the container. |
| `PC_GID` | 502 | Group id of the `pc` user. |
| `PC_VERSION` | `dev` | The version `pc-server -version` prints, e.g. `docker compose build --build-arg PC_VERSION={{< version >}}`. |

Set `PC_UID` and `PC_GID` to the owner of the CKAN file store, so that the container can read the mount. The ids and the version are fixed when the image is built. After a change, build again with `docker compose build`.

### Ready-made images

Every release tag `vX.Y.Z` publishes the image for `linux/amd64` and `linux/arm64`, with the tags `vX.Y.Z` and `latest`:

- in the container registry of the GitLab project;
- on GitHub as `ghcr.io/eawag-rdm/pc`.

Docker Desktop on Windows and macOS runs these Linux images; a Mac with Apple silicon uses the `arm64` one. The ready-made images have the user `pc` with the default ids 503:502. If the file store belongs to other ids, build the image yourself.

### Native pdfium without Docker

`go build -tags pdfium_native` builds `pc` or `pc-server` with native pdfium. It needs cgo with a C compiler (with `CGO_ENABLED=0` the build fails), the pdfium library and headers, and a `pkg-config` file named `pdfium`. Prebuilt libraries are at [pdfium-binaries](https://github.com/bblanchon/pdfium-binaries); the `Dockerfile` shows how to install one. The program then needs the library at run time and does not start without it: `libpdfium.so` on Linux, `libpdfium.dylib` on macOS, `pdfium.dll` on Windows. It finds the library in the system's library folders or in the folders named in `LD_LIBRARY_PATH` (`DYLD_LIBRARY_PATH` on macOS); on Windows next to the program or on the `PATH`.

## Licences

pc is under the licence in the file `LICENSE`. The programs also contain other software: Go and its standard library, Go modules, pdfium with the libraries it bundles, and in the images betterleaks. Their licence texts are collected when the programs are built, and nothing is shipped without them:

- **In the images**, under `/usr/share/licenses/`: `pc-server` (server image) or `pc` (command-line image) with the licence texts of the Go modules in folders named after their import paths, Go's licence in `go/` and the modules with their versions in `modules.txt`; `pdfium` and `betterleaks`. List them with `docker run --rm --entrypoint ls <image> -R /usr/share/licenses`. The images' base system (Alpine Linux packages such as busybox, musl and ca-certificates) is not covered: Alpine names each package's licence in `/lib/apk/db/installed` and ships no licence texts.
- **In every release**, the file `pc_<version>_third_party_licenses.tar.gz` next to the binaries, with the same layout under `go-modules/`, and the pdfium licences for the pdfium WebAssembly module inside the binaries under `pdfium/`.

For a module under the MPL-2.0, the folder holds its whole source without tests, as that licence asks. To check or collect the licences yourself, run `scripts/go-licenses.sh` in the repository: without arguments it fails if a compiled-in module has a licence that is not on its allow list or none it can find; `scripts/go-licenses.sh <folder>` also writes the texts and `modules.txt` to that new folder. With `GOFLAGS=-tags=pdfium_native` it looks at the native build.

## docker-compose

`docker-compose.yml` in the repository is the reference. These are the parts that must fit your `pc.toml`:

| In `docker-compose.yml` | Must match in `pc.toml` |
|---|---|
| `ports: "127.0.0.1:8080:8080"` | The port in `listenAddress`. And `listenAddress` must listen on all interfaces, written `0.0.0.0:8080` or `:8080`. With `127.0.0.1` the server cannot be reached from outside the container. |
| `./pc.toml:/etc/pc/pc.toml:ro` | The file itself. |
| `/path/to/your/ckan/storage:/path/to/your/ckan/storage:ro` | A placeholder: replace both sides with the path of your CKAN file store. The right side must be exactly `ckan_storage_path`. |
| `pc-cache:/var/lib/pc` | `resultCacheDir`, if you use the cache, must be inside it, for example `/var/lib/pc/cache`. |
| `args: PC_UID, PC_GID` | The owner of the file store on the host. |

```toml {title="pc.toml: the lines that matter in a container"}
[server]
listenAddress  = "0.0.0.0:8080"
resultCacheDir = "/var/lib/pc/cache"

[collector.CkanCollector]
attrs = {url = "https://ckan.example.org", token = "", verify = true, ckan_storage_path = "/path/to/your/ckan/storage"}
```

Start it:

```bash
docker compose up -d --build
curl http://127.0.0.1:8080/health
curl http://127.0.0.1:8080/ready
```

What else the compose file sets, and why:

- **`restart: unless-stopped`** and a **health check** on `/health`. `/health` does not depend on CKAN, so the container is not restarted when CKAN is down for a moment.
- **`tmpfs` for `/tmp`, 2 GB.** The secrets scan writes copies of archive members, of extracted text and of text saved as UTF-16 (as UTF-8) to `/tmp`. On a tmpfs these copies stay in memory and never reach the disk. If the tmpfs is full, the analysis continues, and the result has an error that says for how many files the secrets scan failed: `Secrets scan failed for 3 files: a temporary copy could not be written (retry later).`
- **Logging** with the `json-file` driver, 10 MB per file, 5 files.
- **The network `proxy-network`.** Its name `your_proxy_network` is a placeholder. Put in the name of an existing Docker network, or remove the block.

## Memory and CPU

- pc uses up to `maxCores` cores (default 4). The secrets scanner and the PDF workers are separate processes, so the container can briefly use up to twice that.
- PDF text is read in up to `min(4, maxCores)` worker processes. You see them in `ps` as `pc-server __pc-pdf-worker`. Each one needs memory of its own.
- `maxMemory` bounds the file content in memory; see [Memory](../configuration/#memory). The server logs the Go memory limit at start, in a plain line with `Go memory limit:` after the time.
- The tmpfs counts as memory. The secrets scan keeps at most a quarter of `maxMemory` of copies there at once (256 MiB at the default): when that is full, it scans the copies and deletes them. This quarter is part of `maxMemory`, not added to it.

### PDF worker processes

- The workers are the server program itself, started again with a special argument. Starting that by hand does nothing useful.
- Workers start when the first PDF arrives. A scan without PDFs starts none. A worker that has been idle for one to two minutes ends. A worker that has been idle for a second or longer also ends when a read has to wait for memory.
- When the server ends, the workers end too. On Linux this also holds when the server is killed.
- **Do not replace the program file under a running server.** Workers started afterwards are the new version. If they do not fit the running server, PDFs are not read, and the result has an error with the reason "the PDF reader is not available (retry later)", until you restart the server. Nothing is scanned wrongly.

## nginx

nginx takes the HTTPS connections and passes the requests on. Use this `location` in your HTTPS server block:

```nginx {title="nginx"}
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_read_timeout 330s;
}
```

- **`X-Real-IP`** carries the address of the real client. The server uses it for the rate limit per address.
- **`proxy_read_timeout`** must be at least `requestTimeoutSeconds` plus 30 seconds. With the default of 300 that is 330 seconds. Otherwise nginx gives up before the server has answered.

Tell the server which proxy it may believe:

```toml
[server]
trustedProxies = ["127.0.0.1/32"]
```

- `trustedProxies` lists the address nginx connects **from**, as the server sees it. For a proxy on the same host that is often `127.0.0.1/32`. If the connection passes through a Docker network, it is an address of that network, for example `172.17.0.0/16`. The field `client_ip` in the access log shows which address the server sees.
- Entries must be networks in CIDR form without host bits: `192.0.2.0/24` for a network, `192.0.2.7/32` for one host. IPv4 addresses written in IPv6 form (`::ffff:127.0.0.1/128`) are refused; write `127.0.0.1/32`. A wrong entry stops the server at start.
- Without a proxy, leave `trustedProxies` empty. The server then ignores `X-Real-IP` and uses the address of the connection.
- If the proxy is not trusted, all users share one rate limit, because every request seems to come from nginx.

For a frontend that calls the server from the browser, set `allowedOrigins` to the exact address of the frontend, for example `["https://frontend.example.org"]`.

HTTPS is required for every setup that is not purely local, because the CKAN token is sent in a header.

## Logs

The server writes its log to stdout as JSON, one line per event. Only the lines about its own start and stop, and an error that keeps it from starting, are plain text on stderr. It writes no log files. Docker keeps and rotates the log; the compose file sets 5 files of 10 MB.

- The access log has one line per request, with `request_id`, method, path, `package_id`, status and `latency_ms`.
- The token is never logged.
- The client address is logged only with `logClientIP = true`. It is personal data; the log rotation limits how long it is kept.
- Details of a failed request are in the log under its `request_id`.
- With `logClientIP = true`, a request that carries an `X-Real-IP` header also gets a field `real_ip`. It is the header as sent and is not checked against `trustedProxies`, so a client can put anything there.

With plain `docker run`, set the rotation yourself:

```bash
docker run --log-driver json-file --log-opt max-size=10m --log-opt max-file=5 ... pc-server
```

### Records about the analysis

| Record | Meaning |
|---|---|
| `analysis_start` | An analysis starts, or a result comes from the cache. A request that waits for a free analysis slot and is turned away gets none. Fields: `request_id`, `package_id`. |
| `analysis_done` | One analysis has finished. Fields: `request_id`, `package_id`, `duration_ms`, `file_count` (the collected files), `files_with_warnings` and `files_with_errors`. The last two are counted as in the [JSON summary](../output/#summary). |
| `analysis_cached` | The response came from the result cache. Fields: `request_id`, `package_id`, `duration_ms`. |
| `analysis_cancelled` | The analysis stopped before it ended: the caller went away, the server is stopping, or the time limit of the analysis passed. Level `WARN`. Fields: `request_id`, `package_id`, `duration_ms`, `cause`. |
| `response_body_failed` | The result could not be turned into the response; the caller gets `500 internal_error`. Level `ERROR`. Fields: `request_id`, `package_id`, `error`. |
| `scan_diagnostic` | A line for the operator from one analysis, at level `WARN`. Always with `request_id` and `package_id`. A line about the run as a whole has `message`; when a check crashed, `message` says where, for example `Check HasOnlyASCII on file 'data.csv' panicked: …`, followed by the Go stack trace. A line about one warning or error of the result has `type`, `check`, `message` (the sentence of the result) and `detail` (the system's error text); for a file also `subject` (its name), `path` and, for an archive member, `archive` (the path of the archive). Only warnings and errors with a system error text get a line. |

### Records about CKAN and the cache

| Record | Meaning |
|---|---|
| `ckan_upstream_outcome` | One call to CKAN. `ckan_action` is `package_show` or `package_search`. Then either `ckan_status`, or `transport_error_class`: `transport` (no answer), `unusable_body` (an answer that cannot be used), `resource_unreadable` or `collector`. |
| `ckan_probe_failed` | The cache could not ask CKAN whether a package has changed. The request itself succeeded with a full analysis. |
| `admin_alert_suppressed`, `admin_alert_failed` | An alert mail was left out or could not be sent. |
| `result_cache_uncacheable` | The result cannot be cached, because CKAN gives the package no usable `metadata_modified`. Fields: `request_id`, `package_id`, `metadata_modified`. |
| `result_cache_write_failed` | The result could not be written to the cache. The response is not affected. Level `WARN`. Fields: `request_id`, `package_id`, `error`. |

Each cache check also has a field `probe_result`: `matched` (the cached result was returned), `stale` (the package has changed), `unusable` (CKAN's answer did not identify the package) or `failed`.

One `stale` per change of a package is normal. **`stale` on every request for the same package means the cache never hits.** Possible causes are a search index that lags behind, or a `resultCacheMaxAgeHours` that is shorter than the time between requests. Watch this ratio: the requests all succeed, so nothing else shows the problem.

## Stopping and updating

On `docker stop` the server gets `SIGTERM`. It closes its listening port at once and lets the running analysis finish. New connections are refused, so `/health` and `/ready` no longer answer, and nginx answers callers with `502`. Only a request on a connection that is already open gets `503 server_restarting`. Docker waits for the time in `stop_grace_period` and then kills the container.

To update: build the new image and start the container again.

```bash
git pull
docker compose up -d --build
```

Every start empties the result cache, so results from the old version are not returned.

## Built-in protections

These are fixed in the server and need no setting:

- Request headers must arrive within 10 seconds and may be 1 MiB at most. A request must be read within 30 seconds.
- The time to write a response is `requestTimeoutSeconds` plus 30 seconds, so a `504 analysis_timeout` can always be sent.
- The body of an analyse request is limited in size.
- An unexpected failure inside a request is answered with `500 internal_error`. The server keeps running, and no internal detail reaches the caller.

## Settings that are intentional

Some values in the repository's files look like mistakes but are chosen on purpose.

| Setting | Where | Effect |
|---|---|---|
| `stop_grace_period: 10s` | `docker-compose.yml` | Docker waits 10 seconds for the server to stop. An analysis that is still running after that is cut off, and the caller has to send the request again. To let analyses finish, the value would have to be longer than `requestTimeoutSeconds` plus 30 seconds. |
| Port bound to `127.0.0.1` | `docker-compose.yml` | The server can be reached only from the host itself, where nginx runs. |
| `trustedProxies = ["127.0.0.1/32"]` | `pc.toml` | Only a connection from this address may set `X-Real-IP`. |
| `verify = true` for the CKAN collector | `pc.toml` | The server checks the TLS certificate of CKAN. |

Two more points are fixed by design, not by a setting:

- **The result cache is emptied at every start.** The server does not try to find out whether the old entries would still be valid.
- **One analysis at a time.** There is no setting to raise this.
