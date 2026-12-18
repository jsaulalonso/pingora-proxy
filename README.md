# pingora-proxy

**A domain-based reverse proxy built on [Pingora](https://github.com/cloudflare/pingora), with automatic wildcard TLS certificates via ACME DNS-01.**

![Rust](https://img.shields.io/badge/rust-2024-orange)
![Pingora](https://img.shields.io/badge/built%20on-Pingora-blue)
![Docker](https://img.shields.io/badge/docker-scratch%20image-informational)

Route incoming requests by `Host` header, forward them to the right upstream, and let the proxy obtain and renew a single wildcard certificate covering every configured base domain.

## Features

- **Domain routing** — exact hosts, `*.example.com` wildcards, and a `*` catch-all.
- **HTTP and HTTPS** — HTTP/1.1 and HTTP/2 on the TLS listener.
- **Optional HTTP → HTTPS redirect.**
- **Wildcard certificates** — one certificate with `*.example.com` and `example.com` SANs for every base domain.
- **ACME DNS-01** with Cloudflare as the DNS provider.
- **Automatic renewal** with hot reload of the certificate, no restart required.
- **YAML configuration** with `${ENV_VAR}` expansion for secrets.
- **Static, self-contained binary** and a `scratch`-based Docker image.

## How it works

```text
          :80 / :443
client ──────────────► Pingora ── Host routing ──► upstream
                          │
                          └── ACME renewal thread
                                  │
                                  └── DNS-01 TXT records via Cloudflare
```

At startup the proxy loads the configuration, ensures a valid certificate exists, and starts the listeners. A background thread checks certificate expiry and renews it when needed; the new certificate is swapped into the TLS resolver without dropping connections.

## Quick start

Requirements: Rust (edition 2024), a C/C++ toolchain, and CMake (needed by Pingora's bundled zlib-ng).

```bash
cargo build --release

cp config.example.yaml config.yaml
export CLOUDFLARE_API_TOKEN=...

./target/release/pingora-proxy -c config.yaml
```

For local development use high ports in `config.yaml` (`8080` / `8443`) instead of `80` / `443`.

### CLI

```text
Usage: pingora-proxy [-c|--config <file>] [--once]

  -c, --config <file>  Configuration file (default: config.yaml)
  --once              Issue/renew the certificate (if needed) and exit
  -h, --help          Print help
```

## Docker

The Dockerfile builds the binary in a musl-based Rust image and copies it into a `scratch` runtime image. The result is a single static binary plus a CA bundle.

```bash
docker build -t pingora-proxy .

docker run --rm \
  -p 80:80 -p 443:443 \
  -v "$PWD/config.yaml:/data/config.yaml:ro" \
  -v "$PWD/certs:/data/certs" \
  -e CLOUDFLARE_API_TOKEN \
  pingora-proxy
```

The container uses `/data` as its working directory, so relative paths in the configuration (for example `storage_dir: ./certs`) resolve inside that directory. Mount the certificate directory if you want certificates to survive container restarts.

The runtime image is `scratch`: it has no shell and no package manager. Docker injects `/etc/hosts` and `/etc/resolv.conf` at runtime, which is what the static binary uses for DNS resolution. The CA bundle is copied from the build stage and exposed through `SSL_CERT_FILE`.

To run as a non-root user, use unprivileged ports in the configuration (for example `8080` / `8443`), map them with `-p 80:8080 -p 443:8443`, and pass `--user` to `docker run`.

## Configuration

See [`config.example.yaml`](config.example.yaml) for a complete example.

### Top level

| Key | Default | Description |
| --- | --- | --- |
| `listen` | required | Listener addresses. |
| `redirect_http_to_https` | `true` | Redirect HTTP to HTTPS when an HTTPS listener exists. |
| `tls` | `{}` | Certificate files used when ACME is disabled, or as an override of where ACME stores its certificate. |
| `acme` | disabled | ACME certificate management. |
| `routes` | required | Routing table. |

### `listen`

```yaml
listen:
  http: "0.0.0.0:80"    # optional
  https: "0.0.0.0:443"  # optional
```

At least one listener is required.

### `routes`

```yaml
routes:
  - domains: ["app.example.com"]
    upstream: "127.0.0.1:8080"

  - domains: ["*.example.org", "example.org"]
    upstream: "https://backend.internal:8443"
    sni: "backend.internal"
    preserve_host: true

  - domains: ["*"]
    upstream: "10.0.0.10:9000"
```

| Key | Default | Description |
| --- | --- | --- |
| `domains` | required | Exact hosts, `*.example.com` wildcards, or `*` for the catch-all. |
| `upstream` | required | `host:port`, `http://host:port`, or `https://host:port`. |
| `sni` | upstream host | TLS SNI when connecting to the upstream. |
| `preserve_host` | `true` | Keep the original `Host` header. When `false`, the upstream host is sent. |

Hosts are matched case-insensitively, ignoring the port and a trailing dot. The most specific match wins: exact host first, then the longest wildcard suffix, then `*`.

The proxy adds `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto`, and `X-Real-IP` to upstream requests.

Upstream DNS is resolved at startup and cached for 60 seconds with stale-while-revalidate, so requests never perform a blocking DNS lookup.

### `tls`

Required with an HTTPS listener when ACME is disabled:

```yaml
tls:
  cert_file: "./certs/wildcard.crt"
  key_file: "./certs/wildcard.key"
```

With ACME enabled these are optional; they default to `wildcard.crt` / `wildcard.key` inside `acme.storage_dir`.

### `acme`

```yaml
acme:
  enabled: true
  email: "admin@example.com"
  directory_url: "https://acme-v02.api.letsencrypt.org/directory"
  storage_dir: "./certs"
  renew_before_days: 30
  check_interval_hours: 12
  dns_propagation_timeout_secs: 120
  domains: []
  dns_provider:
    type: cloudflare
    api_token: "${CLOUDFLARE_API_TOKEN}"
```

| Key | Default | Description |
| --- | --- | --- |
| `enabled` | `false` | Enable ACME certificate management. |
| `email` | required | Contact address for the ACME account. |
| `directory_url` | Let's Encrypt production | ACME directory URL. |
| `storage_dir` | `./certs` | Account credentials, certificate, and key location. |
| `renew_before_days` | `30` | Renew when the certificate expires within this many days. |
| `check_interval_hours` | `12` | How often the renewal thread checks the certificate. |
| `dns_propagation_timeout_secs` | `120` | How long to wait for TXT propagation before continuing. |
| `domains` | derived from routes | Base domains to request wildcard certificates for. |
| `dns_provider` | required | DNS provider used for DNS-01. |

When `domains` is empty, base domains are derived from the route host names using the Public Suffix List: `app.example.com` → `example.com`, `foo.example.co.uk` → `example.co.uk`.

### Cloudflare DNS provider

```yaml
dns_provider:
  type: cloudflare
  api_token: "${CLOUDFLARE_API_TOKEN}"
  # zone_id: "0123456789abcdef0123456789abcdef"
```

Alternative authentication with a global API key:

```yaml
dns_provider:
  type: cloudflare
  api_key: "${CLOUDFLARE_API_KEY}"
  email: "admin@example.com"
```

Create a Cloudflare API token with:

- `Zone → Zone → Read`
- `Zone → DNS → Edit`

restricted to the zones you manage. If `zone_id` is omitted, the zone is discovered by walking up the domain labels.

### Environment expansion

`${NAME}` references are expanded in secret-bearing fields: `acme.email`, and the Cloudflare `api_token`, `api_key`, `email`, and `zone_id`. Startup fails if a referenced variable is missing.

## Certificates

- A **single certificate** is requested with a wildcard and apex SAN per base domain: `*.example.com`, `example.com`, `*.example.org`, `example.org`, ...
- ACME account credentials are stored in `acme.storage_dir/acme-account.json` with mode `0600`; the private key is also written with mode `0600`.
- On startup the certificate expiry is checked. If it expires within `renew_before_days`, or cannot be loaded, a new certificate is requested.
- If renewal fails but a previous valid certificate exists, the previous one is kept and a warning is logged.
- Renewed certificates are hot-reloaded into the TLS listener.
- Failed ACME orders are retried up to three times with fresh TXT records.

### Staging

Use Let's Encrypt staging while testing to avoid production rate limits:

```yaml
directory_url: "https://acme-staging-v02.api.letsencrypt.org/directory"
```

Delete `acme-account.json` when switching ACME directories: the account is tied to the ACME server.

### DNS-01 flow

1. Create every `_acme-challenge.<domain>` TXT record needed by the order through the Cloudflare API. Wildcard and apex authorizations share the same record name, so all values are created before any challenge is marked ready.
2. Poll public DNS-over-HTTPS resolvers (Cloudflare and Google) until every TXT value is visible, up to `dns_propagation_timeout_secs`. This check is advisory: on timeout the ACME server may still validate successfully.
3. Mark all challenges as ready and wait for the order.
4. Delete the created TXT records when the order finishes, successfully or not.

## Performance

- **Cached upstream DNS** with stale-while-revalidate; no blocking lookup per request.
- **Allocation-light routing**: the host is normalized once, wildcard suffixes are precomputed, and lookup is a hash map plus suffix comparisons.
- **Per-request logs at `debug`**, so `RUST_LOG=info` has no per-request formatting cost. Use `RUST_LOG=debug` for access logs.
- **Lock-free certificate lookup** during the TLS handshake (`ArcSwap`); renewal happens on a separate thread.
- **HTTP/2** enabled on the HTTPS listener.
- **Release profile** with thin LTO and a single codegen unit.

## Development

```bash
make release          # optimized binary at target/release/pingora-proxy
make debug            # fast unoptimized build
make test             # cargo test
make clippy           # clippy with -D warnings
make run CONFIG=config.yaml
make once CONFIG=config.yaml   # renew the certificate if needed and exit
make docker           # build the scratch Docker image
```

Without `make`:

```bash
cargo test
cargo clippy --all-targets
RUST_LOG=debug cargo run -- -c config.yaml
```

## Limitations

- Cloudflare is the only DNS provider implemented (the configuration enum is ready for more).
- `*.example.com` does not cover `example.com`; the apex is included in the certificate for that reason.
- The same certificate is served for every SNI: run this proxy only for the configured domains.
- No HTTP/3, admin API, or metrics endpoint.
