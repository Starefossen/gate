# Gate

![Gate](assets/gate-hero.png)

Kubernetes-native TLS-terminating L7 reverse proxy that selectively exposes
Knative services to the internet. Sits in front of Kourier (Envoy) and closes
domain-fronting vulnerabilities by terminating TLS and strictly enforcing that
the HTTP `Host` / `:authority` matches the negotiated TLS SNI and allowlist.

## How It Works

```text
Internet → [Gate :443] ──── TLS termination ────→ [Kourier/Envoy] → [Knative Service]
                │           SNI == Host check
                │           (421 if mismatch)
                ↑
        SNI/Host allowlist
        & TLS secrets from
        Knative annotations
```

1. Gate watches all Knative Services and DomainMappings for the
   `gate.flaatten.org/expose: "true"` annotation. A DomainMapping needs its own
   annotation; exposing the target Service does not expose its custom domains
2. Gate watches Kubernetes TLS secrets (`type=kubernetes.io/tls`) strictly within
   its own `gate` namespace via a namespaced Role, dynamically loading and
   hot-reloading TLS certificates provisioned by cert-manager
3. Incoming TLS connections: SNI is checked against the allowlist. Unknown or
   unauthorized SNIs are rejected during the TLS handshake
4. For each HTTP request (HTTP/1.1 and HTTP/2 via ALPN), Gate verifies that
   `Host` / `:authority` (port stripped, lowercased) matches the negotiated SNI
   and is present in the allowlist. Any mismatch (such as domain fronting) is
   rejected with `421 Misdirected Request`
5. Legitimate requests are forwarded over TLS to Kourier with connection
   pooling, keep-alive, streaming bodies, WebSocket upgrade support, and
   `X-Forwarded-For` and `X-Forwarded-Proto` headers
6. Incoming plain HTTP connections (:80) are never forwarded: allowlisted hosts
   get a 301 to `https://<host><path>`, non-matching traffic gets 403

Details (moved from the home repo's RFC 001 and `AGENTS.md`):

- Gate binds `0.0.0.0:8443` and terminates every connection with `rustls`.
- In HTTP/2 a client can reuse one connection across co-hosted exposed domains;
  a fronted stream is reset without breaking the connection.
- Upstream is `https://kourier.kourier-system.svc:443`, with the upstream SNI set
  to the validated host. The Kourier hop costs about 1–3 ms.
- LAN clients still resolve `*.fn.flaatten.org` to Kourier directly, so gate
  needs no split DNS or firewall change. Gate uses about 20–30 MiB RAM.

## Configuration

| Variable        | Default                      | Description                   |
| --------------- | ---------------------------- | ----------------------------- |
| `UPSTREAM_HOST` | `kourier.kourier-system.svc` | Backend to forward traffic to |
| `UPSTREAM_PORT` | `443`                        | Backend TLS port              |
| `TLS_LISTEN`    | `0.0.0.0:8443`               | TLS proxy listen address      |
| `HTTP_LISTEN`   | `0.0.0.0:8080`               | HTTP redirect listen address  |
| `MAX_CONN`      | `256`                        | Global concurrent connection cap (sized for 128Mi memory limit) |
| `MAX_CONN_PER_IP` | `50`                       | Per-client-IP concurrent connection cap |
| `HEALTH_LISTEN` | `0.0.0.0:9090`               | Health check endpoint         |
| `REQUEST_TIMEOUT_SECS` | `120`                 | Deadline for upstream response headers, counted from when the request is forwarded. Includes the time the client spends sending the request body |
| `HEARTBEAT_URL` | unset (off)                  | HTTPS URL that receives a `POST` every minute while the allowlist is fresh, for a dead-man check. See [Kubernetes API outages](#kubernetes-api-outages) |
| `HEARTBEAT_TOKEN` | unset                      | Bearer token for `HEARTBEAT_URL`; required when the URL is set |
| `RUST_LOG`      | `gate=info`                  | Log level filter              |

`REQUEST_TIMEOUT_SECS` caps how long an upload may take: a request whose body is
still being sent when the deadline passes is aborted with 504. Raise it before
exposing an app that accepts large uploads (size it for the largest file over the
slowest expected uplink), and keep it at or below the Knative revision timeout.

### Kubernetes API outages

When the Kubernetes API is unavailable, Gate keeps serving the last known
allowlist. No host is added, and removals apply once the API answers again.

Gate restarts each watch with a full list every 5 minutes. A completed list is
the only thing that counts as confirmation, so a quiet watch stays fresh and one
that hangs without an error does not.

- `/ready` on `HEALTH_LISTEN` returns 503 until services, domain mappings and
  secrets have all been listed once. After that it stays 200, with the time since
  the last confirmation in the body: `allowlist_age_seconds 42`.
- With `HEARTBEAT_URL` set, Gate posts to it every minute as long as the last
  confirmation is at most 15 minutes old. Alert when the posts stop. The URL can
  be a Gatus external endpoint:
  `https://gatus.example.org/api/v1/endpoints/<group>_<name>/external?success=true`.
  An invalid URL or a missing token is logged as an error and turns the heartbeat
  off; the proxy still starts.

## Exposing a Service

Exposing a service requires two steps:

### 1. Annotate Service or DomainMapping

Annotate the Knative Service or DomainMapping to add it to Gate's allowlist:

```bash
kubectl annotate ksvc my-service gate.flaatten.org/expose=true
```

To remove access:

```bash
kubectl annotate ksvc my-service gate.flaatten.org/expose-
```

### 2. Add Certificate Manifest in `gate` Namespace

Gate only reads TLS secrets in its own `gate` namespace. Add a cert-manager `Certificate` in `apps/gate/config/certificates.yaml`:

```yaml
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: my-service.fn.flaatten.org
  namespace: gate
spec:
  secretName: my-service.fn.flaatten.org-tls
  issuerRef:
    name: letsencrypt-prod
    kind: ClusterIssuer
  dnsNames:
    - my-service.fn.flaatten.org
```

> [!NOTE]
> If an allowlisted host does not yet have a matching certificate in the `gate` namespace, Gate logs a clear warning:
> `allowlisted host has no matching TLS certificate in gate namespace`
> Client TLS handshakes for that host will fail until the secret is populated.

## Deploy

Requires a Kubernetes cluster with Knative Serving and Kourier installed.

```bash
mise run build        # Build Docker image and push to registry
mise run deploy       # Deploy to Kubernetes
mise run full-deploy  # Build + deploy
mise run status       # Check deployment status
mise run logs         # Tail logs
mise run delete       # Remove all resources
```

`deploy`, `full-deploy`, `redeploy` and `delete` stop before touching anything unless kubectl
points at the home cluster (`https://192.168.40.10:6443`).

### Kubernetes Resources & RBAC

The deployment creates:

- **Namespace** `gate`
- **ServiceAccount** `gate` with:
  - `ClusterRole`: `services` and `domainmappings` in `serving.knative.dev` (`get`, `list`, `watch`)
  - Namespaced `Role` in namespace `gate`: `secrets` (`get`, `list`, `watch`)
- **Deployment** (distroless container, 16Mi request / 128Mi memory limit)
  - Memory limit is set to 128Mi: at `MAX_CONN=256`, each active TLS + HTTP/2 connection consumes ~200-400 KiB (buffers, rustls sessions, and task state), requiring ~64-100 MiB under peak concurrent load, leaving sufficient headroom for dynamic cert loading and streaming without OOM-killer pressure.
- **LoadBalancer Service** on the external IP pool (ports 80, 443)
- **CiliumNetworkPolicy** allowing internet ingress and egress to Kourier, K8s
  API, and DNS

#### Secret Isolation & Least Privilege

Gate avoids cluster-wide secrets access:
- **Namespaced Role:** Gate reads TLS secrets only within its own `gate` namespace via a namespaced Role and field selector `type=kubernetes.io/tls`.
- **Cert-Manager Provisioning:** Services exposed through Gate have their public certificates explicitly provisioned in `gate` namespace, preventing Gate from accessing application secrets, tokens, or private data in workload namespaces.

## Development

```bash
cargo test            # Run unit and integration tests
cargo check           # Type check
cargo clippy          # Lint checks
cargo fmt --check     # Code style check
mise run clean        # Remove build artifacts
```

## Architecture

```text
src/
├── main.rs         # Entrypoint — spawns proxy, controller, and health tasks
├── lib.rs          # Crate root — module declarations and shared Allowlist
├── cert.rs         # Dynamic certificate store, SNI resolver, and X.509 SAN parser
├── upstream.rs     # Upstream TLS connector and connection pool for Kourier
├── heartbeat.rs    # Dead-man POST while the allowlist is fresh
├── proxy.rs        # TLS termination, L7 host validation, HTTP redirect, health
├── sni.rs          # TLS ClientHello SNI parser (legacy helper and tests)
└── controller.rs   # Knative Service/DomainMapping/Secret watcher and hot-reload
```

- **Pure Rust, zero C dependencies** — builds on distroless base image
- **L7 TLS termination** — terminates client TLS, validates Host == SNI (421 on mismatch), and re-encrypts upstream to Kourier
- **X25519 first** — clients that offer X25519 get it; others can still use P-384 or P-256. rustls ranks P-384 above X25519 regardless of provider order, so `proxy.rs` picks the server config from the ClientHello
- **Annotation-driven** — no config files or restart needed to change exposed services
- Shared `Allowlist` and `CertStore` connect controller to proxies

## License

MIT
