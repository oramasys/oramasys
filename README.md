# oramasys

Hardware-aware multi-agent **orchestration system** — the graph DSL + FastAPI
surface layered on top of the `perpetua-core` kernel. Imports `perpetua-core`;
the kernel never imports `oramasys` (one-way boundary).

## Architecture Map

[ARCHITECTURE.md](ARCHITECTURE.md) is the concise map of component ownership,
graph meanings, evidence boundaries, and constellation composition. It is
navigation and design guidance, not a runtime-readiness claim.

## Layout

```
bin/            # thin executables (bin/serve → uvicorn orama.api.server:app)
scripts/        # repo tooling (Telos authority check; reporting/ PR comment+summary;
                #   qualification, operator serving-evidence and grant composition scripts)
config/         # example serving profile
docs/           # contracts, ADRs, runbooks and dated evidence records
requirements/   # compatibility pins, generations and qualification records
tests/oracles/  # isolated framework compatibility oracles
src/
  orama/        # the package (import orama)
    api/        # FastAPI surface (server.py: app) + authz/ (S-AuthZ)
    auth/       # AuthManager, binding store, optional AuthProviders
    compat/     # explicit compatibility facades; importing activates nothing
    deploy/     # serving deployment profile and loaded-identity observation
    discovery/  # Telos-backed health probes + backend registry I/O
    gateway/    # Gateway Lifecycle orchestration + owner ports (outbound dialer; not docs search)
    graph/      # orchestration graph + perpetua dispatch bridge
    knowledge/  # read-only docs search (HTTP + MCP search_docs + A2A), static /knowledge page
    providers/  # provider invocation contracts, outbound ledger, dark foreign transport
    workspace/  # offline local-workspace artifact workflow and verifier
  tests/        # test suite (pytest)
Makefile        # dev-install / test
LICENSE
pyproject.toml  # build (hatchling, src-layout) + pytest config
```

Source lives under `src/` (PyPA src-layout); imports stay `import orama` via
`tool.hatch.build.targets.wheel.packages = ["src/orama"]` and pytest
`pythonpath = ["src"]`.

## Develop

PR reporting (v2): prefer `scripts/reporting/report_pr.py` (comment-first). Body append for the `## Summary` convention: `scripts/reporting/append_pr_summary.py`. `gh` is a local trusted subprocess — not Telos. See `docs/reporting/text-metadata-integrity-and-review-completeness.md`.

**2027-01-01:** the body-append operator grant is v2's own: key in Keychain service `oramasys.pr_body_grant.hmac` (elsewhere `~/.oramasys/secrets/pr_body_grant_hmac`; tests set `ORAMASYS_PR_BODY_GRANT_HMAC_SECRET`), acknowledgement and nonce ledger under `~/.oramasys/`. `python3 scripts/reporting/grant_lib.py mint --repo <owner/repo> --pr <n> --file <note.md>` creates the key on first use. v1 keys and grants are not accepted, and v2 grants are not accepted by v1.


```bash
make dev-install                    # venv + editable installs
make check-telos-network-authority  # reject raw production network paths
make test                           # authority gate + pytest src/tests
bin/serve                           # run the API
```

Requires Python ≥ 3.11. `make dev-install`/`make test` still support a sibling
`../perpetua-core` checkout for fast local iteration. `pyproject.toml` also pins
Core, Telos and Agate by immutable Git commit so clean CI installs are
reproducible. Phylax is not a base dependency: the opt-in `grant-serving` extra
pins it for script-side composition outside `src/orama`.

## Control-plane auth (S-AuthZ)

Inbound HTTP on the glass window is capability-declared and bearer-authorized:

| Env | Role |
|-----|------|
| `ORAMASYS_CONTROL_PLANE_TOKEN` | Shared Bearer for non-public routes (`POST /run`, knowledge search/MCP/A2A). **503** if unset on protected routes. |
| `ORAMA_INSECURE_DEV` | Skip auth only when the **actual listen host** is loopback (`ORAMA_LISTEN_HOST` from `bin/serve`, else `UVICORN_HOST`, else `ORAMA_BIND_HOST`). Never skipped when `ORAMA_BIND_LAN` is set or the listen address is non-loopback (`0.0.0.0`, `::`, …). |
| `ORAMA_BIND_LAN` | Bind all-interfaces; requires a non-weak control-plane token (fail-closed). |
| `ORAMA_BIND_HOST` | Loopback host override (default `127.0.0.1`). Non-loopback values require LAN policy. |
| `ORAMA_LISTEN_HOST` | Set by `bin/serve` to the validated Uvicorn host so runtime auth matches the bind. |
| `ORAMA_LAN_BIND_HOST` | LAN host override when `ORAMA_BIND_LAN` is set. |

**2027-01-01:** v2 has its own token. v1's `ORAMA_CONTROL_PLANE_TOKEN` is not read, so a host that set only that one now answers **503** (and refuses a LAN bind) until the v2 value exists. Create one with `python3 -c 'import secrets; print(secrets.token_hex(32))'` and do not reuse v1's value. Leave v1's variable in place for v1.

`GET /health` stays public. The Knowledge Portal agent card (`GET /.well-known/agent-card.json`, metadata only) is public and advertises that `/api/a2a` requires Bearer. `GET /knowledge` is a **data-free** HTML shell (PUBLIC; needs reviewer sign-off — see below). All documentation **data** routes stay `READ`. Auth is **Bearer header only** (no cookie / S-Session in this release). CORS is deferred to S-Network.

### Knowledge Portal

Read-only Markdown search over the local docs tree, shared by the HTTP API, MCP, and A2A. This is an end-user portal, not developer tooling. It does **not** live under `orama.gateway` (that package is the outbound model dialer under Telos). There is **no outbound network egress**.

| Route | Capability |
|-------|------------|
| `GET /api/knowledge/search` | `READ` (Bearer) |
| `POST /api/mcp` | `READ` — `initialize`, `server/discover`, `notifications/initialized` (202), `tools/list`, `tools/call` `search_docs` |
| `POST /api/a2a` | `READ` — `message/send` runs a docs search; `tasks/get`/`tasks/cancel` → JSON-RPC -32001; no push notifications |
| `GET /.well-known/agent-card.json` | `PUBLIC` — metadata only; `securitySchemes.bearer` |
| `GET /knowledge` | `PUBLIC` — data-free HTML shell. Token stays in page memory. Response CSP hashes inline JS/CSS (no `unsafe-inline`); `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`. Isolated so this PUBLIC entry is easy to drop. |

Intentional divergence from orama-system #371: v1 made Class-0 knowledge public-read. v2 does **not**. Loopback `ORAMA_INSECURE_DEV=1` still skips Bearer for every route, which is the local no-token UX without opening a LAN filesystem scan.

MCP requires `Mcp-Protocol-Version: 2026-07-28` (older revisions are rejected). The agent-card `url` is derived from the request `Host` / `base_url` (fine on loopback).

| Env | Role |
|-----|------|
| `ORAMA_DOCS_ROOT` | Docs tree to index. Default is `<repo>/docs` from a source checkout (`search.py` parents[3]). **Required for installed wheels** — `docs/` is not packaged. A missing root yields no hits. Scan order when `ORAMA_KNOWLEDGE_MAX_FILES_SCAN` truncates is filesystem `rglob` order (non-deterministic). |
| `ORAMA_KNOWLEDGE_MAX_FILES_SCAN` | Cap on files visited per search (default 2000). |
| `ORAMA_KNOWLEDGE_MAX_CONCURRENT_SEARCHES` | Fail-fast busy slot count (default 4). Extra callers get HTTP 503 / JSON-RPC -32000. |
| `ORAMA_KNOWLEDGE_SEARCH_TIMEOUT_S` | Search deadline, floor 0.5s (default 8). Timeout → 503 / -32000. |

Path-traversal is rejected (`Path.resolve()` + `relative_to` the docs root; API never takes a file path). Optional AuthProviders stay optional and never replace Bearer. `ORAMA_INSECURE_DEV` loopback behaviour is unchanged.

## Local workspace proof of concept

`POST /api/workspace/run` accepts a bounded task plus selected local source
passages and produces an extractive `evidence.csv` with a canonical receipt.
The verifier re-parses the CSV and checks source bindings, hashes, row count,
and spreadsheet safety. It uses no model, network, persistence, or external
sharing. Privacy is `local` by default; `sources`, `redacted`, and `open` are
explicit per-run preferences that remain inert until a qualified transport
adapter consumes them.

Use `GET /api/workspace/capabilities` to inspect the current limits. See the
[local workspace plan](docs/plans/2026-10-16-local-workspace.md) for the
contract, roadmap, and verification scope.

Optional AuthProviders (disabled by default) never replace local secrets:

| Env | Provider |
|-----|----------|
| `ORAMA_AUTH_GOOGLE_OIDC` + `ORAMA_GOOGLE_CLIENT_ID` | Google OIDC (Authlib); optional `ORAMA_GOOGLE_JWKS_JSON` for local verify |
| `ORAMA_AUTH_TWITTER_X` + `ORAMA_TWITTER_CLIENT_ID` | X/Twitter OAuth (Authlib, PKCE-ready); HTTP attest needs `ORAMA_TWITTER_ARTIFACT_SECRET` (≥32 UTF-8 bytes) + `X-Twitter-OAuth-Artifact` |
| `ORAMA_AUTH_BUZZ_NIP98` | NIP-98 Nostr verify (`ORAMA_NIP98_SKEW_SEC`, `ORAMA_NIP98_REQUIRE_PAYLOAD`, `ORAMA_NIP98_REPLAY_MAX`) |
| `ORAMA_AUTH_BITCHAT_PROXIMITY` | BitChat-compatible Noise XX over BLE-shaped proximity (`ORAMA_BITCHAT_RSSI_THRESHOLD_DBM`) |
| `ORAMA_FLEET_BINDING_PATH` | Local binding artifact (default `.local/fleet-binding.json`) |

Firebase-shaped adapter remains a **stub** (never root of trust). BitChat is optional proximity attest of a Noise static-key fingerprint — it never authorizes `POST /run` or gossip alone, and missing BLE never disables Bearer. Gossip HMAC (`GOSSIP_SHARED_SECRET`) remains a separate mesh channel — do not merge with HTTP Bearer.

## Network-security architecture

Oramasys is an application/workflow orchestrator, not an endpoint-security
stack. `oramasys/telos` owns endpoint identity, DNS/address admission, SSRF
policy, semantic endpoint-use authorization, connection pinning/peer
verification, redirects, proxy isolation, and TLS destination identity.

The repository enforces that boundary with
`scripts/check_telos_network_authority.py`, which rejects new raw outbound
network imports/commands under `src/orama/`. Provider and Gateway compatibility
surfaces remain thin application adapters over Telos rather than independent
secure connectors.

See:

- `docs/architecture/telos-network-authority.md`
- `docs/architecture/gateway-telos-endpoint-security-migration.md`

## Gateway Lifecycle

`orama.gateway.GatewayLifecycle` owns the idempotent user workflow,
structured progress, and routing-state materialization for local model
gateways. It deliberately does not install packages, store credentials, probe
raw endpoints, choose hardware, or operate model providers itself.

The caller injects semantic-owner adapters:

- Telos authorizes every configuration and health endpoint;
- Phylax verifies pinned artifact provenance and integrity, redacts event
  details, and decides runtime admission;
- Agate resolves hardware placement;
- Claude-Desktop-LLM operates Ollama or LM Studio and reports readiness
  (injected as `ClaudeProviderPort`; a caller-supplied adapter, not a
  constellation authority in [ARCHITECTURE.md](ARCHITECTURE.md)).

Requests require explicit operator consent scoped to the artifact id, exact
version, and `sha256:<64 lowercase hex>` digest. Mutable versions such as
`latest` are rejected. Successful routing state is keyed by the complete
immutable request, so an identical repeat run returns `already_ready` without
repeating owner operations.

`PerpetuaToolsGatewayFacade` is a temporary one-way compatibility entry point.
It delegates to Gateway Lifecycle and propagates denial, timeout, and error
results unchanged. It contains no inline legacy implementation and no silent
fallback.

## Provider invocation boundary

`orama.providers` defines immutable application-facing provider invocation
contracts. `build_graph(..., provider_invoker=None)` preserves the current
Phase-2 no-network behavior. A concrete provider invoker must use Telos
for outbound transport rather than importing a raw HTTP/socket client into
Oramasys production code. `orama.providers.foreign_transport.GuardedForeignInvoker`
is such an invoker: it ships dark (the default configuration refuses every
call) and dials only through an injected port that must be Telos-backed; see
[the transport contract](docs/foreign-provider-transport.md).
