# C7 loaded-configuration binding — inventory and contract ledger

**Slice:** software-only synthetic binding. **Not** R5, C8, activation, or a
host service-manager integration.

**Sources:** Oramasys v2 migration and release plan (operator plan, 2026-12-15
baseline), [C7 in the master closure plan on GitHub][closure-plan],
[loaded-deployment identity ADR](../adr/loaded-deployment-identity.md),
merged PR #92 `load_with_identity`.

**Owned synthetic entry point:** `orama.deploy.synthetic_runtime:run_inert`.
The fixtures call it in process. The HTTP API, `bin/serve`, and serving scripts
have no route to it.

**Capture-failure effect (this harness only):** refuse qualification; do not
invent a successful identity; do not start a service. Effect on real process
startup is an operator decision and is not wired here.

**Serving:** remains off. `ORAMA_GRANT_SERVING` is not set by the harness.
`serving_permitted` is not used as an enablement path.

Production Core pin `6d75cfe08af95992dddffab13ae3019aa9c41350` and accepted
generation bytes (`m1-gen2` record
`661371f533c9a9f3ec1d9de070580ffaef95076db79597d90de22a81290efb17`) are unchanged.

## 1. Boundary inventory

Traced from this checkout. Host-dependent choices are pending the operator.

| Location | Role today | C7 handling |
| --- | --- | --- |
| `orama.deploy.profile.load_effective` | Reads at most `MAX_PROFILE_BYTES+1` once, validates version-1 YAML, selects node, applies downgrade-only `ORAMA_NODE_ROLE`. Missing/unreadable/no-match → client fallback. Malformed → `ProfileError`. Returns mutable `EffectiveNode`. | Unchanged legacy loader. |
| `orama.deploy.identity.load_with_identity` | Snapshots `ORAMA_SERVING_PROFILE`, `ORAMA_NODE_ID`, `ORAMA_NODE_ROLE`; one load; frozen public projection. | Capture source for the binding. |
| `orama.deploy.profile.main` / `python -m orama.deploy.profile` | CLI `show`/`plan`/`validate` calls `load_effective` then `check_startup`. Not proven as the host service entry. | Legacy caller semantics intact; not the C7 consumer. |
| `bin/serve` | FastAPI/Uvicorn launcher. Does not load the serving profile. | Not wired. Must stay inert. |
| `orama.deploy.profile.serving_permitted` / `check_startup` | Consume mutable `EffectiveNode` plus grant flag and D6 matcher. Default matcher never approves. | Unchanged. Mutation of `effective` can still change these callers; C7 consumption is a separate bound API. |
| `orama.compat.policy.load_policy` | Bounded JSON graph policy; `policy_id` of validated non-secret content. | Synthetic fixture capture via `capture_policy_bytes`. |
| `scripts/verify_installed_identity.py` / `verify_phylax_pin.py` | Installed wheel/provenance/import observations outside checkout. | Not invoked. Synthetic installed fixture digest only. |
| `scripts/operator_serving_checks.sh` | Operator collector; preserves unset serving flag. | Out of scope. |
| Hostname via `platform.node()` | Used when `ORAMA_NODE_ID` is unset. | Host-dependent. Harness tests always supply `ORAMA_NODE_ID`. |
| Default profile path (`config/serving-profile.yml` relative to checkout) | Fallback path when env unset. | Host/install dependent. Harness supplies `ORAMA_SERVING_PROFILE` as a fixture path. |
| Interpreter / import provenance / consumer wheel | Verifier-owned. | Marked unobserved except synthetic fixture digest. |
| Reload / service manager / filesystem ACL | No service reload API in this tree. `Path.open` is byte identity, not pathname/ACL proof. | Reload = new synthetic generation. Filesystem identity `unsupported`. |

## 2. Vertical-slice contract ledger

Each row: configuration input → captured identity → consumer. Old contract is
PR #92 return-time observation. New contract is bind-then-consume on the
synthetic entry point.

| Input | Owner | Old contract | New contract | Provenance | Refusal | Caller | Lifecycle | Rollback |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Serving profile bytes | `profile.load_effective` | Parsed into mutable `EffectiveNode`; SHA-256 of raw bytes stored on the effective object | Same load, once; public projection frozen; consumption compares canonical public bytes | Fixture file bytes read by the loader in this process | `load-refused` on malformed/OS/override errors; fallback classified `no-profile` / `unreadable-profile` / `no-matching-node` | `run_inert` | One interval; reload is a new generation | Revert this slice; legacy `load_effective` unchanged |
| `ORAMA_NODE_ID` | Profile loader | Selects node or hostname | Snapshotted with the load; not present in public output | Caller fixture env | No-match → fallback, not error | `run_inert` | Per load | Unset env; new generation |
| `ORAMA_NODE_ROLE` | Profile loader | Downgrade-only override | Classified `absent`/`same`/`downgraded`/`ignored`/`unknown` | Caller fixture env | Invalid role → `load-refused` | `run_inert` | Per load | Unset env |
| `ORAMA_GRANT_SERVING` | Profile serving switch | Enablement only with server role + approval | Observed as present/absent; harness never permits serving | Caller fixture env | Invalid value not evaluated as enablement | `run_inert` | Must remain unset for any real host | Leave unset |
| Graph policy JSON | `compat.policy` | Independent lint artifact | `PolicyCapture` with `policy_id` of validated non-secret content | In-memory fixture bytes | `policy-mismatch` or capture `refused` | Bound consumer | Per generation | Omit fixture |
| Installed set | `verify_installed_identity` | Separate process observation | `InstalledCapture` fixture digest or `unobserved` | Synthetic digest | `provenance-mismatch` | Bound consumer | Per generation | Omit fixture |
| Process generation | C7 new | None | Opaque id + sequence; not in public packet | `secrets.token_hex` in-process | `missing-binding`, `generation-mismatch`, `stale-generation` | Bound consumer | New on start/reload | Discard process |
| Offered public mapping | C7 new | None | Must parse closed schema | Caller | `unknown-field`, `unknown-schema`, `projection-mismatch` | Bound consumer | Per consume | N/A |
| Mutated `EffectiveNode` | Existing mutable API | Later use unbound | `projection-mismatch` if effective fields diverge from the private snapshot | In-process object | `projection-mismatch` | `consume_bound` | Same generation | Reload to re-bind |
| Replacement of profile bytes after capture | Filesystem | Unobserved | New load vs private snapshot → `unobserved-replacement` | Second load | `unobserved-replacement` | Bound consumer | Requires new generation to accept | Restore fixture |
| Host service identity, manager, mounts, ACL, private store | Operator | Unspecified | Pending | — | Do not claim coverage | C8 | — | — |

## 3. Public versus restricted

| Surface | Contents | Excludes |
| --- | --- | --- |
| Public projection v1 | ADR keys only | Generation id, paths, accounts, endpoints, env, raw YAML, notes, hashes of raw profile bytes, credentials |
| Public consumption decision | `schema`, `outcome` (`bound-inert`/`refused`), `source` (`synthetic-harness`), `refusal` (closed codes or null), `serving` (`inert`), `qualification` (`incomplete-synthetic`/`refused`) | Same exclusions; never `serving: permitted` |
| Restricted synthetic record | Opaque generation id, sequence, public fingerprint and canonical public bytes, policy digest/status, installed fixture status, coverage, redacted-field list | Credentials, secret values, raw secret-bearing configuration, workstation identifiers, exception text, verifier stderr |

A projection fingerprint establishes equality of public projections only.

## 4. Coverage declared incomplete

Filesystem identity, real service entrypoint, service-manager reload, installed
wheel/import verifier binding, Phylax pin observation, D6 approval, and both
C8 hosts remain unobserved. A synthetic match is `qualification:
incomplete-synthetic`.

### Windows host inputs decided by the operator (2026-12-24)

Decisions only. Nothing here is wired, observed or qualified, and the host row
in section 2 stays `Pending` until C8 observes both hosts. The macOS decisions
follow this table.

| Input | Windows decision |
| --- | --- |
| Service identity | A dedicated non-admin local account |
| Service manager | A Scheduled Task running as that account |
| Loader chain, installed artifacts, environment overrides, reload | Open. No production entrypoint exists to choose |
| Evidence location, access, integrity, retention | Private folder outside any user profile, limited to the service account, SYSTEM and Administrators; SHA-256 lists; kept one year after the host is qualified or replaced; operator-owned |
| Encryption at rest | Off by operator choice (2026-12-27). Optional, see the note below the macOS table |
| Filesystem identity proof | Not required yet. Stays `unsupported` until a separate tested design exists |
| Capture failure at startup | Start, but hold all work until it is fixed. No work is served while held |

### macOS host inputs decided by the operator (2026-12-25)

Decisions only, as for Windows: nothing here is wired, observed or qualified.
They were collected separately and not copied from the Windows answers.

| Input | macOS decision | macOS facts when decided |
| --- | --- | --- |
| Service identity | A dedicated hidden, non-admin macOS service account (UID below 500), created by the operator | No such account exists yet; existing launchd jobs run as the operator's login user |
| Service manager | A launchd system daemon (`LaunchDaemon`) with `UserName` set to that account | launchd is the host service manager; no controller daemon exists |
| Loader chain | Open. No production entrypoint exists to choose | CPython 3.13.18 with SQLite 3.53.1 on the host |
| Installed artifacts outside the checkout | Open. Depends on the loader chain | None installed |
| Environment overrides, reload | Open. Depends on the loader chain | No overrides set; no reload API; APFS volume, not case-sensitive |
| Evidence location, access, integrity, retention | Private folder outside any user home, owned by the service account and readable only by it and administrators (0700); SHA-256 lists; kept one year after the host is qualified or replaced; operator-owned | Encryption is in the next row |
| Encryption at rest | Off by operator choice (2026-12-27). Optional, see the note below this table | FileVault is off. Whether the evidence volume is encrypted is not observed: no evidence location exists yet, and some Macs encrypt internal storage with FileVault off |
| Filesystem identity proof | Not required yet. Stays `unsupported` until a separate tested macOS design exists | The code records `unsupported` for every OS |
| Capture failure at startup | Start, but hold all work until it is fixed. No work is served while held | Real startup is not wired yet |

Encryption at rest is an operator option on both hosts and off by default.
Without that choice, FileVault, BitLocker or another mechanism is never required
to install, qualify or serve. An operator who chooses it gets it for every
private store of that installation, with work held if the check fails. The ADR defines the
[option](../adr/loaded-deployment-identity.md#encryption-at-rest-an-operator-option).
File permissions are not encryption, and FileVault or BitLocker being off does
not show that a volume is unencrypted.

Both hosts now have an answer for every input. Three inputs stay open on both
hosts until a production entrypoint exists: the loader chain, installed
artifacts, and environment overrides and reload.

The synthetic harness is unchanged: it still refuses consumption on a capture
failure.

The binding holds a private in-process snapshot of the complete synthetic
effective result. It never serializes that snapshot into either evidence
packet. Public projection fingerprints describe equality of public fields.
Explicit absence is allowed for synthetic policy and installed-set fixtures.
Malformed captures and omitted offers refuse. The fixture OS is passed
through the load call without replacing the runtime OS detector.

[closure-plan]: https://github.com/diazMelgarejo/orama-system/blob/main/docs/v2/MASTER-CLOSURE-AND-IMPLEMENTATION-PLAN-2026-11-06.md
