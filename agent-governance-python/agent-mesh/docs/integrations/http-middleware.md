# HTTP Trust Middleware (Flask / FastAPI)

`TrustMiddleware` authenticates each request with an Ed25519 signature bound to the request
contents, and rejects reused nonces. It is the framework-agnostic counterpart to
[`AgentTrustMiddleware`](django-middleware.md) and verifies a byte-identical signed envelope.

> **Security notice.** Releases before this change treated a bare `X-Agent-DID` header as proof of
> identity: any caller that sent one was granted `verified=True` with a trust score of `1.0`.
> `X-Agent-DID` is attacker-controlled and now authenticates nobody on its own.

## Why headers cannot carry the key

`did:mesh` identifiers are random, not derived from the public key, so a DID is not
self-certifying. A caller-supplied `X-Agent-Public-Key` therefore proves nothing — an attacker
would simply present their own key beside a victim's DID. Verification keys and capabilities are
resolved from a trusted registry, keyed by DID:

* `X-Agent-Public-Key` is a hint only. When present it must match the registered key exactly.
* `X-Agent-Capabilities` is **ignored** for authorization. Capabilities come from the registry.

## Server Configuration

```python
from agentmesh.identity.agent_id import IdentityRegistry
from agentmesh.integrations.http_middleware import TrustConfig, TrustMiddleware

registry = IdentityRegistry()
registry.register(alice_identity)

middleware = TrustMiddleware.from_registry(
    registry,
    TrustConfig(
        audience="billing-api",           # required: identifies *this* service
        required_capabilities=["payments.write"],
        required_trust_score=0.5,
        replay_window_seconds=300,
        max_signed_body_bytes=2_621_440,  # 2.5 MiB
        io_timeout_seconds=5.0,           # whole-verification budget
    ),
    replay_cache=redis_replay_cache,      # shared, atomic
)
```

The constructor fails closed. It raises `ValueError` when `audience` is empty, when no
`peer_resolver` is supplied, or when no `replay_cache` is supplied.

### Replay cache

`replay_cache` must implement `add(key: str, ttl_seconds: int) -> bool`, returning `True` only for
the first caller to claim a key. Back it with Redis `SET NX` or memcached `add` so that nonces
cannot be reused across workers. Cache errors fail closed.

Implementations **must raise `ReplayCacheFull`** when they cannot store a key because they are at
capacity, rather than returning `False`. `False` means "this nonce was already used" — an attack —
and is reported as `401` and logged as a replay. Capacity exhaustion is an availability fault, is
reported as `503`, and must not be recorded as an attack, or the audit trail becomes unusable
during an incident:

```python
from agentmesh.integrations.http_middleware import ReplayCacheFull

class RedisReplayCache:
    def add(self, key: str, ttl_seconds: int) -> bool:
        try:
            return bool(self._redis.set(key, b"1", nx=True, ex=ttl_seconds))
        except redis.ResponseError as exc:
            if "OOM" in str(exc):
                raise ReplayCacheFull(str(exc)) from exc
            raise
```

For single-process development and tests, pass `allow_insecure_replay_cache=True` to use the
bounded in-process `InMemoryReplayCache`. It cannot detect replay across workers — do not use it in
production.

### Custom peer resolvers

A resolver that returns `None` means "this DID is not registered", and the request is rejected with
`401`. A resolver that **raises** is treated as a registry outage and reported as `503`, so a
failing identity store is never mistaken for every caller presenting bad credentials.

`sanitize_did` bounds a DID's length and character set for logging safety only. It is **not** a
validity check for any DID method. Resolvers MUST validate the method-specific syntax themselves
and MUST NOT interpolate the DID into a query, URL, or shell command without escaping — a
`did:web` resolver that builds a URL from the DID is attacker-directed by construction.

`from_registry` wraps an `IdentityRegistry`; revoked, inactive, or untrusted identities resolve to
`None` and fail closed. Supply your own resolver to read from a database or CA:

```python
from agentmesh.integrations.http_middleware import PeerCredential

def resolve(did: str) -> PeerCredential | None:
    row = db.lookup_agent(did)
    if row is None or row.revoked:
        return None
    return PeerCredential(
        public_key=row.public_key_b64,
        capabilities=tuple(row.capabilities),
        trust_score=row.trust_score,
    )

middleware = TrustMiddleware(
    config=TrustConfig(audience="billing-api"),
    peer_resolver=resolve,
    replay_cache=redis_replay_cache,
)
```

Resolver exceptions are logged and treated as "unknown agent".

## Protecting Endpoints

```python
from agentmesh.integrations.http_middleware import flask_trust_required

@app.route("/v1/payments", methods=["POST"])
@flask_trust_required(middleware)
def create_payment():
    return jsonify({"agent": g.peer_did})
```

```python
from fastapi import Depends, Request
from agentmesh.integrations.http_middleware import install_fastapi_trust

trust_dep = install_fastapi_trust(app, middleware)

@app.post("/v1/payments")
async def create_payment(result=Depends(trust_dep)):
    return {"agent": result.peer_did}
```

Both decorators read the method, undecoded target, body, and covered headers from the live
request and pass them to `verify_request`. The body is read against `max_signed_body_bytes`, and
oversized requests are rejected with `413` before verification.

!!! warning "On FastAPI, always install the dependency with `install_fastapi_trust`"

    On Flask the decorator's limit is a real memory bound. On FastAPI it is not sufficient on its
    own: FastAPI reads the request body inside its route handler **before** dependencies are
    solved, so for any route that declares a Pydantic model or form parameter the body is already
    fully buffered by the time the dependency runs.

    `install_fastapi_trust` adds the ASGI guard — which runs ahead of routing — and returns the
    dependency bound to it, so the bound cannot be forgotten. If the dependency ever runs without
    the guard in front of it, it fails closed with `500` rather than verifying an unbounded body.
    Use `install_fastapi_trust(app, middleware, optional=True)` for the anonymous-tolerant variant.

`flask_trust_required` and the dependency returned by `install_fastapi_trust` admit **only**
cryptographically authenticated callers. Anonymous requests admitted by `permissive_mode` are
rejected with `401`, because "verification produced no error" is not the same as "we know who
this is".

To serve anonymous callers deliberately, use the explicitly-named optional variants and branch on
`authenticated` inside the handler:

```python
from agentmesh.integrations.http_middleware import (
    flask_trust_optional,
    fastapi_trust_optional,
)

@app.route("/v1/public")
@flask_trust_optional(middleware)
def public_view():
    if not g.trust_result.authenticated:
        return jsonify({"tier": "anonymous"})
    return jsonify({"tier": "agent", "agent": g.peer_did})
```

## Signing Requests

Every authenticated request requires these headers:

| Header | Value |
|--------|-------|
| `X-Agent-DID` | DID registered with the peer resolver |
| `X-Agent-Timestamp` | Timezone-aware ISO-8601 timestamp within the replay window |
| `X-Agent-Nonce` | Unique base64url value containing 16 to 64 random bytes |
| `X-Agent-Signature` | Base64-encoded Ed25519 signature of the canonical request payload |

```python
import base64
import secrets
from datetime import datetime, timezone

from agentmesh.integrations.request_auth import build_request_signature_payload

timestamp = datetime.now(timezone.utc).isoformat()
nonce = secrets.token_urlsafe(16)
body = b'{"amount":100,"currency":"USD"}'
content_type = "application/json"

payload = build_request_signature_payload(
    agent_did="did:mesh:alice",
    audience="billing-api",
    timestamp=timestamp,
    nonce=nonce,
    method="POST",
    request_target="/v1/payments?mode=immediate",
    target_mode="raw",
    body=body,
    signed_headers={"content-type": content_type},
)

headers = {
    "Content-Type": content_type,
    "X-Agent-DID": "did:mesh:alice",
    "X-Agent-Timestamp": timestamp,
    "X-Agent-Nonce": nonce,
    "X-Agent-Signature": base64.b64encode(private_key.sign(payload)).decode("ascii"),
}
```

The signed envelope binds the DID, configured audience, timestamp, nonce, HTTP method, undecoded
request target, target mode, covered headers, and SHA-256 body digest. Changing any of these
values invalidates the signature, so a captured request cannot be replayed against a different
service, route, method, or body.

### Covered headers

`signed_headers` covers header *presence*, not just value: an absent header is omitted from the
envelope rather than signed as `""`, so an attacker cannot add a `Content-Type` the signer never
sent, nor strip one the signer did.

The covered set comes from `TrustConfig.signed_header_names` (default `("content-type",)`) and is
chosen by the **server**. The signature does not carry a caller-supplied list of what it covers —
unlike RFC 9421's `Signature-Input` — because a caller who chooses its own coverage can simply
decline to cover the headers that matter.

### How `request_target` is derived

`request_target` is the **undecoded** origin-form target — path and query exactly as they went on
the wire. The three integrations read it from their server's own view of the request, and those
views are not identical. Sign against the framework you are actually calling:

| Integration | Raw target source | Mount prefix included |
|-------------|-------------------|-----------------------|
| Django | `RAW_URI` or `REQUEST_URI` | Yes (`SCRIPT_NAME` + `PATH_INFO`) |
| Flask | `RAW_URI` or `REQUEST_URI` | No (Werkzeug keeps `root_path` separate) |
| FastAPI | `scope["raw_path"]` + `scope["query_string"]` | No (`Mount` strips the prefix) |

An app served under a mount prefix signs different bytes on Django than on Flask or FastAPI. One
client signature is not portable across all three in that configuration.

Signing the raw target keeps `/files/a%2Fb` distinguishable from `/files/a/b`. Percent-decoding
first collapses the two, which matters wherever a proxy, gateway, or audit log reads the target
before the application decodes it.

#### When the server does not publish a raw target

Not every server exposes one. gunicorn, uWSGI, mod_wsgi, and every ASGI server tested do; Django's
`runserver` and `RequestFactory` do not. Rather than silently downgrading to the decoded path,
verification fails with `500` and names the missing key.

To sign the decoded path instead, opt in explicitly:

```python
TrustConfig(request_target_mode="decoded")           # Flask / FastAPI
AGENTMESH_REQUEST_TARGET_MODE = "decoded"            # Django settings
```

`target_mode` is itself inside the signed bytes, so a signature produced in one mode is never
accepted in the other — a raw↔decoded downgrade fails closed and is visible in the denial reason.

Flask and FastAPI decode the raw query string as latin-1, so the two produce byte-identical
payloads for the same request and arbitrary query bytes cannot crash verification.

## Verification Deadlines

Verification calls out to two dependencies that can hang: the peer resolver and the replay cache.
`TrustConfig.io_timeout_seconds` (default `5.0`) sets a budget for the whole verification, not per
call, so a slow resolver cannot hand its remaining time to a slow cache.

The remaining budget is passed to a resolver or cache that declares a `timeout_seconds` parameter,
and the budget is re-checked **before** the nonce is consumed — a request that has already run out
of time never burns a single-use nonce it cannot finish spending. Exhausted budgets and dependency
timeouts deny with `503`.

Dependencies that do not accept `timeout_seconds` are called without one. A resolver that blocks
forever still blocks its worker; the deadline bounds the work this middleware controls, not
arbitrary third-party code. Give long-running resolvers their own internal timeout.

## Verification Results

`verify_request` returns `(result, error_body | None)` and never raises: every input it reads is
attacker-controlled, so an unexpected error becomes a denial rather than a `500` with a stack
trace. The framework decorators extend that guarantee over the body read that precedes it. The
error body carries a `status` hint:

| Status | Meaning |
|--------|---------|
| `401` | Authentication failed |
| `403` | Authenticated, but not authorized |
| `413` | Body exceeds `max_signed_body_bytes` |
| `500` | Middleware is misconfigured: no raw request target available, or the FastAPI body guard is missing |
| `503` | Verification unavailable: replay cache down or full, peer resolver raised, body unreadable, `io_timeout_seconds` exhausted, or an unexpected internal error |

`4xx` blames the caller and `5xx` blames the server, deliberately: an identity-store outage that
reported `401` would look like every agent suddenly presenting bad credentials, and would be
invisible to any alert keyed on server errors.

`401` responses deliberately carry **no** `reason` field. Distinguishing "this DID is not
registered" from "your signature is wrong" would let an unauthenticated prober enumerate which
agents exist. The precise reason is always available server-side on `result.reason` and in the
logs.

### Denial logging

Pre-authentication failures log at `DEBUG`: the caller has proven nothing, so anyone on the
network could otherwise drive unbounded log volume. To keep attacks visible at default log levels,
each distinct denial reason also emits at most one rate-limited `WARNING` per minute, reporting how
many identical denials were suppressed. Those lines carry a coarse reason and status only — never
the DID. Post-authentication events, such as a detected replay or a missing capability, always log
at `WARNING` and do name the agent.

Unexpected internal faults — a resolver that raised, an unreadable body, a replay-cache error —
log a full traceback at `ERROR`, but only the first occurrence per minute per call site. Later
occurrences degrade to `DEBUG`, so a failing dependency cannot amplify one fault into a traceback
per request while the fault itself stays diagnosable.

Pre-authentication failures are logged at `DEBUG` so an unauthenticated caller cannot drive
unbounded log volume; events that require a valid signature to reach — replay detection — are
logged at `WARNING`.

`VerificationResult` distinguishes two things that are easy to conflate:

| Field | Meaning |
|-------|---------|
| `verified` | The request is allowed to proceed |
| `authenticated` | The caller's identity was cryptographically proven |

They differ only in permissive mode. `TrustConfig(permissive_mode=True)` lets requests that carry
**no** `X-Agent-DID` header through as anonymous, always with `authenticated=False`,
`trust_score=0.0`, and an empty `peer_did`.

**Branch on `authenticated` before trusting `peer_did`.**

```python
if not result.authenticated:
    return anonymous_view()
```

Permissive mode never weakens verification for requests that *do* present a DID: those are always
required to prove possession of the registered key.

Because an anonymous caller has no registry-granted capabilities and a trust score of `0.0`,
combining `permissive_mode` with an authorization gate is contradictory — it reads as "require
admin" while admitting callers who proved nothing. `TrustConfig` refuses that combination rather
than resolving it silently:

```python
TrustConfig(audience="billing-api", permissive_mode=True)                   # ValueError
TrustConfig(audience="billing-api", permissive_mode=True,
            required_trust_score=0.0, required_capabilities=("admin",))     # ValueError
TrustConfig(audience="billing-api", permissive_mode=True,
            required_trust_score=0.0)                                       # OK
```

## Authorization

Required capabilities are matched against the capabilities the **resolver** returns. The
`X-Agent-Capabilities` header is self-asserted and is ignored entirely.

Matching follows the same semantics as `AgentIdentity.has_capability`: `*` grants everything and
`prefix:*` grants `prefix:<anything>`.

## Migrating from the pre-fix middleware

`TrustMiddleware` previously accepted a bare `X-Agent-DID` header as proof of identity. Closing
that hole changes the public contract, so existing callers must be updated:

| Before | After |
|--------|-------|
| `TrustMiddleware(identity)` | `audience`, `peer_resolver`, and `replay_cache` are now required and raise `ValueError` when missing — prefer `TrustMiddleware.from_registry(registry, config)` |
| `verify_request(headers)` | `method`, `request_target`, and `body` are required; omitting them fails closed with `500` |
| `TrustConfig(permissive_mode=True)` | Must also set `required_trust_score=0.0` and drop `required_capabilities` |
| Clients sent only `X-Agent-DID` | Clients must now sign each request (see [Signing Requests](#signing-requests)) |
| `VerificationResult` was mutable | Now frozen, and gained `authenticated` |
| `err["reason"]` on a `401` | Removed from the client-visible body; read `result.reason` server-side |

Both sides must be upgraded together: an unpatched client cannot authenticate against a patched
server, by design.
