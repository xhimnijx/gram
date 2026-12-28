# gram-rpc (Phase V1-5)

Pure-`std` loopback operator/miner RPC for `pool_v1`:

- HTTP/1.1 JSON-RPC 2.0 server (`RpcServer`) with typed `RpcBackend` boundary and mock backend.
- Stratum/P2Pool JSON-lines TCP server (`StratumServer`) using the frozen
  `gram_pow::Header::pow_tag` (Argon2d) for share checks.
- Small blocking `RpcClient` used by tests and local tooling.
- No Tokio, no HTTP/WebSocket library, no TLS, no FFI, no `unsafe` (`#![forbid(unsafe_code)]`).

Build/tests: `cargo check -p gram-rpc -j4` and `cargo test -p gram-rpc -j4`.

## Bind/auth policy (fail closed)

Defaults bind `127.0.0.1:8545` (Stratum `127.0.0.1:3333`) and need no token.
A non-loopback bind is refused unless **both** `allow_non_loopback = true` **and** a
`BearerToken` of at least 32 bytes are configured. `BearerToken::generate()` uses 32 OS
CSPRNG bytes, hex-encoded to 64 ASCII bytes so it is valid in an HTTP header;
`BearerToken::from_bytes` accepts operator-supplied >=32..=1024-byte secrets.
`BearerToken`'s `Debug` prints only `[REDACTED; N bytes]`.

HTTP authentication is checked before any request body is read and compares the
presented token with `subtle::ConstantTimeEq`. Missing/wrong tokens get HTTP 401 with
`WWW-Authenticate: Bearer realm="gram-rpc"` and JSON-RPC code `-32001`. Stratum checks the
configured token via `mining.authorize`'s password (constant-time); until authorized,
**every method except `mining.authorize`** (including `mining.subscribe`,
`mining.getjob`, `mining.submit`, `p2pool.get_payouts` and `p2pool.set_payouts`) returns
`-32001`.

## HTTP Host / Origin / Referer (DNS-rebinding defence)

`Host` is a strict allowlist checked after binding (with the actual port, including for
port 0): a loopback bind allows `localhost`, `127.0.0.1` and `[::1]` plus the bind IP;
a non-loopback bind allows only the bind IP plus `RpcConfig::allowed_hosts`. A port is
optional in `Host`; when present it must match the bound port (or the explicit
`host:port` allowed-host entry). Invalid or unlisted Host -> HTTP 403 (missing Host on
HTTP/1.1 -> 400). Any `Origin` header is rejected with 403. A `Referer`, when present,
must be an absolute http(s) URL whose host authority passes the same exact allowlist;
otherwise 403. These checks run before authentication and before any body is read.

## HTTP limits

| Limit | Default | Notes |
|---|---|---|
| ordinary JSON-RPC body | 64 KiB | over-limit bodies are admitted only by the incremental depth-aware JSON lexer |
| `submitblock` body | 16 MiB | hard ceiling; config cannot raise it |
| `sendrawtransaction` body | 1 MiB | hard ceiling; a proof-bearing transaction is >500 KiB |
| request line / headers | 8 KiB / 16 KiB | max 100 headers |
| leading JSON whitespace | 64 KiB | skipped by the large-body lexer before the root `{` |
| buffered before top-level method | 1 MiB | cap while the depth-1 method is not yet confirmed |
| global large-body budget | 32 MiB | RAII across concurrent connections -> HTTP 503 when exhausted |
| socket read/write timeout | 5 s / 5 s | partial-request deadlines are checked between reads |
| request / keep-alive deadline | 20 s / 2 s | keep-alive supported with a request cap |
| concurrent connections | 32 | excess connections get HTTP 503/close |
| JSON-RPC batch | 16 | empty/oversize batch -> `-32600` |
| JSON nesting | 64 | rejected with `-32600` before `serde_json` |

HTTP requires `POST /` or `POST /rpc`, `Content-Type: application/json`, an exact
`Content-Length`, and a `Host` header on HTTP/1.1. Chunked/Transfer-Encoding, duplicate
sensitive headers, obs-fold, malformed request lines and unsupported versions are
rejected. Unsupported methods get 405/501, not a parser attempt. Oversize is 413. Header
reads are capped at `max_header_bytes + 4`; a terminator found past the limit is
rejected 431 immediately. Request bodies are read directly into the body vector with no
second full-body copy. Bodies over the 64 KiB ordinary limit are driven by a panic-free
incremental streaming JSON lexer that tracks string escapes and container nesting:
leading whitespace is skipped up to 64 KiB before `{`; only depth-1 keys
`jsonrpc`/`id`/`method`/`params` are allowed (anything else is rejected 400 `-32600`
immediately); `"method"` strings nested at depth >= 2 are ignored. Once the depth-1
method is confirmed, `submitblock` gets 16 MiB, `sendrawtransaction` 1 MiB and any other
method 64 KiB; a content length or bytes-read above the cap is rejected 413 immediately
without reading the rest. Before a method is confirmed at most 1 MiB is read/buffered and
`Content-Length` is not reserved past 64 KiB. Early error responses half-close and drain
up to 64 KiB for 50 ms so clients receive 413/431 instead of an RST.

JSON-RPC requests must be objects with `"jsonrpc":"2.0"`, a non-empty string `method`,
`params` as array or object when present, and `id` as string/integer/null. Batches are
supported (bounded); notifications execute without a response (HTTP 204). Parse errors
return HTTP 200 with JSON-RPC `-32700` and `id: null`. Panics escaping the backend are
caught at the request boundary and become `-32603`.

Error codes: `-32700` parse, `-32600` invalid request, `-32601` method not found,
`-32602` invalid params, `-32603` internal; application `-32010` pruned (with
`data.reason="pruned"`, `data.mode`, `data.pruned_below`), `-32011` not found, `-32012`
rejected, `-32001` unauthorized, `-32013` unavailable/resource, `-32014` decode,
`-32029` rate limited.

## JSON-RPC methods

All byte fields are lowercase hex. Digests use the canonical 48-byte little-endian
12-word encoding. `target` is the conventional 64-hex big-endian display and `target_le`
is the raw 32-byte wire encoding.

- `getblockchaininfo` — chain/pool, tip (`height`, `block_id`, `state_root`, `timestamp`,
  `cumulative_work`), `target` (next ASERT target), `tip_target`, `g_pool1`, roots and
  counters, `supply` (atom fields; u128 values use a decimal string only if they exceed
  u64), `prune { mode, keep_blocks, pruned_below, stripped_history, full_blocks_from }`
  and top-level `pruned_below`.
- `getpeerinfo` — array of peers with `id`, `addr`, `direction`, `transport`, `subver`,
  `height`, `last_seen`, `connected`, `bytes_sent/received`. Dandelion stem ownership is
  **never** included: `PeerView::stem_owner` exists only as an internal, non-serialized
  bool and the formatter builds an explicit whitelist of fields.
- `getmempoolinfo` — `size`, `pending`, `queued`, `in_flight`, `orphans`, `receipts`,
  `tracked_peers`, `bytes`, `pending_bytes`, `max_transactions`, `max_bytes`,
  `total_fees_atoms`, `min_fee_atoms`.
- `getblockheader` — `[block, verbose?]` or `{"block"|"hash", "verbose"}`. Headers are
  served in every prune mode. `verbose=false` returns 632 hex chars (the 316-byte header).
- `getblock` — `[block, verbosity?]` or `{"block"|"hash", "verbosity"}`. 0 = raw canonical
  `BlockBody` hex; 1 = header + coinbase + txid list; 2 = full coinbase/tx objects
  including proof hex. Pruned data returns `-32010`.
- `sendrawtransaction` — `[raw_hex]` or `{"raw"}`. The backend receives the canonical
  transaction record bytes (outer optional u32 block length is accepted and normalized).
  Result: `{txid, status: accepted|queued|duplicate, relay: stem|fluff|none}`.
- `getstrippedblock` — `[block]` or `{"block"|"hash"}`. Header, full coinbase, regular
  statements/ciphertexts and exit openings, **no proofs** (`stripped:true`,
  `proofs_omitted:true`, no `proof` member). Served in Archive and Proofs modes; in
  Consensus mode the endpoint is explicitly rejected with `-32010` and
  `data.mode="consensus"`.
- `getstrippedblockrange` — `[start_height, count?]` or
  `{"start_height"|"from_height", "count"}`. `count` is `1..=64` by default 16; response
  has `blocks`, `tip_height`, `next_height`, `pruned_below`, `mode`. Same Consensus
  rejection; Proofs serves stripped history, Archive serves all.
- `getcommitmentpath` — `[index]` or `{"index"}`. Returns `{index, leaf, path[32], root,
  leaf_count, position_bits[32]}`; `path[level]` is the sibling at that level, bit 0 is
  the leaf direction, index is little-endian.
- `getanchorroots` — `[]`, `[from_height?, count?]` or
  `{"from_height", "count"}`. Bounded to the current parent window of 2000; each entry is
  `{height, root}`.
- `getblocktemplate` — `[payouts]` or `{"payouts"|"outputs"}`. `payouts` must contain
  `1..=128` objects `{value>=1, pk, rho[4], rcm[4]}` (pk is 48-byte digest hex or a
  12-word array; words must be canonical `< 0x7f000001`). The backend selects at most 16
  accepted mempool transactions with `mempool.template()` (8 MiB worst-case bound),
  builds `CoinbaseV1` with `subsidy = subsidy_atoms(height)`, `fees_total` = selected
  fees, checks `payout_sum <= subsidy+fees_total`, then calls storage `seal_next_block`.
  Result includes `block_skeleton_hex` (canonical `BlockBody`, nonce 0, real target and
  roots), `header_hex`, `coinbase_hex`/`coinbase` (commitments recomputed), `txids`,
  `regular_count`, `fees_total`, `subsidy`, `limits {max_regular_txs:16,
  max_block_bytes:8388608}`, `mutable:["nonce"]`, `nonce_offset:180` (header length 316).
  A miner mines by changing only bytes `180..188` (u64 LE nonce) and submits those bytes.
  Validation errors (129/0 payouts, over-cap sum, duplicate payout commitments,
  non-canonical words) are `-32602`.
- `submitblock` — `[block_hex]` or `{"block"}`. `BlockBody` decode then the backend's
  **strict** storage connect (PoW + STARK + state/coinbase/supply checks), mempool
  reconciliation and compact relay. Result: `{accepted:true, status:
  connected|reorged|side_chain|orphan, reorged:bool, block_id, height, state_root,
  cumulative_work, compact_relay}`. A non-tip valid side/orphan block is stored and
  reported, never an InvalidBlock ban; a strictly heavier fork is a journaled reorg.
  Consensus/PoW/STARK failures are `-32012`.

Both object and positional parameters are accepted where shown; unknown object keys and
extra positional arguments are rejected. Block selectors are a 128-hex block id
(optional `0x`) or a decimal height string/integer.

## Stratum/P2Pool JSON lines

One JSON object per LF-terminated line, bounded by `max_line_bytes` (default 16 KiB).
Per-connection token buckets bound requests (default burst 64, refill 32/s) and shares
(burst 8, refill 2/s); rate-limited requests get `-32029`. A line without a newline above
the limit is answered with an error and the connection is closed. Malformed JSON ->
`-32700`; unknown method -> `-32601`; max connections 64.

Requests: `{"id":<id>,"method":"...","params":[...|{...}]}` (a `jsonrpc` member is
ignored). Responses: `{"id":<id>,"result":...,"error":null|{code,message,data}}`.
`mining.notify` is sent as a notification with 9 params:
`[job_id, prevhash_hex, header_hex, share_target_hex, network_target_hex, height,
expires_at, payout_count, clean_jobs]`.

- `mining.subscribe` — returns `[[["mining.notify", sid], ["mining.set_difficulty", sid]],
  extranonce1(hex sid), 0]`, then immediately a `mining.notify` for a fresh job. `sid` is a
  per-connection nonce, no identity.
- `mining.authorize` — `[worker, password]` or `{"password"}`; with a configured token the
  password must match it (constant-time), result `true/false`. Without a token result is
  always true.
- `mining.getjob` — requires subscribe/token; params none/`[refresh_bool]`/
  `{"refresh":bool}`; returns a job object with the same fields plus `nonce_offset:180`,
  `mutable:["nonce"]`, limits and current `selected_bytes`.
- `mining.submit` — `{"job_id","nonce"}` (optional `worker`), `[job_id, nonce_hex]`, or
  the 5-element Stratum form `[worker, job_id, extranonce2, ntime, nonce_hex]`. Nonce is a
  u64 or up to 16 hex digits; the header's other fields (including timestamp) are fixed
  by the job. Rejections: unknown/superseded/expired job or changed tip -> `-32021`
  (`"stale share"`, data.reason `"stale"`); frozen `pow_tag > share_target` -> `-32022`
  (`"invalid share"`, data.reason `"low_difficulty"`, share_target/pow_tag); a share that
  meets the network target but fails strict block validation -> `-32023`. Each job has
  an immutable `Arc` template plus `accepted_nonces` and `inflight_nonces`: a duplicate
  of an accepted or currently in-flight `(job_id, nonce)` -> `-32024` with
  data.reason `"duplicate"` before Argon2. A low-difficulty share is **never** inserted
  into `accepted_nonces`, so retrying the same invalid nonce produces `-32022` again (not
  Duplicate) and never increments `accepted_shares`. The in-flight marker is always
  removed; accepted is inserted only after `meets_target` passed (bounded 65,536)
  while in-flight is bounded at 1024. Otherwise the result has `accepted`,
  `network_target_met`, `share_target_met`, `payout_count` and optionally the connected
  block.
- `mining.suggest_difficulty` — accepted/ignored, result true.
- `p2pool.get_payouts` — current payout array.
- `p2pool.set_payouts` (alias `mining.set_payouts`) — `[[payouts...]]`,
  `[payouts...]`, or `{"payouts":[...]}`; validates 1..=128 outputs exactly like
  `getblocktemplate`, installs them and rotates to a new job (old jobs become stale).

Share target = `network_target * share_target_multiplier` (default 256), saturated at
`gram_pow::MAX_TARGET`; zero/invalid targets or multiplier 0 are rejected. The Argon2d
tag itself is always computed by frozen `gram_pow::Header::pow_tag`, never reimplemented.
A job is fresh only while it is the server's current job, not expired (default 60 s), and
the backend tip is still its parent/height. On tip change, `getjob`/`subscribe` builds a
new job; old ids are rejected.

## Privacy notes

- HTTP never logs or persists bearer tokens, request bodies, client addresses or peer
  addresses. The accept loop discards `SocketAddr` and error messages do not echo input.
- `getpeerinfo` omits Dandelion stem ownership on both the mock and NodeV1 paths.
  `gram-net`'s public `PeerInfo` has no stem field; NodeV1 sets the internal bool false.
- RPC submission ignores any sender identity; the node uses `RateKey::anonymous()`.
- Light-wallet sync deliberately exposes requested outputs/coins to the RPC operator and
  stripped blocks reveal txids/commitments; this is documented, not a privacy claim.
- Loopback-only by default. There is no TLS: non-loopback exposure is operator opt-in with
  an owner-controlled bearer secret, not an internet-hardened endpoint.

## Known limitations (Phase V1-5 vertical slice)

- No TLS, HTTP/2, WebSocket feed, subscription push, chunked encoding, redirects, DNS or
  proxy support. The three-zone WebSocket light-wallet feed from the older Stage 0 spec
  is not part of this crate; privacy sync is the bounded request/response
  `getstrippedblock`/`getstrippedblockrange` surface.
- `sendrawtransaction` proof verification in `NodeV1` is split into three sections: a
  brief storage+mempool admission/prefilter, lock-free `RealMempoolVerifierV1`
  verification under a bounded 4-permit gate, then mempool finalisation. Other
  storage-touching RPCs (e.g. `getblockchaininfo`) proceed during a proof.
- The node's `getmempoolinfo` aggregate fee fields are zero because the V1 mempool does
  not expose an accepted-tx iterator; `known_txids` in NodeV1 is a bounded seen cache.
- Header-only IBD headers are validated by gram-net and checked by `accept_header`, but
  storage has no header-only persistence API yet; validated full blocks are durable.
  P2pNode startup hydrates its HeaderChain from all canonical storage headers.
- Real-proof E2E: see `gram-node-v1/tests/e2e_real_proof.rs` (three live loopback nodes
  Archive/Proofs/Consensus, real ML-KEM+AES P2P, real `ProofV1` via
  `RealSpendProverV1`, Dandelion, compact relay, two-block heavier-fork reorg with
  mempool resurrection, and fresh 25-word wallet restore from Proofs' stripped RPC
  range). The 106 setup blocks use SkipPow test storage; STARK proving/verification is
  real.
