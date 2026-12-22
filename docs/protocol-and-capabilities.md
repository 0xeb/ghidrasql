# ghidrasql Protocol, Capabilities, and Embedding Contracts

Low-level wire protocols, capability-negotiated SQL surfaces, and C++ embedding details for programmatic clients and adapter authors. For everyday usage and quickstart, see [README.md](../README.md).

## Bound HTTP Queries and Source Windows

A capable server advertises `xsql.bound-query.v1` in `/status.query_protocols`.
Send typed prepared values rather than interpolating user text:

```json
{"protocol":"xsql.bound-query.v1","sql":"SELECT name FROM funcs WHERE addr=?1","params":[{"type":"int64","value":"4198400"}]}
```

The JSON reply retains the script envelope and includes `request_protocol`.
Check every statement's success, errors, partial, and timeout state. Parameter
objects support null, text, signed int64 decimal strings, finite float64 strings,
and base64 blobs. A bound request contains exactly one statement; unsupported
executors reject it. SQL NULL remains distinct from empty text and text `NULL`.

### HTTP Request/Response Semantics

- `POST /query` accepts **raw SQL** in the request body, or a JSON object
  `{"sql": "...", "continue_on_error": true, "include_sql": true}`. With
  `Content-Type: application/json`, the body must be valid JSON with a string
  `sql` (a malformed or `sql`-less JSON body returns `400`).
- `POST /cancel` cooperatively cancels the current SQL statement and forwards an
  out-of-band cancellation request to the active `LibGhidraHost` RPC. Use
  `curl -X POST -d '' .../cancel`: `-d ''` explicitly frames the zero-length
  request body. A cancelled read can return accumulated rows with
  `partial: true` and a `query cancelled` warning; a zero-row read or mutation
  returns a normal JSON error. In both cases, the server remains reusable.
- For foreground one-shot `-q` queries, Ctrl-C uses the same two-layer path:
  interrupting SQLite and sending out-of-band cancellation to `LibGhidraHost`.
- `X-XSQL-Timeout: <milliseconds>` applies a per-statement deadline through the
  same cancellation path. If `query_timeout_ms` is also set in
  `runtime_settings`, the stricter positive deadline wins.
- `GET /project/active` is an authenticated read of the connected source in GUI,
  headless, and `--url` modes. It returns one full freshness snapshot with lossless
  text program/modification identifiers, signed file-version/time metadata, and the
  canonical opaque source guard (`QueryEngine::active_source_json()` in C++).

### Query Pushdowns and Materialization

Virtual-table materialisation is strictly **query scoped**: rows and derived
indexes may be retained while one SQL statement executes, then are discarded with
its cursor. No analysis-result cache is reused by a later statement.

- Exact equality on `call_edges.src_func_addr`, `call_edges.dst_func_addr`, or
  `call_edges.call_site` is source-bounded (`call_site IN (...)` runs one exact
  lookup per value). `callgraph_edges`, `callers.func_addr`, and
  `callees.func_addr` preserve these pushdowns without scanning `funcs`/`names`.
- Exact equality on `string_refs.func_addr` uses one function-scoped reference
  read, one string-catalog read, and one function-identity read.
- `constants` requires an exact `func_addr` predicate (value-only scans fail fast
  rather than materializing every instruction and data item).

---

## Program Facts and Point Enrichment

- `program_info` returns one freshly fenced program description without acquiring
  its block catalog. Pointer bytes, language bits, and default-space width/unit
  are distinct nullable facts. `funcs`, `function_scan`, and indexed query rows
  expose nullable `no_return` and `signature_source` native annotations.
- `primary_symbols WHERE _addr=?` reads one primary, nonexternal symbol, including
  observational `native_symbol_id` and raw `name_source`.
- `memory_block_at WHERE _addr=? [AND _space=?]` reads at most one qualified
  containing block (exclusive `end_addr`, wrapping to zero at the unsigned
  address-space top). Requires positive `memory.block_lookup.v1` negotiation with
  no catalog fallback.

---

## Source-Bound Function Scans and Guarded Rename Receipts

- **`function_scan.address.v1`**: Query `function_scan` with required hidden
  `_start`, `_end` (inclusive unsigned address bits encoded as signed int64), and
  `_limit` (`1..4096` per window). Select `ORDER BY address_key` for unsigned
  ascending entries; continue at `last + 1` and stop at `UINT64_MAX`. No bulk-read
  fallback.
- **`function_rename.context.v1` / `functions.rename.receipt.v1`**: Echo the
  opaque `source_context` from `/project/active` as `expected_source` in a bound
  request. Conflicts reject the edit. Buffered canonical statement JSON carries
  `extensions["ghidrasql.mutation_receipts.v1"].receipts` (canonical native name,
  qualified entry, subject symbol ID, and `effect_source_context`). Do not retry
  uncertain write outcomes; restore identity and read back.
- **`function_facts`**: Read-only point table exposing `source_context_json` and
  `report_json` for one required hidden TEXT `_request_json`. Requires explicit
  `functions.facts.forward.v1` capability negotiation.

---

## Asynchronous Function Indexes and Query Sets

- **`function_index.rank.v1`**: `function_indexes` builds a source snapshot,
  `function_queries` prepares an immutable global order, `function_query_rows`
  reads indexed zero-based rank windows, and `function_query_locations` locates
  an address key. Index/query builds perform explicit O(N) work; ready windows
  use disk B-trees without OFFSET or catalog scans. Any source change invalidates
  the snapshot.
- **`function_index.formatted_literal.v2`**: Enables bound `spec_json` on
  `function_queries` with versioned scalar-expression projection and strict
  UTF-8 / ASCII-insensitive literal filtering.
- **`functions.facts.v3` / `functions.default_entry_scope.v1`**: Stores the
  original full Source and native entry-space descriptor once per index and
  retains it across query views, sets, and hierarchy projections.
- **`query_sets.same_snapshot.v1` / `query_sets.materialized_rows.v1`**: Compact
  all/range/key/algebra sets (`query_sets`, `query_set_membership`,
  `query_set_intersections`, `query_set_rows`). Shares the 64-resource quota and
  30-minute renewable lease (`GHIDRASQL_FUNCTION_INDEX_DIR`,
  `GHIDRASQL_FUNCTION_INDEX_TTL_SECONDS` in `1..86400`), with a 32 MiB window
  payload budget.

---

## Auxiliary State Store (`state.sqlite`) and Durable Collections

Configure `--state-dir <path>` (`GHIDRASQL_STATE_DIR`) and optional
`--state-max-bytes <n>` (`GHIDRASQL_STATE_MAX_BYTES`, `65536..64GiB`, default
`64GiB`). The absolute directory must have an existing parent, be owner-only,
and contain no symlink/reparse ancestry. One process owns a store at a time
(`owner.sqlite`). Subsystems register versions in `state_subsystems`:

- **`kv` (`state.store.v1`, `state.kv.v1`)**: `state_info` (read-only status) and
  `state_kv` (writable key-value store with `namespace`, `program_scope`, `key`,
  `value`, `value_type` ∈ `text|json|int|blob_b64`, `updated_unix_ms`).
- **`collections` (`collections.partitioned_keys.v1`, `collections.bucket_keyset.v2`)**:
  `collection_partitions`, `collection_buckets` (v1 ASC and v2 directional
  `bucket_cursor.v2` keyset pages), `collection_intents`, and `collection_jobs`
  (atomic expected-version metadata/assignment jobs with lifetime idempotency
  outcomes).
- **Experimental projection / metadata-tree lab surfaces**:
  `collection_projection_*`, `collection_view_*`, `collection_row_selection*`,
  `collection_metadata_*`, `collection_bucket_set*`, `collection_label_presence`,
  and `collection_metadata_tree_*` (including `collection_metadata_tree_row_contexts`).
  Ordinary builds keep these lab capabilities disabled (`collections.bucket_sets.v1`,
  `collections.bucket_metadata_plans.v1`, `collections.label_presence.v1`,
  `collections.metadata_tree.v1`, `collections.metadata_tree_branch_context.v1`,
  `collections.ordered_row_selection.v1`); clients must negotiate capabilities
  before calling them.

---

## C++ Embedding

For normal live-client embedding, `<ghidrasql/ghidrasql.hpp>` is enough:

```cpp
#include <ghidrasql/ghidrasql.hpp>

auto engine = ghidrasql::create_libghidra_engine("http://127.0.0.1:18080");
if (!engine) {
    throw std::runtime_error("failed to connect libghidra source");
}

auto result = engine->query("SELECT name FROM funcs LIMIT 5");
```

Include `<ghidrasql/source.hpp>` only when defining a custom `Source`:

```cpp
#include <ghidrasql/ghidrasql.hpp>
#include <ghidrasql/source.hpp>

ghidrasql::SourceCallbacks cbs;
cbs.read_functions = [&](std::vector<ghidrasql::model::FunctionRow>& out) {
    out = get_functions();
    return true;
};
auto source = ghidrasql::create_callback_live_source(std::move(cbs));
ghidrasql::QueryEngine engine(source);
auto result = engine.query("SELECT name FROM funcs LIMIT 5");
```

Pass `QueryEngineOptions` to configure `state_store` (`StateStoreConfig`),
`function_index_segment_enrichment` (default `true`), or explicit embedding
options.

### CMake Options

| Option | Default | Description |
|--------|---------|-------------|
| `GHIDRASQL_WITH_LIBGHIDRA` | `ON` | Build with `libghidra` C++ client |
| `GHIDRASQL_WITH_MCP` | `ON` | Build `--mcp` SSE server |
| `GHIDRASQL_STATIC_MSVC_RUNTIME` | `ON` on MSVC | Use static MSVC runtime so `ghidrasql.exe` has no VC++ redistributable DLL dependency |
| `GHIDRASQL_LIBGHIDRA_DIR` | *(auto)* | Path to `libghidra/cpp/` source tree or installed `libghidra` package prefix |
