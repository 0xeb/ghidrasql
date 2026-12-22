<p align="center">
  <img src="docs/logo.jpg" alt="ghidrasql logo" width="360">
</p>

# ghidrasql

**Ask your AI agent about any binary in Ghidra, in plain English. It answers from the live project.**

<p align="center">
  <a href="https://github.com/0xeb/ghidrasql/releases/latest"><img alt="Download ghidrasql" src="https://img.shields.io/badge/Download-ghidrasql-1e6fd9?style=for-the-badge"></a>
  <a href="https://paypal.me/EliasBachaalany"><img alt="Donate with PayPal" src="https://img.shields.io/badge/Donate-PayPal-0070e0?style=for-the-badge&logo=paypal&logoColor=white"></a>
  <a href="https://buymeacoffee.com/0xeb"><img alt="Buy Me a Coffee" src="https://img.shields.io/badge/Buy_Me_a_Coffee-FFDD00?style=for-the-badge&logo=buymeacoffee&logoColor=black"></a>
  <a href="https://github.com/0xeb/ghidrasql"><img alt="Star ghidrasql on GitHub" src="https://img.shields.io/github/stars/0xeb/ghidrasql?style=for-the-badge&logo=github&label=Star&color=24292f"></a>
</p>

> [!TIP]
> **You don't need to know SQL.** Ask in plain English — *"what does this binary do?"*, *"who calls `parse_header`?"*, *"rename these functions and fix their prototypes"*, *"what am I looking at in Ghidra?"*. Your agent writes and runs the SQL for you. You can also write SQL directly in the REPL, scripts, HTTP API, or MCP server anytime.

> [!NOTE]
> **ghidrasql exports nothing.** It is a live SQLite virtual-table interface on top of Ghidra via [libghidra](https://github.com/0xeb/libghidra). Every read queries your live Ghidra program (with no stale analysis cache across statements), and every `UPDATE` / `INSERT` / `DELETE` writes straight back to Ghidra.

## What you get

- **115 tables, 78 views, 23 SQL functions** covering functions, disassembly, CFG, xrefs, call graphs, strings, memory bytes, types, Decompiler pseudocode/locals/tokens, P-code IR, analyzers, and transactions — read and write.
- **Headless, GUI launch, or live GUI attach**: analyze binaries in the background (`--ghidra --binary`), launch Ghidra's GUI (`--gui`), or connect to an already-open Ghidra window (`ghidrasql instances` + `--url`).
- **Live GUI context (`/look`)**: `SELECT get_ui_context_json()` snapshots the active Ghidra view, open panes, cursor address/function/memory block, Decompiler C line/token, selection, and highlight.
- **Clickable answers & GUI navigation (`ghidrasql://`)**: generate validated deep links with `deep_links`, jump Ghidra's GUI with `ghidra_open_link()`, or register a per-user OS click handler (`ghidrasql link register`).
- **Built for AI agents**: works with Claude Code, Copilot CLI, Codex, MCP clients (`--mcp`), and HTTP (`--http`). Pair it with **[ghidrasql-skills][gss]** (`connect`, `look`, `deep-links`, `analysis`, `decompiler`, `annotations`, `types`, `xrefs`, `re-source`, and more).
- **Optional durable sidecar store (`--state-dir`)**: persist notes, triage metadata (`state_kv`), and durable collections in a standalone `state.sqlite` without touching your Ghidra `.gpr` project.

[gss]: https://github.com/0xeb/ghidrasql-skills

---

## Fastest Start: Prebuilt Linux Seed (no compiler needed)

One archive with the Linux `ghidrasql` CLI and the `LibGhidraHost` Ghidra extension already built by CI. Nothing here needs a compiler, CMake, or Gradle:

```bash
curl -L --retry 5 --fail -o ghidrasql-seed.zip \
  https://github.com/0xeb/ghidrasql/releases/latest/download/ghidrasql-seed-linux-x86_64.zip
unzip -q ghidrasql-seed.zip && cd ghidrasql-seed-linux-x86_64

./scripts/bootstrap-runtime.sh        # one-time: fetch + SHA-256 verify Ghidra 12.2 and JDK 25
./scripts/run-headless.sh /bin/ls     # import, analyze, serve SQL on :8081
./scripts/query.sh 'SELECT COUNT(*) AS n FROM funcs;'
```

Every release seed is self-tested by CI against a real binary before publishing. Handing setup to an agent? Point it at [`seed/chatgpt-work-install-prompt.md`](seed/chatgpt-work-install-prompt.md).

## Install from Source (Windows / macOS / Linux)

### Option A — Let an AI coding agent drive it

Point Claude Code, Copilot CLI, Cursor, or Codex at [`install-prompt.md`](install-prompt.md) (a self-contained runbook with verification gates at every step), and install the companion **[ghidrasql-skills][gss]** plugin pack.

### Option B — Build it yourself

**Prerequisites**: [Ghidra 12.2+](https://ghidra-sre.org/), JDK 25, Gradle 9.1+, CMake 3.26+, a C++20 compiler (MSVC 2022+, GCC 12+, or Clang 15+), and [libghidra](https://github.com/0xeb/libghidra).

```bash
# 1. Clone libghidra and ghidrasql side by side
git clone https://github.com/0xeb/libghidra.git
git clone https://github.com/0xeb/ghidrasql.git

# 2. Build and install the LibGhidraHost extension into your Ghidra distribution
cd libghidra/ghidra-extension
gradle installExtension -PGHIDRA_INSTALL_DIR=/path/to/ghidra_12.2_PUBLIC
cd ../../ghidrasql

# 3. Build ghidrasql (HTTP client only — no Ghidra source tree needed)
cmake -B build -DGHIDRASQL_LIBGHIDRA_DIR=../libghidra/cpp
cmake --build build --config Release
```

**To attach to an interactive Ghidra GUI** (not needed for headless `--binary` mode):
1. In Ghidra CodeBrowser: **File → Configure → Ghidra Core → Configure**, enable **LibGhidraHostPlugin**, click **OK**.
2. Start the server via **Tools → libghidra Host → Start Server…** (default port `18080`).
*(If the plugin doesn't appear immediately, clear Ghidra's OSGi cache and restart Ghidra.)*

---

## Ways to Connect

```bash
# 1. Headless: import a raw binary, analyze, query, save, and exit
ghidrasql --ghidra /path/to/ghidra_12.2_PUBLIC \
  --binary target.exe --project ./proj --project-name demo \
  -q "SELECT name, hex(addr), size FROM funcs ORDER BY size DESC LIMIT 10"

# 2. Reopen an existing project program without re-analyzing (REPL or HTTP)
ghidrasql --ghidra /path/to/ghidra_12.2_PUBLIC \
  --project ./proj --project-name demo --program /target.exe --no-analyze --http

# 3. Launch Ghidra's GUI on an existing project and keep it running
ghidrasql --gui --ghidra "$GHIDRA_INSTALL_DIR" \
  --project ./proj --project-name demo --program /target.exe -i

# 4. Discover and attach to an already-running Ghidra GUI
ghidrasql instances
ghidrasql --url http://127.0.0.1:18080 -i

# 5. Serve MCP for AI clients (random port with --mcp 0, or pinned port)
ghidrasql --url http://127.0.0.1:18080 --mcp 0
```

> **Imports & libraries**: `--binary` accepts raw binaries (`.exe`, `.dll`, ELF, Mach-O, firmware) and skips loading external system libraries by default for speed; pass `--load-libraries` to link them, and `--analyzers-off` / `--analyzers-on` to tune analyzers at import time.

---

## Live GUI Context (`/look`) and `ghidrasql://` Deep Links

When attached to a Ghidra GUI running `LibGhidraHostPlugin` (`--gui` or `--url`):

```sql
-- Snapshot what is currently on screen (focused view, open panes, cursor, Decompiler C line/token, selection, highlight)
SELECT get_ui_context_json();

-- Generate clickable ghidrasql:// deep links (collision-free with Ghidra's ghidra:// server URLs)
SELECT f.name, hex(f.addr) AS addr, dl.uri
FROM funcs f
JOIN deep_links dl ON dl.resource = 'functions' AND dl.addr = f.addr AND dl.view = 'decompiler'
ORDER BY f.size DESC LIMIT 10;

-- Jump the connected Ghidra GUI directly to a deep link
SELECT ghidra_open_link(dl.uri)
FROM deep_links dl
WHERE dl.resource = 'functions' AND dl.addr = 0x401000 AND dl.valid = 1;
```

Register a per-user OS click handler so clicking `[main](ghidrasql://...)` in terminals, editors, or chat windows jumps Ghidra straight to that function or view:

```bash
ghidrasql link register          # Windows HKCU / Linux xdg-mime / macOS .app
ghidrasql link status            # check registration
ghidrasql instances              # list running Ghidra GUI LibGhidraHost instances
ghidrasql link open -- 'ghidrasql://open/functions?rva=0x1130&view=decompiler'
```

*(In headless mode, `get_ui_context_json()` cleanly returns `{"available":false,...}` rather than an error, and `ghidra_open_link()` is gated off unless explicitly opted in via `runtime_settings`.)*

---

## Example Queries

```sql
-- Program overview (canonical xsql-family key/value table: summary, processor, filetype, sha256, image_base, ...)
SELECT * FROM binary;

-- Largest functions
SELECT name, hex(addr) AS addr, size FROM funcs ORDER BY size DESC LIMIT 20;

-- Cross-references to an address and named call graph
SELECT * FROM xrefs WHERE to_addr = 0x401000;
SELECT src_func_name, dst_func_name FROM callgraph_edges WHERE src_func_addr = 0x401000;

-- Exact Decompiler pseudocode (only completed non-fallback results)
SELECT func_addr, prototype, text
FROM pseudocode
WHERE func_addr = 0x401000 AND completed = 1 AND is_fallback = 0;

-- Struct definitions and members
SELECT t.name AS type_name, m.member_name, m.member_type, m.offset
FROM types t JOIN type_members m ON t.name = m.parent_type_name
WHERE t.kind = 'struct';

-- Write-through annotations directly into Ghidra
UPDATE funcs SET name = 'parse_config' WHERE addr = 0x401000;
UPDATE funcs SET prototype = 'int parse_config(char* path, Config* out)' WHERE addr = 0x401000;
INSERT INTO comments (addr, comment, source) VALUES (0x401000, 'Parses startup config', 'eol');

-- Rename/retype a Decompiler local using its canonical local_id
SELECT local_id, role, name, type FROM decomp_lvars WHERE func_addr = 0x401000;
UPDATE decomp_lvars SET name = 'cfg_path' WHERE func_addr = 0x401000 AND local_id = '<local_id>';

-- Tune analyzers and run background analysis
UPDATE program_options SET option_value = 'false'
 WHERE option_scope = 'Analyzers' AND option_key LIKE 'Objective-C%';
INSERT INTO analysis_passes(mode) VALUES ('all');

-- Optional checkpoint (normal managed shutdown saves once automatically)
SELECT save_database();
```

---

## Auxiliary Sidecar State Store (`--state-dir`)

Keep investigation notes, JSON findings, or durable function collections in a separate owner-only `state.sqlite` without mutating Ghidra's `.gpr` project:

```bash
ghidrasql --url http://127.0.0.1:18080 --state-dir /path/to/case-state -i
```

```sql
-- Check store status and registered subsystems ("kv", "collections")
SELECT * FROM state_info;

-- Persist arbitrary scoped key-value entries (value_type: text | json | int | blob_b64)
INSERT OR REPLACE INTO state_kv(namespace, program_scope, key, value, value_type)
VALUES ('triage', 'target.exe', '0x401000', '{"risk":"high","tag":"c2"}', 'json');

SELECT key, value FROM state_kv WHERE namespace = 'triage';
```

Configure via `--state-dir` / `GHIDRASQL_STATE_DIR` and optional `--state-max-bytes` / `GHIDRASQL_STATE_MAX_BYTES` (`65536..64GiB`). When omitted, no files are created on disk.

---

## CLI Reference

| Group | Flags / Commands | Description |
|-------|------------------|-------------|
| **Connection** | `--ghidra <path>`, `--gui`, `--url <url>` | Headless host, GUI launch, or attach to running `LibGhidraHost` (mutually exclusive) |
| **Actions** | `-q <sql>`, `-f <file>`, `-i`, `--http`, `--mcp [port]` | One-shot query, script, REPL (default), HTTP server, or MCP SSE server |
| **Program / Project** | `--binary <path>`, `--program <name>`, `--project <dir>`, `--project-name <name>`, `--list-project-programs` | Import raw binaries, reopen project programs, or list programs in a project |
| **Analysis** | `--analyze`, `--no-analyze`, `--analyzers-off <pats>`, `--analyzers-on <pats>`, `--load-libraries` | Control analysis and external library loading |
| **Lifecycle** | `--readonly`, `--fresh`, `--shutdown save\|discard\|none`, `--keep-host`, `--auto-save <sec>`, `--max-runtime <sec>` | Session safety, checkpointing, and exit policy |
| **Network** | `--port <n>` (`8081`), `--bind <addr>` (`127.0.0.1`), `--auth <tok>`, `--rpc-port <n>`, `--rpc-timeout-ms <n>`, `--format table\|json` | HTTP/RPC ports, auth, timeouts, and output format |
| **Sidecar State** | `--state-dir <path>`, `--state-max-bytes <n>` | Optional durable `state.sqlite` store (overrides `GHIDRASQL_STATE_*`) |
| **GUI & Links** | `ghidrasql instances [--format json]`, `ghidrasql link register\|unregister\|status\|open` | Discover live Ghidra GUI instances and manage/open `ghidrasql://` links |

**REPL commands**: `.tables`, `.schema <table>`, `.info`, `.save`, `.discard`, `.refresh`, `.http [start|stop]`, `.help`, `.quit`.

**HTTP endpoints**: `GET /`, `/help`, `/status`, `/health`, `/health/deep`, `/project/active`, `/project/programs`, `/shutdown/status`; `POST /query`, `/refresh`, `/cancel`, `/shutdown`, `/project/open`, `/project/import`, `/project/close`.

---

## SQL Surface Overview

**115 public virtual tables**, **78 views**, and **23 SQL functions**. Run `.tables` or `SELECT type, name, ncol FROM pragma_table_list WHERE schema = 'main';` to inspect live.

| Category | Representative Tables |
|----------|-----------------------|
| **Functions & CFG** | `funcs`, `leaf_funcs`, `function_params`, `function_locals`, `function_frames`, `function_chunks`, `function_metrics`, `blocks`, `cfg_edges`, `loops`, `switch_tables`, `dominators`, `post_dominators` |
| **Code & Memory** | `instructions`, `instruction_operands`, `segments`, `memory_blocks`, `memory_block_at`, `bytes`, `byte_search`, `data_items`, `relocations` |
| **Symbols & Xrefs** | `names`, `primary_symbols`, `imports`, `entries`, `strings`, `xrefs`, `xref_index`, `call_edges`, `function_calls`, `string_refs`, `comments`, `bookmarks`, `breakpoints` |
| **Types & Decompiler** | `types`, `type_members`, `type_enums`, `type_enum_members`, `type_unions`, `type_aliases`, `signatures`, `pseudocode`, `decomp_lvars`, `decomp_tokens`, `decomp_comments`, `pcode_ops`, `pcode_varnodes` |
| **GUI & Deep Links** | `deep_links`, `deep_link_parse`, `ghidra_instances` + `get_ui_context_json()`, `ghidra_open_link(uri)` |
| **Program & State** | `program_info`, `binary`, `project_files`, `project_programs`, `program_options`, `analysis_passes`, `transactions`, `runtime_settings`, `state_info`, `state_kv` |
| **Collections & Indexing** | `function_scan`, `function_indexes`, `function_queries`, `function_query_rows`, `query_sets`, `collection_partitions`, `collection_buckets`, `collection_intents`, `collection_jobs` |

**Selected Views**: `callers`, `callees`, `callgraph_edges`, `disasm_blocks`, `disasm_calls`, `memory_hexdump`, `ctree`, `ctree_v_calls`, `ctree_lvars`, `ir_ops`, `ir_operands`, `ir_maturities`, `ir_v_*`, `types_v_structs`, `string_hotspots`.

For bound HTTP queries (`xsql.bound-query.v1`), query pushdown guarantees, asynchronous function indexes, guarded mutation receipts, durable collections, and C++ embedding (`<ghidrasql/ghidrasql.hpp>`), see **[docs/protocol-and-capabilities.md](docs/protocol-and-capabilities.md)**.

---

## Architecture

```text
ghidrasql (REPL / HTTP / MCP / CLI)
  ├── QueryEngine ──▶ SQLite virtual tables (via libxsql)
  ├── StateStore  ──▶ optional sidecar state.sqlite (state_kv, collections)
  └── LibGhidraSource ──▶ libghidra::client (protobuf HTTP) ──▶ LibGhidraHost (Ghidra JVM)
```

## Troubleshooting

- **"failed to locate LibGhidraHeadlessServer.java"** — run `gradle installExtension -PGHIDRA_INSTALL_DIR=...` in `libghidra/ghidra-extension/`.
- **Stale project lock files** — stop any running Ghidra Java process, then delete `*.lock` and `*.lock~` in the project directory.
- **Unbounded `constants` query fails fast** — Ghidra has no whole-program scalar index; include `WHERE func_addr = 0x...`.
- **Decompiler `local_id` mismatch** — always `SELECT local_id FROM decomp_lvars WHERE func_addr = ...` first and reuse the returned opaque ID verbatim.
- **High addresses (`>= 2^63`)** — SQLite integers are signed 64-bit; write kernel addresses as hex literals (`0xFFFFF800...`) and format with `hex(addr)`.

## The xsql Family

ghidrasql is part of a family of tools exposing reverse-engineering and debug-info platforms through a shared SQL surface built on **[libxsql](https://github.com/0xeb/libxsql)**:

- **Reverse-engineering**: **[idasql](https://github.com/allthingsida/idasql)** (IDA Pro) · **[bnsql](https://github.com/0xeb/bnsql)** (Binary Ninja) · **ghidrasql** (Ghidra)
- **Debug info & compilers**: **[pdbsql](https://github.com/0xeb/pdbsql)** (Windows PDB) · **[dwarfsql](https://github.com/0xeb/dwarfsql)** (DWARF) · **[clangsql](https://github.com/0xeb/clangsql)** (Clang AST)
- **Core**: **[libxsql](https://github.com/0xeb/libxsql)** · **[libghidra](https://github.com/0xeb/libghidra)**

## Support

If ghidrasql saves you time, a donation funds the next release, and a star helps others find it.

<p>
  <a href="https://paypal.me/EliasBachaalany"><img alt="Donate with PayPal" src="https://img.shields.io/badge/Donate-PayPal-0070e0?style=for-the-badge&logo=paypal&logoColor=white"></a>
  <a href="https://buymeacoffee.com/0xeb"><img alt="Buy Me a Coffee" src="https://img.shields.io/badge/Buy_Me_a_Coffee-FFDD00?style=for-the-badge&logo=buymeacoffee&logoColor=black"></a>
  <a href="https://github.com/0xeb/ghidrasql"><img alt="Star ghidrasql on GitHub" src="https://img.shields.io/github/stars/0xeb/ghidrasql?style=for-the-badge&logo=github&label=Star&color=24292f"></a>
</p>

Bug reports with a minimal reproduction are just as valuable.

## License and Terms of Use

In short: you may read, build, evaluate, benchmark, package, and use unmodified ghidrasql, including commercially, if you preserve notices and follow the license terms. You may fork or patch it to prepare bug fixes, optimizations, features, tests, or documentation improvements for contribution back within the license's contribution-purpose rules.

You may not maintain a divergent private fork, port, rebrand, clone, API-compatible replacement, competing implementation, or use ghidrasql as AI input to recreate or improve a derivative implementation without prior written permission from Elias Bachaalany. Independent implementations that are not copied from, materially derived from, or substantially informed by ghidrasql in the license's defined sense are not prohibited.

Permission requests: open a GitHub issue at [0xeb/ghidrasql/issues](https://github.com/0xeb/ghidrasql/issues).

If ghidrasql materially informs a distributed project, preserve the human origin: credit ghidrasql and Elias Bachaalany visibly in your README/docs and in About/credits UI when applicable. The license includes an examples/FAQ section for common allowed and permission-required uses. Third-party dependencies (libxsql, libghidra, and their transitive dependencies) remain under their own licenses.

See the full [Human-Origin Source License v1.0](LICENSE).

Releases up to v0.0.2 remain under the MPL-2.0 they shipped with.
