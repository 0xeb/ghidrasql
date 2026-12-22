// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#include "internal/state_kv.hpp"

#include <xsql/json.hpp>
#include <xsql/vtable.hpp>

#include <cstring>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace ghidrasql {
namespace {

struct KvRow {
    std::int64_t rowid = 0;
    std::string ns;
    std::string program_scope;
    std::string key;
    std::string value;
    std::string value_type;
    std::int64_t updated_unix_ms = 0;
};

bool valid_value_type(const std::string& vt) noexcept {
    return vt == "text" || vt == "json" || vt == "int" || vt == "blob_b64";
}

std::string arg_text(sqlite3_value* v) {
    if (!v || sqlite3_value_type(v) == SQLITE_NULL) return {};
    const unsigned char* raw = sqlite3_value_text(v);
    if (!raw) return {};
    return std::string(reinterpret_cast<const char*>(raw),
                       static_cast<std::size_t>(sqlite3_value_bytes(v)));
}

void set_result_text(sqlite3_context* ctx, const std::string& s) {
    sqlite3_result_text64(ctx, s.data(), s.size(), SQLITE_TRANSIENT, SQLITE_UTF8);
}

void set_err(char** zErrMsg, const std::string& msg) {
    if (!zErrMsg) return;
    if (*zErrMsg) sqlite3_free(*zErrMsg);
    *zErrMsg = sqlite3_mprintf("%s", msg.c_str());
}

// ---------------------------------------------------------------------------
// state_info virtual table (read-only)
// ---------------------------------------------------------------------------

struct StateInfoCtx {
    std::shared_ptr<StateStore> store;
    StateTablesOptions options;
};

struct StateInfoVtab {
    sqlite3_vtab base{};
    StateInfoCtx* ctx = nullptr;
    sqlite3* db = nullptr;
    std::string schema;
    std::string name;
};

struct StateInfoCursor {
    sqlite3_vtab_cursor base{};
    bool done = false;
    bool configured = false;
    std::string directory;
    std::int64_t max_bytes = 0;
    std::int64_t used_bytes = 0;
    std::string subsystems_json = "[]";
};

int state_info_connect(sqlite3* db, void* pAux, int argc, const char* const* argv,
                       sqlite3_vtab** ppVtab, char** pzErr) {
    (void)argc;
    constexpr const char* kSchema =
        "CREATE TABLE x("
        "configured INTEGER,"
        "directory TEXT,"
        "max_bytes INTEGER,"
        "used_bytes INTEGER,"
        "subsystems_json TEXT)";
    int rc = sqlite3_declare_vtab(db, kSchema);
    if (rc != SQLITE_OK) return rc;
    try {
        auto vtab = std::make_unique<StateInfoVtab>();
        vtab->ctx = static_cast<StateInfoCtx*>(pAux);
        vtab->db = db;
        vtab->schema = argv[1] ? argv[1] : "main";
        vtab->name = argv[2] ? argv[2] : "state_info";
        xsql::detail::write_surface_connected(db, argv[0], vtab->schema.c_str(), vtab->name.c_str());
        *ppVtab = &vtab.release()->base;
        return SQLITE_OK;
    } catch (const std::exception& e) {
        set_err(pzErr, e.what());
        return SQLITE_ERROR;
    }
}

int state_info_disconnect(sqlite3_vtab* pVtab) {
    delete reinterpret_cast<StateInfoVtab*>(pVtab);
    return SQLITE_OK;
}

int state_info_destroy(sqlite3_vtab* pVtab) {
    auto* v = reinterpret_cast<StateInfoVtab*>(pVtab);
    xsql::detail::write_surface_destroyed(v->db, v->schema.c_str(), v->name.c_str());
    delete v;
    return SQLITE_OK;
}

int state_info_best_index(sqlite3_vtab*, sqlite3_index_info* info) {
    info->estimatedCost = 1.0;
    info->estimatedRows = 1;
    return SQLITE_OK;
}

int state_info_open(sqlite3_vtab*, sqlite3_vtab_cursor** ppCursor) {
    auto cur = std::make_unique<StateInfoCursor>();
    *ppCursor = &cur.release()->base;
    return SQLITE_OK;
}

int state_info_close(sqlite3_vtab_cursor* pCur) {
    delete reinterpret_cast<StateInfoCursor*>(pCur);
    return SQLITE_OK;
}

int state_info_filter(sqlite3_vtab_cursor* pCur, int, const char*, int, sqlite3_value**) {
    auto* cur = reinterpret_cast<StateInfoCursor*>(pCur);
    auto* v = reinterpret_cast<StateInfoVtab*>(pCur->pVtab);
    cur->done = false;
    try {
        if (v->ctx && v->ctx->store) {
            const auto& store = *v->ctx->store;
            cur->configured = true;
            cur->directory = state_path_utf8(store.directory());
            const char* env_name = v->ctx->options.max_bytes_env.empty()
                                       ? nullptr
                                       : v->ctx->options.max_bytes_env.c_str();
            cur->max_bytes = store.effective_max_bytes(env_name);
            cur->used_bytes = store.used_bytes();
            xsql::json arr = xsql::json::array();
            for (const auto& sub : store.list_subsystems()) {
                arr.push_back(xsql::json{
                    {"subsystem", sub.subsystem},
                    {"schema_version", sub.schema_version},
                    {"updated_unix_ms", sub.updated_unix_ms},
                });
            }
            cur->subsystems_json = arr.dump();
        } else {
            cur->configured = false;
            cur->directory.clear();
            cur->max_bytes = 0;
            cur->used_bytes = 0;
            cur->subsystems_json = "[]";
        }
        return SQLITE_OK;
    } catch (const std::exception& e) {
        set_err(&v->base.zErrMsg, e.what());
        return SQLITE_ERROR;
    }
}

int state_info_next(sqlite3_vtab_cursor* pCur) {
    reinterpret_cast<StateInfoCursor*>(pCur)->done = true;
    return SQLITE_OK;
}

int state_info_eof(sqlite3_vtab_cursor* pCur) {
    return reinterpret_cast<StateInfoCursor*>(pCur)->done ? 1 : 0;
}

int state_info_column(sqlite3_vtab_cursor* pCur, sqlite3_context* ctx, int col) {
    const auto* cur = reinterpret_cast<StateInfoCursor*>(pCur);
    switch (col) {
        case 0: sqlite3_result_int(ctx, cur->configured ? 1 : 0); break;
        case 1:
            if (cur->configured) set_result_text(ctx, cur->directory);
            else sqlite3_result_null(ctx);
            break;
        case 2:
            if (cur->configured) sqlite3_result_int64(ctx, cur->max_bytes);
            else sqlite3_result_null(ctx);
            break;
        case 3:
            if (cur->configured) sqlite3_result_int64(ctx, cur->used_bytes);
            else sqlite3_result_null(ctx);
            break;
        case 4: set_result_text(ctx, cur->subsystems_json); break;
        default: sqlite3_result_null(ctx); break;
    }
    return SQLITE_OK;
}

int state_info_rowid(sqlite3_vtab_cursor*, sqlite3_int64* pRowid) {
    *pRowid = 1;
    return SQLITE_OK;
}

sqlite3_module make_state_info_module() {
    sqlite3_module m{};
    m.iVersion = 1;
    m.xCreate = state_info_connect;
    m.xConnect = state_info_connect;
    m.xBestIndex = state_info_best_index;
    m.xDisconnect = state_info_disconnect;
    m.xDestroy = state_info_destroy;
    m.xOpen = state_info_open;
    m.xClose = state_info_close;
    m.xFilter = state_info_filter;
    m.xNext = state_info_next;
    m.xEof = state_info_eof;
    m.xColumn = state_info_column;
    m.xRowid = state_info_rowid;
    return m;
}

// ---------------------------------------------------------------------------
// state_kv virtual table (read/write)
// ---------------------------------------------------------------------------

struct StateKvCtx {
    std::shared_ptr<StateStore> store;
    StateTablesOptions options;
    // Snapshot of the most recent rowid -> primary key mapping for UPDATE/DELETE.
    std::mutex map_mutex;
    std::vector<KvRow> last_rows;
};

struct StateKvVtab {
    sqlite3_vtab base{};
    StateKvCtx* ctx = nullptr;
    sqlite3* db = nullptr;
    std::string schema;
    std::string name;
};

struct StateKvCursor {
    sqlite3_vtab_cursor base{};
    std::vector<KvRow> rows;
    std::size_t index = 0;
};

int state_kv_connect(sqlite3* db, void* pAux, int argc, const char* const* argv,
                     sqlite3_vtab** ppVtab, char** pzErr) {
    (void)argc;
    constexpr const char* kSchema =
        "CREATE TABLE x("
        "namespace TEXT,"
        "program_scope TEXT,"
        "key TEXT,"
        "value TEXT,"
        "value_type TEXT,"
        "updated_unix_ms INTEGER)";
    int rc = sqlite3_declare_vtab(db, kSchema);
    if (rc != SQLITE_OK) return rc;
    try {
        auto vtab = std::make_unique<StateKvVtab>();
        vtab->ctx = static_cast<StateKvCtx*>(pAux);
        vtab->db = db;
        vtab->schema = argv[1] ? argv[1] : "main";
        vtab->name = argv[2] ? argv[2] : "state_kv";
        xsql::detail::write_surface_connected(db, argv[0], vtab->schema.c_str(), vtab->name.c_str());
        sqlite3_vtab_config(db, SQLITE_VTAB_CONSTRAINT_SUPPORT, 1);
        *ppVtab = &vtab.release()->base;
        return SQLITE_OK;
    } catch (const std::exception& e) {
        set_err(pzErr, e.what());
        return SQLITE_ERROR;
    }
}

int state_kv_disconnect(sqlite3_vtab* pVtab) {
    delete reinterpret_cast<StateKvVtab*>(pVtab);
    return SQLITE_OK;
}

int state_kv_destroy(sqlite3_vtab* pVtab) {
    auto* v = reinterpret_cast<StateKvVtab*>(pVtab);
    xsql::detail::write_surface_destroyed(v->db, v->schema.c_str(), v->name.c_str());
    delete v;
    return SQLITE_OK;
}

// idxNum bitmask: bit 0 = namespace EQ, bit 1 = program_scope EQ, bit 2 = key EQ.
int state_kv_best_index(sqlite3_vtab*, sqlite3_index_info* info) {
    int idx_num = 0;
    int argv_index = 1;
    int ns_idx = -1, scope_idx = -1, key_idx = -1;
    for (int i = 0; i < info->nConstraint; ++i) {
        const auto& c = info->aConstraint[i];
        if (!c.usable || c.op != SQLITE_INDEX_CONSTRAINT_EQ) continue;
        if (c.iColumn == 0 && ns_idx < 0) ns_idx = i;
        else if (c.iColumn == 1 && scope_idx < 0) scope_idx = i;
        else if (c.iColumn == 2 && key_idx < 0) key_idx = i;
    }
    if (ns_idx >= 0) {
        idx_num |= 1;
        info->aConstraintUsage[ns_idx].argvIndex = argv_index++;
        info->aConstraintUsage[ns_idx].omit = 1;
    }
    if (scope_idx >= 0) {
        idx_num |= 2;
        info->aConstraintUsage[scope_idx].argvIndex = argv_index++;
        info->aConstraintUsage[scope_idx].omit = 1;
    }
    if (key_idx >= 0) {
        idx_num |= 4;
        info->aConstraintUsage[key_idx].argvIndex = argv_index++;
        info->aConstraintUsage[key_idx].omit = 1;
    }
    info->idxNum = idx_num;
    info->estimatedCost = (idx_num == 7) ? 1.0 : (idx_num ? 10.0 : 100.0);
    info->estimatedRows = (idx_num == 7) ? 1 : 64;
    return SQLITE_OK;
}

int state_kv_open(sqlite3_vtab*, sqlite3_vtab_cursor** ppCursor) {
    auto cur = std::make_unique<StateKvCursor>();
    *ppCursor = &cur.release()->base;
    return SQLITE_OK;
}

int state_kv_close(sqlite3_vtab_cursor* pCur) {
    delete reinterpret_cast<StateKvCursor*>(pCur);
    return SQLITE_OK;
}

int state_kv_filter(sqlite3_vtab_cursor* pCur, int idxNum, const char*,
                    int argc, sqlite3_value** argv) {
    auto* cur = reinterpret_cast<StateKvCursor*>(pCur);
    auto* v = reinterpret_cast<StateKvVtab*>(pCur->pVtab);
    cur->rows.clear();
    cur->index = 0;

    if (!v->ctx || !v->ctx->store) {
        return SQLITE_OK;
    }
    try {
        std::string sql =
            "SELECT namespace, program_scope, key, value, value_type, updated_unix_ms "
            "FROM kv_entries";
        std::vector<std::string> clauses;
        std::vector<std::string> binds;
        int pos = 0;
        if ((idxNum & 1) && pos < argc) {
            clauses.push_back("namespace = ?" + std::to_string(binds.size() + 1));
            binds.push_back(arg_text(argv[pos++]));
        }
        if ((idxNum & 2) && pos < argc) {
            clauses.push_back("program_scope = ?" + std::to_string(binds.size() + 1));
            binds.push_back(arg_text(argv[pos++]));
        }
        if ((idxNum & 4) && pos < argc) {
            clauses.push_back("key = ?" + std::to_string(binds.size() + 1));
            binds.push_back(arg_text(argv[pos++]));
        }
        if (!clauses.empty()) {
            sql += " WHERE ";
            for (std::size_t i = 0; i < clauses.size(); ++i) {
                if (i > 0) sql += " AND ";
                sql += clauses[i];
            }
        }
        sql += " ORDER BY namespace, program_scope, key";

        StateDb db = v->ctx->store->open_db(true);
        StateStmt stmt(db.handle(), sql);
        for (std::size_t i = 0; i < binds.size(); ++i) {
            stmt.bind_text(static_cast<int>(i + 1), binds[i]);
        }
        std::int64_t rowid = 1;
        while (stmt.step()) {
            cur->rows.push_back(KvRow{
                rowid++,
                stmt.col_text(0),
                stmt.col_text(1),
                stmt.col_text(2),
                stmt.col_text(3),
                stmt.col_text(4),
                stmt.col_int64(5),
            });
        }
        {
            std::lock_guard<std::mutex> lock(v->ctx->map_mutex);
            v->ctx->last_rows = cur->rows;
        }
        return SQLITE_OK;
    } catch (const std::exception& e) {
        set_err(&v->base.zErrMsg, e.what());
        return SQLITE_ERROR;
    }
}

int state_kv_next(sqlite3_vtab_cursor* pCur) {
    auto* cur = reinterpret_cast<StateKvCursor*>(pCur);
    if (cur->index < cur->rows.size()) ++cur->index;
    return SQLITE_OK;
}

int state_kv_eof(sqlite3_vtab_cursor* pCur) {
    const auto* cur = reinterpret_cast<StateKvCursor*>(pCur);
    return cur->index >= cur->rows.size() ? 1 : 0;
}

int state_kv_column(sqlite3_vtab_cursor* pCur, sqlite3_context* ctx, int col) {
    const auto* cur = reinterpret_cast<StateKvCursor*>(pCur);
    const auto& r = cur->rows[cur->index];
    switch (col) {
        case 0: set_result_text(ctx, r.ns); break;
        case 1: set_result_text(ctx, r.program_scope); break;
        case 2: set_result_text(ctx, r.key); break;
        case 3: set_result_text(ctx, r.value); break;
        case 4: set_result_text(ctx, r.value_type); break;
        case 5: sqlite3_result_int64(ctx, r.updated_unix_ms); break;
        default: sqlite3_result_null(ctx); break;
    }
    return SQLITE_OK;
}

int state_kv_rowid(sqlite3_vtab_cursor* pCur, sqlite3_int64* pRowid) {
    const auto* cur = reinterpret_cast<StateKvCursor*>(pCur);
    *pRowid = cur->rows[cur->index].rowid;
    return SQLITE_OK;
}

bool find_row_by_rowid(StateKvCtx& ctx, std::int64_t rowid, KvRow& out) {
    std::lock_guard<std::mutex> lock(ctx.map_mutex);
    for (const auto& r : ctx.last_rows) {
        if (r.rowid == rowid) {
            out = r;
            return true;
        }
    }
    return false;
}

int state_kv_update(sqlite3_vtab* pVtab, int argc, sqlite3_value** argv,
                    sqlite3_int64* pRowid) {
    auto* v = reinterpret_cast<StateKvVtab*>(pVtab);
    if (!v->ctx || !v->ctx->store) {
        set_err(&v->base.zErrMsg, "not_supported: state store not configured");
        return SQLITE_ERROR;
    }
    const auto& store = *v->ctx->store;
    if (store.read_only() ||
        (v->ctx->options.is_read_only && v->ctx->options.is_read_only())) {
        set_err(&v->base.zErrMsg, "readonly: state store is read-only");
        return SQLITE_READONLY;
    }

    const char* env_name = v->ctx->options.max_bytes_env.empty()
                               ? nullptr
                               : v->ctx->options.max_bytes_env.c_str();
    try {
        std::lock_guard<std::mutex> write_lock(store.write_mutex());
        StateDb db = store.open_db(false, env_name);
        db.exec("PRAGMA journal_mode=DELETE;PRAGMA synchronous=FULL");
        StateTx tx(db.handle(), true);

        // DELETE: argc == 1, argv[0] = old rowid
        if (argc == 1) {
            const std::int64_t old_rowid = sqlite3_value_int64(argv[0]);
            KvRow existing;
            if (!find_row_by_rowid(*v->ctx, old_rowid, existing)) {
                set_err(&v->base.zErrMsg, "not_found: state_kv row");
                return SQLITE_ERROR;
            }
            StateStmt del(db.handle(),
                          "DELETE FROM kv_entries "
                          "WHERE namespace = ?1 AND program_scope = ?2 AND key = ?3");
            del.bind_text(1, existing.ns);
            del.bind_text(2, existing.program_scope);
            del.bind_text(3, existing.key);
            del.step();
            tx.commit();
            return SQLITE_OK;
        }

        const bool is_insert = sqlite3_value_type(argv[0]) == SQLITE_NULL;
        const std::string ns = arg_text(argv[2]);
        const std::string scope = arg_text(argv[3]);
        const std::string key = arg_text(argv[4]);
        const std::string val = arg_text(argv[5]);
        std::string vtype =
            sqlite3_value_type(argv[6]) == SQLITE_NULL ? std::string("text") : arg_text(argv[6]);
        if (vtype.empty()) vtype = "text";

        if (ns.empty() || ns.size() > 128) {
            set_err(&v->base.zErrMsg, "invalid_argument: namespace must be 1..128 bytes");
            return SQLITE_ERROR;
        }
        if (scope.size() > 512) {
            set_err(&v->base.zErrMsg, "invalid_argument: program_scope exceeds 512 bytes");
            return SQLITE_ERROR;
        }
        if (key.empty() || key.size() > 512) {
            set_err(&v->base.zErrMsg, "invalid_argument: key must be 1..512 bytes");
            return SQLITE_ERROR;
        }
        if (!valid_value_type(vtype)) {
            set_err(&v->base.zErrMsg,
                    "invalid_argument: value_type must be text, json, int, or blob_b64");
            return SQLITE_ERROR;
        }

        const std::int64_t now = state_now_unix_ms();

        if (is_insert) {
            const int on_conflict = sqlite3_vtab_on_conflict(v->db);
            const char* sql = (on_conflict == SQLITE_REPLACE)
                ? "INSERT OR REPLACE INTO kv_entries"
                  "(namespace, program_scope, key, value, value_type, updated_unix_ms) "
                  "VALUES(?1, ?2, ?3, ?4, ?5, ?6)"
                : "INSERT INTO kv_entries"
                  "(namespace, program_scope, key, value, value_type, updated_unix_ms) "
                  "VALUES(?1, ?2, ?3, ?4, ?5, ?6)";
            StateStmt ins(db.handle(), sql);
            ins.bind_text(1, ns);
            ins.bind_text(2, scope);
            ins.bind_text(3, key);
            ins.bind_text(4, val);
            ins.bind_text(5, vtype);
            ins.bind_int64(6, now);
            try {
                ins.step();
            } catch (const std::runtime_error&) {
                if (sqlite3_errcode(db.handle()) == SQLITE_CONSTRAINT) {
                    set_err(&v->base.zErrMsg,
                            "duplicate_name: key already exists (use INSERT OR REPLACE or UPDATE)");
                    return SQLITE_CONSTRAINT;
                }
                throw;
            }
            tx.commit();
            if (pRowid) *pRowid = 1;
            return SQLITE_OK;
        }

        // UPDATE: argv[0] = old rowid
        const std::int64_t old_rowid = sqlite3_value_int64(argv[0]);
        KvRow existing;
        if (!find_row_by_rowid(*v->ctx, old_rowid, existing)) {
            set_err(&v->base.zErrMsg, "not_found: state_kv row");
            return SQLITE_ERROR;
        }
        if (ns != existing.ns || scope != existing.program_scope || key != existing.key) {
            set_err(&v->base.zErrMsg,
                    "invalid_argument: primary key columns (namespace, program_scope, key) are immutable on UPDATE");
            return SQLITE_ERROR;
        }
        StateStmt upd(db.handle(),
                      "UPDATE kv_entries SET value = ?1, value_type = ?2, updated_unix_ms = ?3 "
                      "WHERE namespace = ?4 AND program_scope = ?5 AND key = ?6");
        upd.bind_text(1, val);
        upd.bind_text(2, vtype);
        upd.bind_int64(3, now);
        upd.bind_text(4, existing.ns);
        upd.bind_text(5, existing.program_scope);
        upd.bind_text(6, existing.key);
        upd.step();
        tx.commit();
        return SQLITE_OK;
    } catch (const std::exception& e) {
        set_err(&v->base.zErrMsg, e.what());
        return SQLITE_ERROR;
    }
}

sqlite3_module make_state_kv_module() {
    sqlite3_module m{};
    m.iVersion = 1;
    m.xCreate = state_kv_connect;
    m.xConnect = state_kv_connect;
    m.xBestIndex = state_kv_best_index;
    m.xDisconnect = state_kv_disconnect;
    m.xDestroy = state_kv_destroy;
    m.xOpen = state_kv_open;
    m.xClose = state_kv_close;
    m.xFilter = state_kv_filter;
    m.xNext = state_kv_next;
    m.xEof = state_kv_eof;
    m.xColumn = state_kv_column;
    m.xRowid = state_kv_rowid;
    m.xUpdate = state_kv_update;
    return m;
}

} // namespace

bool register_state_tables(xsql::Database& db,
                           std::shared_ptr<StateStore> store,
                           StateTablesOptions options) {
    if (store) {
        store->ensure_subsystem("kv", 1, [](StateDb& sdb) {
            sdb.exec(
                "CREATE TABLE IF NOT EXISTS kv_entries("
                "  namespace TEXT NOT NULL,"
                "  program_scope TEXT NOT NULL DEFAULT '',"
                "  key TEXT NOT NULL,"
                "  value TEXT NOT NULL,"
                "  value_type TEXT NOT NULL DEFAULT 'text',"
                "  updated_unix_ms INTEGER NOT NULL,"
                "  PRIMARY KEY(namespace, program_scope, key)"
                ") WITHOUT ROWID;");
        });
    }

    static const sqlite3_module kInfoMod = make_state_info_module();
    static const sqlite3_module kKvMod = make_state_kv_module();

    auto* info_ctx = new StateInfoCtx{store, options};
    if (!db.register_sqlite_module(
            "state_info", &kInfoMod, info_ctx,
            [](void* p) { delete static_cast<StateInfoCtx*>(p); },
            /*insertable=*/false, /*deletable=*/false, {})) {
        return false;
    }
    if (!db.create_table("state_info", "state_info")) {
        return false;
    }

    auto* kv_ctx = new StateKvCtx{std::move(store), std::move(options), {}, {}};
    if (!db.register_sqlite_module(
            "state_kv", &kKvMod, kv_ctx,
            [](void* p) { delete static_cast<StateKvCtx*>(p); },
            /*insertable=*/true, /*deletable=*/true, {"value", "value_type"})) {
        return false;
    }
    return db.create_table("state_kv", "state_kv");
}

} // namespace ghidrasql
