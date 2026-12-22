// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#pragma once

// Generalized durable sidecar SQLite persistence store owned by ghidrasql.
//
// When configured (via --state-dir or <PREFIX>_STATE_DIR),
// StateStore owns an owner-only directory containing:
//   - owner.sqlite  (exclusive single-process lock)
//   - state.sqlite  (durable SQLite store with core state_config + state_subsystems)
//
// Domain subsystems (e.g. "kv", "collections", future overlays) register their
// own prefixed tables and schema versions via ensure_subsystem() so multiple
// features share one directory, one owner lock, and one byte quota without
// mutating any external reverse-engineering database.

#include <cstdint>
#include <exception>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <sqlite3.h>
#include <string>
#include <vector>

namespace ghidrasql {

inline constexpr std::int64_t kStateStoreMinBytes = 65536;                       // 64 KiB
inline constexpr std::int64_t kStateStoreDefaultMaxBytes = 64LL * 1024 * 1024 * 1024; // 64 GiB

struct StateStoreConfig {
    std::filesystem::path directory;
    std::int64_t max_bytes = 0; // 0 => kStateStoreDefaultMaxBytes
    bool read_only = false;

    bool empty() const noexcept {
        return directory.empty();
    }

    // Read <env_prefix>_STATE_DIR and <env_prefix>_STATE_MAX_BYTES
    // (e.g. env_prefix = "GHIDRASQL").
    // Returns an empty config when directory is unset.
    // Throws std::runtime_error ("invalid_argument: ...") if max_bytes is invalid.
    static StateStoreConfig from_env(const std::string& env_prefix);

    // Merge explicit (CLI/API) config over env fallback; explicit fields win.
    static StateStoreConfig resolve(const StateStoreConfig& explicit_cfg,
                                    const std::string& env_prefix);
};

struct StateSubsystemInfo {
    std::string subsystem;
    std::int64_t schema_version = 0;
    std::int64_t updated_unix_ms = 0;
};

// Validates a bounded opaque ASCII identifier: 1..128 bytes in [A-Za-z0-9_.:-].
bool is_valid_state_identifier(const std::string& id) noexcept;

// Current wall-clock UTC timestamp in milliseconds.
std::int64_t state_now_unix_ms() noexcept;

// Convert a filesystem path to UTF-8 (C++17 portable across Windows/POSIX).
std::string state_path_utf8(const std::filesystem::path& path);

// RAII hardened SQLite connection wrapper for state.sqlite and sibling files.
class StateDb {
public:
    explicit StateDb(const std::filesystem::path& path,
                     bool read_only = false,
                     bool create = true,
                     std::int64_t max_bytes = 0);
    ~StateDb();

    StateDb(const StateDb&) = delete;
    StateDb& operator=(const StateDb&) = delete;
    StateDb(StateDb&& other) noexcept;
    StateDb& operator=(StateDb&& other) noexcept;

    sqlite3* handle() const noexcept { return db_; }
    void exec(const std::string& sql);
    void set_progress_error(std::exception_ptr* err) noexcept { progress_error_ = err; }

    [[noreturn]] void throw_last_error() const;

private:
    sqlite3* db_ = nullptr;
    std::exception_ptr* progress_error_ = nullptr;
};

class StateStmt {
public:
    StateStmt(sqlite3* db, const std::string& sql);
    ~StateStmt();

    StateStmt(const StateStmt&) = delete;
    StateStmt& operator=(const StateStmt&) = delete;

    void bind_text(int idx, const std::string& value);
    void bind_int64(int idx, std::int64_t value);
    void bind_null(int idx);

    bool step();
    void reset();

    std::string col_text(int col) const;
    std::int64_t col_int64(int col) const;
    bool col_is_null(int col) const;

private:
    sqlite3* db_ = nullptr;
    sqlite3_stmt* stmt_ = nullptr;
};

class StateTx {
public:
    explicit StateTx(sqlite3* db, bool write = true);
    ~StateTx();

    StateTx(const StateTx&) = delete;
    StateTx& operator=(const StateTx&) = delete;

    void commit();

private:
    sqlite3* db_ = nullptr;
    bool committed_ = false;
};

class StateStore {
public:
    // Opens (or creates) a hardened state store. Returns nullptr when
    // config.empty() is true (feature disabled, creates nothing on disk).
    static std::shared_ptr<StateStore> open(const StateStoreConfig& config);

    ~StateStore();

    StateStore(const StateStore&) = delete;
    StateStore& operator=(const StateStore&) = delete;

    const std::filesystem::path& directory() const noexcept { return directory_; }
    const std::filesystem::path& db_path() const noexcept { return db_path_; }
    // Auto-generated opaque store identifier persisted once in state_config.
    const std::string& store_id() const noexcept { return store_id_; }
    std::int64_t max_bytes() const noexcept { return max_bytes_; }
    bool read_only() const noexcept { return read_only_; }

    // Effective quota: if max_bytes_env is set in the process environment,
    // validates and returns it; otherwise returns max_bytes().
    std::int64_t effective_max_bytes(const char* max_bytes_env = nullptr) const;

    // Total bytes used by state.sqlite and sibling SQLite/journal files in directory().
    std::int64_t used_bytes() const;

    // Open a hardened SQLite connection to state.sqlite enforcing max_bytes.
    StateDb open_db(bool read_only = false, const char* max_bytes_env = nullptr) const;

    // Atomically register or verify a named subsystem inside state_subsystems.
    // On first registration, invokes init_fn(db) inside the same transaction.
    // On reopen, verifies schema_version == expected_version (else throws) and
    // invokes init_fn(db) so IF NOT EXISTS / recovery hooks may run safely.
    void ensure_subsystem(const std::string& subsystem,
                          std::int64_t expected_version,
                          const std::function<void(StateDb&)>& init_fn);

    std::vector<StateSubsystemInfo> list_subsystems() const;

    // Shared mutex for serializing multi-connection writers when needed.
    std::mutex& write_mutex() const noexcept { return write_mutex_; }

private:
    StateStore(std::filesystem::path directory,
               std::filesystem::path db_path,
               std::string store_id,
               std::int64_t max_bytes,
               bool read_only,
               std::unique_ptr<StateDb> owner_lock);

    std::filesystem::path directory_;
    std::filesystem::path db_path_;
    std::string store_id_;
    std::int64_t max_bytes_ = kStateStoreDefaultMaxBytes;
    bool read_only_ = false;
    std::unique_ptr<StateDb> owner_lock_;
    mutable std::mutex write_mutex_;
};

} // namespace ghidrasql
