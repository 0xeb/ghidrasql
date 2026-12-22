// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#include <ghidrasql/state_store.hpp>

#include <charconv>
#include <chrono>
#include <cstdlib>
#include <random>
#include <stdexcept>
#include <system_error>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace ghidrasql {
namespace {

namespace fs = std::filesystem;

[[noreturn]] void fail(const std::string& code, const std::string& msg) {
    throw std::runtime_error(code + ": " + msg);
}

std::string getenv_str(const std::string& name) {
#ifdef _WIN32
    char* buf = nullptr;
    std::size_t len = 0;
    if (_dupenv_s(&buf, &len, name.c_str()) != 0 || !buf) {
        return {};
    }
    std::string value(buf);
    std::free(buf);
    return value;
#else
    const char* value = std::getenv(name.c_str());
    return value ? std::string(value) : std::string{};
#endif
}

std::int64_t parse_max_bytes(const std::string& text) {
    if (text.empty()) {
        fail("invalid_argument", "state store max_bytes cannot be empty");
    }
    std::int64_t n = 0;
    const char* first = text.data();
    const char* last = text.data() + text.size();
    auto res = std::from_chars(first, last, n);
    if (res.ec != std::errc() || res.ptr != last) {
        fail("invalid_argument", "state store max_bytes must be a decimal integer");
    }
    if (n < kStateStoreMinBytes || n > kStateStoreDefaultMaxBytes) {
        fail("invalid_argument", "state store quota must be within 65536..64GiB");
    }
    return n;
}

std::string generate_store_id() {
    static constexpr char kHex[] = "0123456789abcdef";
    std::random_device rd;
    std::string out;
    out.reserve(32);
    for (int i = 0; i < 4; ++i) {
        std::uint32_t v = rd();
        for (int shift = 28; shift >= 0; shift -= 4) {
            out.push_back(kHex[(v >> shift) & 0xFu]);
        }
    }
    return out;
}

std::int64_t file_size_or_zero(const fs::path& p) {
    std::error_code ec;
    auto n = fs::file_size(p, ec);
    return ec ? 0 : static_cast<std::int64_t>(n);
}

void verify_no_symlink_ancestry(const fs::path& dir) {
    if (!dir.is_absolute() || fs::is_symlink(fs::symlink_status(dir))) {
        fail("invalid_argument", "absolute non-symlink state directory required");
    }
    fs::path component = dir.root_path();
    for (const auto& part : dir.relative_path()) {
        component /= part;
        if (fs::is_symlink(fs::symlink_status(component))) {
            fail("state_store", "symlink directory ancestry");
        }
#ifdef _WIN32
        DWORD attrs = GetFileAttributesW(component.c_str());
        if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
            fail("state_store", "reparse directory ancestry");
        }
#endif
    }
}

void create_private_directory(const fs::path& dir) {
#ifdef _WIN32
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;OW)", SDDL_REVISION_1, &sd, nullptr)) {
        fail("state_store", "private ACL creation failed");
    }
    SECURITY_ATTRIBUTES sa{sizeof(sa), sd, FALSE};
    BOOL ok = CreateDirectoryW(dir.c_str(), &sa);
    LocalFree(sd);
    if (!ok) {
        fail("state_store", "private directory creation failed");
    }
#else
    if (!fs::create_directory(dir)) {
        fail("state_store", "directory creation failed");
    }
    fs::permissions(dir, fs::perms::owner_all, fs::perm_options::replace);
#endif
}

void verify_private_directory(const fs::path& dir) {
#ifdef _WIN32
    DWORD attrs = GetFileAttributesW(dir.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
        fail("state_store", "directory reparse point or attributes invalid");
    }
    PSID owner = nullptr;
    PACL acl = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (GetNamedSecurityInfoW(
            dir.c_str(), SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &owner, nullptr, &acl, nullptr, &descriptor) != ERROR_SUCCESS) {
        fail("state_store", "directory security unavailable");
    }
    HANDLE token_handle = nullptr;
    DWORD size = 0;
    bool valid = false;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token_handle)) {
        GetTokenInformation(token_handle, TokenUser, nullptr, 0, &size);
        std::vector<unsigned char> storage(size);
        if (GetTokenInformation(token_handle, TokenUser, storage.data(), size, &size) &&
            owner && acl) {
            PSID user = reinterpret_cast<TOKEN_USER*>(storage.data())->User.Sid;
            PSID system_sid = nullptr;
            PSID owner_rights = nullptr;
            if (ConvertStringSidToSidW(L"S-1-5-18", &system_sid) &&
                ConvertStringSidToSidW(L"S-1-3-4", &owner_rights)) {
                valid = EqualSid(owner, user) != FALSE;
                for (DWORD i = 0; valid && i < acl->AceCount; ++i) {
                    void* raw = nullptr;
                    if (!GetAce(acl, i, &raw)) {
                        valid = false;
                        break;
                    }
                    auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
                    auto* sid = reinterpret_cast<PSID>(&ace->SidStart);
                    if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE ||
                        (!EqualSid(sid, user) && !EqualSid(sid, system_sid) &&
                         !EqualSid(sid, owner_rights))) {
                        valid = false;
                    }
                }
            }
            if (system_sid) LocalFree(system_sid);
            if (owner_rights) LocalFree(owner_rights);
        }
        CloseHandle(token_handle);
    }
    LocalFree(descriptor);
    if (!valid) {
        fail("state_store", "directory must be owner-only");
    }
#else
    struct stat st{};
    if (lstat(dir.c_str(), &st) != 0 || !S_ISDIR(st.st_mode) ||
        st.st_uid != geteuid() || (st.st_mode & 0077) != 0) {
        fail("state_store", "directory must be owner-only");
    }
#endif
}

[[noreturn]] void throw_sqlite_error(sqlite3* db) {
    int rc = db ? sqlite3_errcode(db) : SQLITE_ERROR;
    const char* msg = db ? sqlite3_errmsg(db) : "sqlite error";
    const char* code =
        rc == SQLITE_FULL                           ? "resource_exhausted"
        : (rc == SQLITE_BUSY || rc == SQLITE_LOCKED) ? "conflict"
                                                    : "state_store";
    fail(code, msg ? msg : "sqlite error");
}

} // namespace

bool is_valid_state_identifier(const std::string& id) noexcept {
    if (id.empty() || id.size() > 128) {
        return false;
    }
    for (unsigned char c : id) {
        const bool ok = (c >= 'A' && c <= 'Z') ||
                        (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') ||
                        c == '_' || c == '.' || c == ':' || c == '-';
        if (!ok) {
            return false;
        }
    }
    return true;
}

std::int64_t state_now_unix_ms() noexcept {
    using namespace std::chrono;
    return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

std::string state_path_utf8(const std::filesystem::path& path) {
#if defined(__cpp_char8_t)
    auto u = path.u8string();
    return std::string(reinterpret_cast<const char*>(u.data()), u.size());
#else
    return path.u8string();
#endif
}

StateStoreConfig StateStoreConfig::from_env(const std::string& env_prefix) {
    StateStoreConfig cfg;
    if (env_prefix.empty()) {
        return cfg;
    }
    const std::string dir = getenv_str(env_prefix + "_STATE_DIR");
    const std::string max_str = getenv_str(env_prefix + "_STATE_MAX_BYTES");

    if (!dir.empty()) {
        cfg.directory = fs::u8path(dir);
    }
    if (!max_str.empty()) {
        cfg.max_bytes = parse_max_bytes(max_str);
    }
    return cfg;
}

StateStoreConfig StateStoreConfig::resolve(const StateStoreConfig& explicit_cfg,
                                           const std::string& env_prefix) {
    StateStoreConfig env_cfg = from_env(env_prefix);
    StateStoreConfig out = env_cfg;
    if (!explicit_cfg.directory.empty()) {
        out.directory = explicit_cfg.directory;
    }
    if (explicit_cfg.max_bytes != 0) {
        if (explicit_cfg.max_bytes < kStateStoreMinBytes ||
            explicit_cfg.max_bytes > kStateStoreDefaultMaxBytes) {
            fail("invalid_argument", "state store quota must be within 65536..64GiB");
        }
        out.max_bytes = explicit_cfg.max_bytes;
    }
    out.read_only = explicit_cfg.read_only;
    return out;
}

// -- StateDb ------------------------------------------------------------------

StateDb::StateDb(const fs::path& path,
                 bool read_only,
                 bool create,
                 std::int64_t max_bytes) {
    if (!read_only && max_bytes > 0 && file_size_or_zero(path) > max_bytes) {
        fail("resource_exhausted", "existing state store exceeds configured quota");
    }
    const std::string utf8_path = state_path_utf8(path);
    const int flags =
        (read_only ? SQLITE_OPEN_READONLY
                   : (SQLITE_OPEN_READWRITE | (create ? SQLITE_OPEN_CREATE : 0))) |
        SQLITE_OPEN_FULLMUTEX;
    if (sqlite3_open_v2(utf8_path.c_str(), &db_, flags, nullptr) != SQLITE_OK) {
        std::string err = db_ ? sqlite3_errmsg(db_) : "open failed";
        if (db_) {
            sqlite3_close(db_);
            db_ = nullptr;
        }
        fail("state_store", err);
    }
    sqlite3_busy_timeout(db_, 250);
    try {
        exec("PRAGMA cache_size=-128;PRAGMA mmap_size=0;PRAGMA temp_store=MEMORY;"
             "PRAGMA threads=0;PRAGMA trusted_schema=OFF;PRAGMA foreign_keys=ON");
        if (!read_only && max_bytes > 0) {
            exec("PRAGMA max_page_count=" + std::to_string(max_bytes / 4096));
        }
    } catch (...) {
        sqlite3_close(db_);
        db_ = nullptr;
        throw;
    }
}

StateDb::~StateDb() {
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
}

StateDb::StateDb(StateDb&& other) noexcept
    : db_(other.db_), progress_error_(other.progress_error_) {
    other.db_ = nullptr;
    other.progress_error_ = nullptr;
}

StateDb& StateDb::operator=(StateDb&& other) noexcept {
    if (this != &other) {
        if (db_) {
            sqlite3_close(db_);
        }
        db_ = other.db_;
        progress_error_ = other.progress_error_;
        other.db_ = nullptr;
        other.progress_error_ = nullptr;
    }
    return *this;
}

void StateDb::exec(const std::string& sql) {
    int rc = sqlite3_exec(db_, sql.c_str(), nullptr, nullptr, nullptr);
    if (rc != SQLITE_OK) {
        if (progress_error_ && *progress_error_) {
            std::rethrow_exception(*progress_error_);
        }
        throw_sqlite_error(db_);
    }
}

void StateDb::throw_last_error() const {
    throw_sqlite_error(db_);
}

// -- StateStmt ----------------------------------------------------------------

StateStmt::StateStmt(sqlite3* db, const std::string& sql) : db_(db) {
    if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &stmt_, nullptr) != SQLITE_OK) {
        throw_sqlite_error(db_);
    }
}

StateStmt::~StateStmt() {
    if (stmt_) {
        sqlite3_finalize(stmt_);
        stmt_ = nullptr;
    }
}

void StateStmt::bind_text(int idx, const std::string& value) {
    if (sqlite3_bind_text64(stmt_, idx, value.data(), value.size(),
                            SQLITE_TRANSIENT, SQLITE_UTF8) != SQLITE_OK) {
        throw_sqlite_error(db_);
    }
}

void StateStmt::bind_int64(int idx, std::int64_t value) {
    if (sqlite3_bind_int64(stmt_, idx, value) != SQLITE_OK) {
        throw_sqlite_error(db_);
    }
}

void StateStmt::bind_null(int idx) {
    if (sqlite3_bind_null(stmt_, idx) != SQLITE_OK) {
        throw_sqlite_error(db_);
    }
}

bool StateStmt::step() {
    int rc = sqlite3_step(stmt_);
    if (rc == SQLITE_ROW) return true;
    if (rc == SQLITE_DONE) return false;
    throw_sqlite_error(db_);
}

void StateStmt::reset() {
    sqlite3_reset(stmt_);
    sqlite3_clear_bindings(stmt_);
}

std::string StateStmt::col_text(int col) const {
    const unsigned char* raw = sqlite3_column_text(stmt_, col);
    if (!raw) return {};
    return std::string(reinterpret_cast<const char*>(raw),
                       static_cast<std::size_t>(sqlite3_column_bytes(stmt_, col)));
}

std::int64_t StateStmt::col_int64(int col) const {
    return sqlite3_column_int64(stmt_, col);
}

bool StateStmt::col_is_null(int col) const {
    return sqlite3_column_type(stmt_, col) == SQLITE_NULL;
}

// -- StateTx ------------------------------------------------------------------

StateTx::StateTx(sqlite3* db, bool write) : db_(db) {
    const char* cmd = write ? "BEGIN IMMEDIATE" : "BEGIN";
    if (sqlite3_exec(db_, cmd, nullptr, nullptr, nullptr) != SQLITE_OK) {
        throw_sqlite_error(db_);
    }
}

StateTx::~StateTx() {
    if (!committed_ && db_) {
        sqlite3_progress_handler(db_, 0, nullptr, nullptr);
        sqlite3_exec(db_, "ROLLBACK", nullptr, nullptr, nullptr);
    }
}

void StateTx::commit() {
    if (sqlite3_exec(db_, "COMMIT", nullptr, nullptr, nullptr) != SQLITE_OK) {
        throw_sqlite_error(db_);
    }
    committed_ = true;
}

// -- StateStore ---------------------------------------------------------------

StateStore::StateStore(fs::path directory,
                       fs::path db_path,
                       std::string store_id,
                       std::int64_t max_bytes,
                       bool read_only,
                       std::unique_ptr<StateDb> owner_lock)
    : directory_(std::move(directory)),
      db_path_(std::move(db_path)),
      store_id_(std::move(store_id)),
      max_bytes_(max_bytes),
      read_only_(read_only),
      owner_lock_(std::move(owner_lock)) {}

StateStore::~StateStore() = default;

std::shared_ptr<StateStore> StateStore::open(const StateStoreConfig& config) {
    if (config.empty()) {
        return nullptr;
    }
    std::int64_t limit = config.max_bytes > 0 ? config.max_bytes : kStateStoreDefaultMaxBytes;
    if (limit < kStateStoreMinBytes || limit > kStateStoreDefaultMaxBytes) {
        fail("invalid_argument", "state store quota must be within 65536..64GiB");
    }

    verify_no_symlink_ancestry(config.directory);
    if (!fs::exists(config.directory)) {
        create_private_directory(config.directory);
    }
    verify_private_directory(config.directory);

    for (const char* name : {"owner.sqlite", "state.sqlite"}) {
        if (fs::is_symlink(fs::symlink_status(config.directory / name))) {
            fail("state_store", "symlink store file");
        }
    }

    auto owner_lock = std::make_unique<StateDb>(config.directory / "owner.sqlite", false, true, 0);
    owner_lock->exec("BEGIN EXCLUSIVE");

    fs::path db_path = config.directory / "state.sqlite";
    StateDb db(db_path, false, true, limit);
    db.exec("PRAGMA journal_mode=DELETE;PRAGMA synchronous=FULL");
    StateTx tx(db.handle(), true);
    db.exec(
        "CREATE TABLE IF NOT EXISTS state_config("
        "  schema_version INTEGER NOT NULL,"
        "  store_id TEXT NOT NULL,"
        "  created_unix_ms INTEGER NOT NULL"
        ");"
        "CREATE TABLE IF NOT EXISTS state_subsystems("
        "  subsystem TEXT PRIMARY KEY,"
        "  schema_version INTEGER NOT NULL,"
        "  updated_unix_ms INTEGER NOT NULL"
        ") WITHOUT ROWID;");

    std::string store_id;
    StateStmt cfg(db.handle(), "SELECT schema_version, store_id FROM state_config");
    if (cfg.step()) {
        if (cfg.col_int64(0) != 1) {
            fail("state_store", "schema version mismatch");
        }
        store_id = cfg.col_text(1);
        if (!is_valid_state_identifier(store_id)) {
            fail("state_store", "corrupt store_id in state_config");
        }
        if (cfg.step()) {
            fail("state_store", "duplicate state_config row");
        }
    } else {
        store_id = generate_store_id();
        StateStmt put(db.handle(),
                      "INSERT INTO state_config(schema_version, store_id, created_unix_ms) "
                      "VALUES(1, ?1, ?2)");
        put.bind_text(1, store_id);
        put.bind_int64(2, state_now_unix_ms());
        put.step();
    }
    tx.commit();

    return std::shared_ptr<StateStore>(
        new StateStore(config.directory, std::move(db_path), std::move(store_id),
                       limit, config.read_only, std::move(owner_lock)));
}

std::int64_t StateStore::effective_max_bytes(const char* max_bytes_env) const {
    if (max_bytes_env && *max_bytes_env) {
        const std::string val = getenv_str(max_bytes_env);
        if (!val.empty()) {
            return parse_max_bytes(val);
        }
    }
    return max_bytes_;
}

std::int64_t StateStore::used_bytes() const {
    std::int64_t total = 0;
    std::error_code ec;
    for (const auto& entry : fs::directory_iterator(directory_, ec)) {
        if (ec) break;
        const auto status = fs::symlink_status(entry.path(), ec);
        if (ec || !fs::is_regular_file(status)) continue;
        total += file_size_or_zero(entry.path());
    }
    return total;
}

StateDb StateStore::open_db(bool read_only, const char* max_bytes_env) const {
    const std::int64_t limit = read_only ? 0 : effective_max_bytes(max_bytes_env);
    return StateDb(db_path_, read_only, !read_only, limit);
}

void StateStore::ensure_subsystem(const std::string& subsystem,
                                  std::int64_t expected_version,
                                  const std::function<void(StateDb&)>& init_fn) {
    if (!is_valid_state_identifier(subsystem) || expected_version < 1) {
        fail("invalid_argument", "invalid subsystem identifier or version");
    }
    std::lock_guard<std::mutex> lock(write_mutex_);
    StateDb db = open_db(false);
    db.exec("PRAGMA journal_mode=DELETE;PRAGMA synchronous=FULL");
    StateTx tx(db.handle(), true);

    StateStmt check(db.handle(),
                    "SELECT schema_version FROM state_subsystems WHERE subsystem = ?1");
    check.bind_text(1, subsystem);
    if (check.step()) {
        const std::int64_t actual = check.col_int64(0);
        if (actual != expected_version) {
            fail("state_store",
                 "subsystem '" + subsystem + "' schema version mismatch (expected " +
                 std::to_string(expected_version) + ", found " + std::to_string(actual) + ")");
        }
    } else {
        StateStmt ins(db.handle(),
                      "INSERT INTO state_subsystems(subsystem, schema_version, updated_unix_ms) "
                      "VALUES(?1, ?2, ?3)");
        ins.bind_text(1, subsystem);
        ins.bind_int64(2, expected_version);
        ins.bind_int64(3, state_now_unix_ms());
        ins.step();
    }
    if (init_fn) {
        init_fn(db);
    }
    tx.commit();
}

std::vector<StateSubsystemInfo> StateStore::list_subsystems() const {
    std::vector<StateSubsystemInfo> out;
    StateDb db = open_db(true);
    StateStmt stmt(db.handle(),
                   "SELECT subsystem, schema_version, updated_unix_ms "
                   "FROM state_subsystems ORDER BY subsystem");
    while (stmt.step()) {
        out.push_back(StateSubsystemInfo{
            stmt.col_text(0),
            stmt.col_int64(1),
            stmt.col_int64(2),
        });
    }
    return out;
}

} // namespace ghidrasql
