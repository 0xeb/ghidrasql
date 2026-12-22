// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#include "internal/function_index.hpp"
#include "internal/query_view.hpp"
#include "internal/query_sets.hpp"
#include "internal/function_entry_scope.hpp"
#include "internal/collections.hpp"
#include <ghidrasql/source.hpp>
#include <xsql/json.hpp>
#include <xsql/vtable.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <charconv>
#include <condition_variable>
#include <cstdlib>
#include <deque>
#include <filesystem>
#include <iomanip>
#include <limits>
#include <mutex>
#include <random>
#include <sstream>
#include <stdexcept>
#include <thread>
#include <unordered_map>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <sddl.h>
#endif

namespace ghidrasql {
namespace {
namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;
std::int64_t steady_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count();
}

std::string unique_name() {
    std::random_device random;
    std::ostringstream out;
    for (int i = 0; i < 8; ++i) out << std::hex << std::setw(8) << std::setfill('0') << random();
    return out.str();
}
std::string address_key(std::int64_t address) {
    std::ostringstream out;
    out << std::hex << std::setw(16) << std::setfill('0') << static_cast<std::uint64_t>(address);
    return out.str();
}
bool valid_key(const std::string& key) {
    return key.size() == 16 && std::all_of(key.begin(), key.end(), [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}
void create_private_directory(const fs::path& path) {
#ifdef _WIN32
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;OW)", SDDL_REVISION_1, &descriptor, nullptr))
        throw std::runtime_error("function_index: private directory ACL unavailable");
    SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE};
    const bool created = CreateDirectoryW(path.c_str(), &attributes) != FALSE;
    LocalFree(descriptor);
    if (!created) throw std::runtime_error("function_index: cannot reserve private directory");
#else
    if (!fs::create_directory(path)) throw std::runtime_error("function_index: cannot reserve private directory");
    fs::permissions(path, fs::perms::owner_all, fs::perm_options::replace);
#endif
}
std::string context(const SourceFreshnessToken& token) {
    return xsql::json{{"binding_id", token.binding_id},
        {"modification_number", std::to_string(static_cast<std::uint64_t>(token.modification_number))}}.dump();
}

class Sqlite {
public:
    sqlite3* db = nullptr;
    explicit Sqlite(const fs::path& path, bool readonly = false) {
        const auto utf8 = path.u8string();
        const int flags = (readonly ? SQLITE_OPEN_READONLY : SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE)
            | SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_URI;
        if (sqlite3_open_v2(reinterpret_cast<const char*>(utf8.c_str()), &db, flags, nullptr) != SQLITE_OK) {
            const std::string error = db ? sqlite3_errmsg(db) : "database open failed";
            if (db) sqlite3_close(db);
            db = nullptr;
            throw std::runtime_error("function_index: " + error);
        }
        try {
            exec("PRAGMA cache_size=-4096; PRAGMA temp_store=FILE; PRAGMA mmap_size=0; PRAGMA threads=0; PRAGMA busy_timeout=1000;");
        } catch (...) { sqlite3_close(db); db = nullptr; throw; }
    }
    ~Sqlite() { if (db) sqlite3_close(db); }
    Sqlite(const Sqlite&) = delete;
    void exec(const char* sql) {
        char* message = nullptr;
        if (sqlite3_exec(db, sql, nullptr, nullptr, &message) != SQLITE_OK) {
            const std::string error = message ? message : sqlite3_errmsg(db);
            sqlite3_free(message);
            throw std::runtime_error("function_index: " + error);
        }
    }
};
class Statement {
    sqlite3* db_;
public:
    sqlite3_stmt* stmt = nullptr;
    Statement(Sqlite& db, const char* sql) : db_(db.db) {
        if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK)
            throw std::runtime_error("function_index: " + std::string(sqlite3_errmsg(db_)));
    }
    ~Statement() { sqlite3_finalize(stmt); }
    Statement(const Statement&) = delete;
    void text(int index, const std::string& value) {
        if (sqlite3_bind_text64(stmt, index, value.data(), value.size(), SQLITE_TRANSIENT, SQLITE_UTF8) != SQLITE_OK)
            throw std::runtime_error("function_index: text binding failed");
    }
    void integer(int index, std::int64_t value) {
        if (sqlite3_bind_int64(stmt, index, value) != SQLITE_OK)
            throw std::runtime_error("function_index: integer binding failed");
    }
    void null(int index) {
        if (sqlite3_bind_null(stmt, index) != SQLITE_OK) throw std::runtime_error("function_index: null binding failed");
    }
    bool is_null(int index) const { return sqlite3_column_type(stmt, index) == SQLITE_NULL; }
    bool next() {
        const int rc = sqlite3_step(stmt);
        if (rc == SQLITE_ROW) return true;
        if (rc == SQLITE_DONE) return false;
        throw std::runtime_error("function_index: " + std::string(sqlite3_errmsg(db_)));
    }
    void insert() {
        if (next()) throw std::runtime_error("function_index: unexpected result row");
        if (sqlite3_reset(stmt) != SQLITE_OK) throw std::runtime_error("function_index: statement reset failed");
        sqlite3_clear_bindings(stmt);
    }
    std::string text(int col) const {
        const auto* bytes = sqlite3_column_text(stmt, col);
        return bytes ? std::string(reinterpret_cast<const char*>(bytes), sqlite3_column_bytes(stmt, col)) : std::string{};
    }
    std::int64_t integer(int col) const { return sqlite3_column_int64(stmt, col); }
};
void attach(Sqlite& db, const fs::path& path) {
    Statement statement(db, "ATTACH DATABASE ?1 AS snapshot");
    statement.text(1, entry_scope::readonly_uri(path));
    statement.next();
    db.exec("PRAGMA snapshot.cache_size=-4096; PRAGMA snapshot.mmap_size=0;");
}

struct Job {
    std::int64_t rowid = 0;
    std::string id, index_id, sort, direction, literal, filter_fields = "name", case_mode = "sensitive";
    std::string state = "queued", error;
    SourceFreshnessToken token;
    AuthorityLease authority;
    fs::path file;
    std::atomic<bool> cancelled{false};
    std::atomic<std::size_t> pins{0};
    bool content_ready = false;
    std::atomic<std::int64_t> scanned{0};
    std::atomic<std::int64_t> deadline{steady_ms() + 30 * 60 * 1000};
    std::int64_t count = 0;
    std::optional<QueryViewDefinition> view;
    std::string fact_coverage, index_metadata, scope_nonce;
    bool query = false, released = false;
    Clock::time_point touched = Clock::now();
};
struct StatusRow {
    std::int64_t rowid, scanned, count, expires;
    std::string id, index_id, sort, direction, literal, filter_fields, case_mode, state, error, source_context, spec_json, spec_hash, fact_coverage;
};
struct WindowRow {
    std::int64_t rank = 0;
    model::FunctionRow function;
    std::string key;
    std::optional<std::string> display_fields, segment_name;
};
class WindowGenerator final : public xsql::Generator<WindowRow> {
    std::vector<WindowRow> rows_;
    std::size_t next_ = 0;
public:
    explicit WindowGenerator(std::vector<WindowRow> rows) : rows_(std::move(rows)) {}
    bool next() override { if (next_ == rows_.size() || xsql::vtab_interrupted()) return false; ++next_; return true; }
    const WindowRow& current() const override { return rows_[next_ - 1]; }
    std::int64_t rowid() const override { return current().rank; }
};
template<class Fn> bool guarded(Fn fn) {
    try { fn(); return true; }
    catch (const std::exception& error) { xsql::set_vtab_error(error.what()); return false; }
}
std::string argument(int argc, xsql::FunctionArg* argv, int index, const char* fallback = "") {
    return index < argc && !argv[index].is_null() ? argv[index].as_text() : fallback;
}
}

struct FunctionIndexService::Impl {
    std::shared_ptr<Source> source;
    const bool segment_enrichment;
    const std::shared_ptr<SourceAuthority> authority;
    std::mutex mutex;
    std::condition_variable changed;
    std::unordered_map<std::string, std::shared_ptr<Job>> jobs;
    std::deque<std::shared_ptr<Job>> queue;
    std::thread worker;
    bool stopping = false;
    bool cleanup_requested = false;
    std::int64_t next_rowid = 1;
    fs::path directory;
    std::unique_ptr<Sqlite> catalog;
    static constexpr std::size_t resource_limit = 64;
    std::atomic<std::size_t> external_resources{0};
    std::int64_t lease_ms = 30 * 60 * 1000;

    explicit Impl(std::shared_ptr<Source> value, bool enrich_segments, std::shared_ptr<SourceAuthority> lifecycle)
        : source(std::move(value)), segment_enrichment(enrich_segments), authority(std::move(lifecycle)) {
        if (const char* setting = std::getenv("GHIDRASQL_FUNCTION_INDEX_TTL_SECONDS"); setting && *setting) {
            const std::string input(setting);
            std::int64_t seconds = 0;
            const auto parsed = std::from_chars(input.data(), input.data() + input.size(), seconds);
            if (parsed.ec != std::errc{} || parsed.ptr != input.data() + input.size() || seconds < 1 || seconds > 86400)
                throw std::runtime_error("function_index: TTL_SECONDS requires 1..86400");
            lease_ms = seconds * 1000;
        }
    }
    ~Impl() {
        {
            std::lock_guard lock(mutex);
            stopping = true;
            for (auto& [id, job] : jobs) job->cancelled = true;
        }
        changed.notify_all();
        if (worker.joinable()) worker.join();
        catalog.reset();
        if (!directory.empty()) {
            std::error_code error;
            for (fs::directory_iterator it(directory, error), end; !error && it != end; it.increment(error)) {
                if (it->is_regular_file(error)) fs::remove(it->path(), error);
            }
        }
    }
    bool supported() const { return source && source->supports_function_index(); }
    SourceFreshnessToken current_token() {
        SourceFreshnessToken value;
        if (!source->read_freshness_token(value))
            throw std::runtime_error("function_index: freshness unavailable: " + source->last_error());
        if (value.program_id.empty() || value.program_id == "0")
            throw std::runtime_error("function_index: fresh active source token unavailable");
        return value;
    }
    void require_fresh(const std::shared_ptr<Job>& job) {
        if (interrupt(job.get())) throw std::runtime_error("function_index: cancelled or lease expired");
        job->authority.check();
        if (current_token() != job->token)
            throw std::runtime_error("source_context_changed: function index snapshot is stale");
        job->authority.check();
    }
    void refresh() {
        SourceFreshnessToken token;
        const bool available = source->read_freshness_token(token);
        std::lock_guard lock(mutex);
        for (auto& [id, job] : jobs) {
            if (job->released && !job->pins) continue;
            if (!available || !job->authority.valid() || token != job->token) {
                job->cancelled = true;
                job->state = "stale";
                job->error = "source_context_changed: function index snapshot is stale";
            } else if (steady_ms() >= job->deadline) {
                release_locked(job);
            }
        }
    }
    void initialize_locked() {
        if (catalog) {
            if (!worker.joinable()) worker = std::thread([this] { work(); });
            return;
        }
#ifdef _WIN32
        const auto* configured = _wgetenv(L"GHIDRASQL_FUNCTION_INDEX_DIR");
        const fs::path root = configured && *configured ? fs::path(configured)
            : fs::temp_directory_path() / "ghidrasql-function-indexes";
#else
        const char* configured = std::getenv("GHIDRASQL_FUNCTION_INDEX_DIR");
        const fs::path root = configured && *configured ? fs::path(std::u8string(reinterpret_cast<const char8_t*>(configured)))
            : fs::temp_directory_path() / "ghidrasql-function-indexes";
#endif
        fs::create_directories(root);
        if (directory.empty()) {
            directory = root / unique_name();
            create_private_directory(directory);
        }
        auto initialized = std::make_unique<Sqlite>(directory / "catalog.sqlite");
        initialized->exec("CREATE TABLE IF NOT EXISTS used_ids(id TEXT PRIMARY KEY) WITHOUT ROWID;");
        catalog = std::move(initialized);
        if (!worker.joinable()) worker = std::thread([this] { work(); });
    }
    void reserve_locked(const std::string& id) {
        if (id.empty() || id.size() > 128 || id.find('\0') != std::string::npos)
            throw std::runtime_error("function_index: ID requires 1..128 bytes without NUL");
        std::size_t active = external_resources.load(), physical = external_resources.load();
        for (const auto& [key, job] : jobs) {
            if (!job->released) ++active;
            if (!job->released || job->pins) ++physical;
        }
        if (active >= resource_limit || physical >= resource_limit) throw std::runtime_error("function_index: active resource quota exhausted; release unused handles");
        initialize_locked();
        Statement insert(*catalog, "INSERT INTO used_ids VALUES(?1)");
        insert.text(1, id);
        insert.insert();
        // Keep bounded recent released metadata. The disk ID ledger prevents reuse/aliasing.
        while (jobs.size() >= resource_limit * 2) {
            auto oldest = jobs.end();
            for (auto it = jobs.begin(); it != jobs.end(); ++it)
                if (it->second->released && !it->second->pins && (oldest == jobs.end() || it->second->touched < oldest->second->touched)) oldest = it;
            if (oldest == jobs.end()) break;
            jobs.erase(oldest);
        }
    }
    void submit(const std::string& id, const std::string& index_id, const std::string& sort,
                const std::string& direction, const std::string& literal,
                const std::string& fields, const std::string& mode,
                const std::optional<std::string>& specification = {}) {
        if (!supported()) {
            const auto error = source->last_error();
            throw std::runtime_error(error.empty() ? "not_supported: source-bound function index unavailable" : error);
        }
        refresh();
        const auto epoch = authority ? authority->generation.load() : 0;
        if (authority && !authority->available()) throw std::runtime_error("access_conflict: annotation operation unresolved");
        const auto token = current_token();
        std::optional<QueryViewDefinition> view;
        if (specification) view = parse_query_view(*specification);
        auto job = std::make_shared<Job>();
        job->view = std::move(view);
        job->scope_nonce = unique_name();
        job->authority = {authority, epoch};
        job->authority.check();
        job->id = id; job->index_id = index_id; job->token = token; job->query = !index_id.empty();
        job->sort = sort; job->direction = direction; job->literal = literal;
        job->deadline = steady_ms() + lease_ms;
        job->filter_fields = fields; job->case_mode = mode;
        std::lock_guard lock(mutex);
        if (job->query) {
            if (job->view) {
                if (!sort.empty() || !direction.empty() || !literal.empty() || !fields.empty() || !mode.empty())
                    throw std::runtime_error("invalid_argument: v2 and legacy query definitions are mutually exclusive");
            } else {
            if (sort != "address" && sort != "name" && sort != "size") throw std::runtime_error("function_index: unsupported sort");
            if (direction != "asc" && direction != "desc") throw std::runtime_error("function_index: unsupported direction");
            if (fields != "name" || mode != "sensitive") throw std::runtime_error("not_supported: only name-sensitive literal filtering is supported");
            if (literal.size() > 4096) throw std::runtime_error("function_index: literal exceeds 4096 bytes");
            }
            auto index = find_locked(index_id, false);
            if (index->state != "ready" || !index->authority.valid() || index->token != token) throw std::runtime_error("function_index: index is not ready for this source");
            if (job->view) {
                const auto coverage=xsql::json::parse(index->fact_coverage);
                for(const auto& fact:job->view->referenced_facts)
                    if(coverage.contains(fact) && coverage[fact]=="unavailable")
                        throw std::runtime_error("not_supported: unavailable snapshot fact "+fact+"; use an explicit unavailable literal");
            }
            job->fact_coverage = index->fact_coverage;
            index->touched = Clock::now();
            index->deadline = steady_ms() + lease_ms;
        }
        reserve_locked(id);
        job->rowid = next_rowid++;
        job->file = directory / (unique_name() + ".sqlite");
        jobs.emplace(id, job);
        queue.push_back(job);
        changed.notify_all();
    }
    std::shared_ptr<Job> find_locked(const std::string& id, bool query) {
        auto found = jobs.find(id);
        if (found == jobs.end() || found->second->query != query)
            throw std::runtime_error("function_index: unknown or expired handle");
        return found->second;
    }
    void release_locked(const std::shared_ptr<Job>& job) {
        job->released = true;
        if (!job->pins || !job->content_ready) job->cancelled = true;
        job->state = "released"; job->touched = Clock::now();
        if (!job->query) {
            for (auto& [id, child] : jobs) if (child->query && child->index_id == job->id) {
                child->released = true;
                if (!child->pins || !child->content_ready) child->cancelled = true;
                child->state = "released";
            }
        }
        queue.erase(std::remove_if(queue.begin(), queue.end(), [](const auto& queued) { return queued->released; }), queue.end());
        cleanup_requested = true; changed.notify_all();
    }
    void touch(const std::string& id) {
        std::lock_guard lock(mutex);
        auto found = jobs.find(id);
        if (found == jobs.end() || found->second->released) return;
        const auto renew = [this](Job& job) {
            job.touched = Clock::now();
            job.deadline = steady_ms() + lease_ms;
        };
        renew(*found->second);
        if (found->second->query) {
            auto index = jobs.find(found->second->index_id);
            if (index != jobs.end() && !index->second->released) renew(*index->second);
        }
    }
    void action(const std::string& id, bool query, const std::string& command) {
        if (command != "cancel" && command != "release") throw std::runtime_error("function_index: action must be cancel or release");
        std::lock_guard lock(mutex);
        auto job = find_locked(id, query);
        if (job->released) return;
        if (command == "release") release_locked(job);
        else {
            job->cancelled = true; job->state = "cancelled";
            if (!query) for (auto& [key, child] : jobs) if (child->query && child->index_id == id && !child->released) {
                child->cancelled = true; child->state = "cancelled";
            }
        }
        changed.notify_all();
    }
    std::vector<StatusRow> statuses(bool query) {
        refresh();
        std::lock_guard lock(mutex);
        std::vector<StatusRow> rows;
        const auto unix_ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
        for (const auto& [id, job] : jobs) if (job->query == query) {
            const auto remaining = job->deadline.load() - steady_ms();
            rows.push_back({job->rowid, job->scanned.load(), job->count, unix_ms + std::max<std::int64_t>(0, remaining),
                id, job->index_id, job->sort, job->direction, job->literal, job->filter_fields, job->case_mode,
                job->state, job->error, (authority ? authority->token(job->token, job->authority.generation) : context(job->token)), job->view ? job->view->canonical_json : "", job->view ? job->view->hash : "", job->fact_coverage});
        }
        return rows;
    }
    bool lookup(StatusRow& row, std::int64_t rowid, bool query) {
        for (auto& candidate : statuses(query)) if (candidate.rowid == rowid) {
            row = std::move(candidate); return true;
        }
        return false;
    }
    static int interrupt(void* data) {
        auto* job = static_cast<Job*>(data);
        if (job->cancelled || (!job->pins && steady_ms() >= job->deadline)) { job->cancelled = true; return 1; }
        return 0;
    }
    void build(const std::shared_ptr<Job>& job) {
        Sqlite db(job->file);
        sqlite3_progress_handler(db.db, 1000, interrupt, job.get());
        db.exec("CREATE TABLE functions(address_key TEXT PRIMARY KEY,addr INTEGER NOT NULL,name TEXT NOT NULL,size INTEGER NOT NULL,end_addr INTEGER NOT NULL,flags INTEGER NOT NULL,namespace TEXT NOT NULL,prototype TEXT NOT NULL,no_return INTEGER,signature_source TEXT,segment_name TEXT) WITHOUT ROWID;");
        Statement insert(db, "INSERT INTO functions VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)");
        // This optional enrichment is explicit index-construction work. A
        // cached containing interval avoids repeated point calls within a block;
        // unmapped entry patterns can still require one point lookup per entry.
        const auto feature = [&](const char* id) {
            const bool ready=source->supports_feature(id);
            if(!ready && !source->last_error().empty()) throw std::runtime_error("function_index: capability read failed: "+source->last_error());
            return ready;
        };
        bool segments = segment_enrichment && feature("memory.block_lookup.v1") && feature("session.program_metadata.v1");
        std::optional<model::AddressSpaceInfo> default_space;
        if (segments) {
            model::ProgramInfoRow info;
            if (!source->read_program_info(info)) throw std::runtime_error("function_index: program metadata failed: " + source->last_error());
            default_space = info.default_address_space;
            segments = default_space && default_space->addressable_unit_size_bytes == 1 &&
                (default_space->kind == "ram" || default_space->kind == "code") &&
                (info.language_id == "x86:LE:64:default" || info.language_id == "x86:LE:32:default");
            require_fresh(job);
        }
        const bool annotations = feature("functions.annotations.v1");
        const bool entry_pages = source->supports_function_entry_pages();
        entry_scope::Accumulator scope;
        std::optional<model::MemoryBlockRow> previous_block;
        std::uint64_t start = 0;
        std::size_t uncommitted_rows = 0;
        db.exec("BEGIN;");
        while (true) {
            require_fresh(job);
            std::vector<model::FunctionRow> page;
            if (entry_pages) {
                FunctionEntryPage observed;
                if (!source->read_function_entry_page(start, UINT64_MAX, 128, observed))
                    throw std::runtime_error("function_index: source entry page failed: " + source->last_error());
                if (observed.rows.size() > 128) throw std::runtime_error("function_index: oversized source page");
                scope.observe(observed);
                page.reserve(observed.rows.size());
                for (auto& row : observed.rows) page.push_back(std::move(row.function));
            } else if (!source->read_function_page(start, UINT64_MAX, 128, page))
                throw std::runtime_error("function_index: source page failed: " + source->last_error());
            require_fresh(job);
            if (page.size() > 128) throw std::runtime_error("function_index: oversized source page");
            if (page.empty()) break;
            std::optional<std::uint64_t> previous;
            for (const auto& row : page) {
                const auto entry = static_cast<std::uint64_t>(row.address);
                if (entry < start || (previous && entry <= *previous)) throw std::runtime_error("function_index: unordered or repeated source entry");
                previous = entry;
                insert.text(1, address_key(row.address)); insert.integer(2, row.address); insert.text(3, row.name);
                insert.integer(4, row.size); insert.integer(5, row.end_ea); insert.integer(6, row.flags);
                insert.text(7, row.namespace_name); insert.text(8, row.signature);
                if (row.no_return) insert.integer(9, *row.no_return); else insert.null(9);
                if (row.signature_source) insert.text(10, *row.signature_source); else insert.null(10);
                if (segments) {
                    const auto contains = [&](const model::MemoryBlockRow& block) {
                        const auto first = static_cast<std::uint64_t>(block.start_ea), last = static_cast<std::uint64_t>(block.end_ea) - 1;
                        return block.size && last >= first && last - first == static_cast<std::uint64_t>(block.size) - 1 &&
                            block.address_space && block.address_space->name == default_space->name && first <= entry && entry <= last;
                    };
                    if (!previous_block || !contains(*previous_block)) {
                        std::vector<model::MemoryBlockRow> blocks;
                        if (!source->read_memory_block_at(row.address, default_space->name, blocks))
                            throw std::runtime_error("function_index: block point failed: " + source->last_error());
                        if (blocks.size() > 1 || (!blocks.empty() && !contains(blocks[0])))
                            throw std::runtime_error("function_index: invalid block point qualification");
                        previous_block = blocks.empty() ? std::optional<model::MemoryBlockRow>{} : blocks[0];
                    }
                    if (previous_block) insert.text(11, previous_block->name); else insert.null(11);
                } else insert.null(11);
                insert.insert();
            }
            job->scanned += static_cast<std::int64_t>(page.size());
            uncommitted_rows += page.size();
            // Source coherence remains fenced per page. Disk durability is
            // batched independently; this database is unpublished until ready.
            if (uncommitted_rows >= 8192) {
                db.exec("COMMIT; BEGIN;");
                uncommitted_rows = 0;
            }
            if (*previous == UINT64_MAX) break;
            start = *previous + 1;
        }
        db.exec("COMMIT;");
        for (const char* sql : {
            "CREATE INDEX name_asc ON functions(name COLLATE BINARY ASC,address_key ASC);",
            "CREATE INDEX name_desc ON functions(name COLLATE BINARY DESC,address_key ASC);",
            "CREATE INDEX size_asc ON functions(size ASC,address_key ASC);",
            "CREATE INDEX size_desc ON functions(size DESC,address_key ASC);"}) {
            require_fresh(job); db.exec(sql);
        }
        const auto qualified = scope.finish(job->token);
        const auto coverage = xsql::json{{"version","functions.facts.v3"},
            {"key_identity",qualified ? "native_space_offset.v1" : "numeric_entry_unqualified.v1"},
            {"entry_scope",entry_scope::scope_json(qualified)},
            {"segment_name",segments ? "qualified_default_space_point.v1" : "unavailable"},
            {"no_return",annotations ? "nullable_native_annotation" : "unavailable"},
            {"signature_source",annotations ? "nullable_native_source" : "unavailable"}}.dump();
        const auto descriptor = entry_scope::metadata(job->id,job->scope_nonce,job->token,coverage);
        db.exec("CREATE TABLE entry_scope_metadata(singleton INTEGER PRIMARY KEY CHECK(singleton=1),descriptor TEXT NOT NULL);");
        Statement metadata(db,"INSERT INTO entry_scope_metadata VALUES(1,?1)");
        metadata.text(1,descriptor); metadata.insert();
        require_fresh(job);
        std::lock_guard lock(mutex);
        job->fact_coverage = coverage; job->index_metadata = descriptor;
        job->count = job->scanned;
    }
    void prepare(const std::shared_ptr<Job>& job) {
        std::shared_ptr<Job> index;
        { std::lock_guard lock(mutex); index = find_locked(job->index_id, false); }
        require_fresh(index);
        Sqlite db(job->file);
        sqlite3_progress_handler(db.db, 1000, interrupt, job.get());
        attach(db, index->file);
        entry_scope::verify(db.db,index->index_metadata,"snapshot");
        if (job->view) {
            const auto count = prepare_query_view(db.db, *job->view,
                [job, index] { return interrupt(job.get()) || interrupt(index.get()); },
                [this, job](std::int64_t scanned) { job->scanned = scanned; if (scanned % 4096 == 0) require_fresh(job); });
            require_fresh(job);
            std::lock_guard lock(mutex); job->count = count; return;
        }
        db.exec("CREATE TABLE positions(rank INTEGER PRIMARY KEY,address_key TEXT NOT NULL);");
        const std::string primary = job->sort == "address" ? "address_key" : job->sort;
        const std::string sql = "SELECT address_key,name FROM snapshot.functions ORDER BY " + primary
            + (job->direction == "asc" ? " ASC" : " DESC")
            + (job->sort == "address" ? "" : ",address_key ASC");
        Statement scan(db, sql.c_str());
        Statement insert(db, "INSERT INTO positions VALUES(?1,?2)");
        std::int64_t rank = 0;
        db.exec("BEGIN;");
        while (scan.next()) {
            if (job->cancelled || index->cancelled) throw std::runtime_error("function_index: cancelled");
            ++job->scanned;
            if (scan.text(1).find(job->literal) != std::string::npos) {
                if (rank == std::numeric_limits<std::int64_t>::max()) throw std::runtime_error("function_index: rank exhausted");
                insert.integer(1, rank++); insert.text(2, scan.text(0)); insert.insert();
            }
            if (job->scanned % 4096 == 0) require_fresh(job);
            if (job->scanned % 32768 == 0) db.exec("COMMIT; BEGIN;");
        }
        db.exec("COMMIT;");
        // Build the locate index in one disk-backed sort. Updating it for each
        // globally reordered row thrashes a bounded page cache at large N.
        db.exec("CREATE UNIQUE INDEX positions_address ON positions(address_key);");
        require_fresh(job);
        std::lock_guard lock(mutex);
        job->count = rank;
    }
    void cleanup_locked() {
        for (const auto& [id, job] : jobs) if (job->released && !job->pins) {
            std::error_code ignored;
            fs::remove(job->file, ignored);
            auto journal=job->file;journal+="-journal";
            fs::remove(journal, ignored);
        }
    }
    void work() {
        for (;;) {
            std::shared_ptr<Job> job;
            {
                std::unique_lock lock(mutex);
                changed.wait_for(lock, std::chrono::seconds(1), [this] { return stopping || cleanup_requested || !queue.empty(); });
                if (stopping) return;
                for (auto& [id, existing] : jobs)
                    if (!existing->released && steady_ms() >= existing->deadline) release_locked(existing);
                cleanup_locked();
                cleanup_requested = false;
                if (queue.empty()) continue;
                job = queue.front(); queue.pop_front();
                if (job->cancelled) continue;
                job->state = "building";
            }
            std::string failure;
            try {
                xsql::ScopedInterruptChecker checker([job] { return job->cancelled.load(); });
                if (job->query) prepare(job); else build(job);
                require_fresh(job);
            } catch (const std::exception& error) { failure = error.what(); }
            catch (...) { failure = "function_index: unexpected worker failure"; }
            {
                std::lock_guard lock(mutex);
                if (!job->released && job->state != "stale" && job->state != "cancelled") {
                    job->state = failure.empty() ? "ready"
                        : failure.find("source_context_changed") != std::string::npos ? "stale"
                        : job->cancelled ? "cancelled" : "error";
                    job->content_ready = job->state == "ready";
                    job->error = failure.substr(0, 2048);
                    job->touched = Clock::now();
                    job->deadline = steady_ms() + lease_ms;
                }
                cleanup_locked();
            }
        }
    }
    std::shared_ptr<const QuerySnapshot> pin_query(const std::string& id, const std::shared_ptr<Impl>& owner) {
        refresh();
        std::lock_guard lock(mutex);
        auto job = find_locked(id, true); auto index = find_locked(job->index_id, false);
        if (job->released || index->released || job->state != "ready" || index->state != "ready")
            throw std::runtime_error("query_set: referenced query is nonready or released");
        Sqlite verified(index->file,true);
        entry_scope::verify(verified.db,index->index_metadata);
        struct Retain {
            std::shared_ptr<Impl> owner;
            std::shared_ptr<Job> job, index;
            Retain(std::shared_ptr<Impl> value, std::shared_ptr<Job> query, std::shared_ptr<Job> base)
                : owner(std::move(value)), job(std::move(query)), index(std::move(base)) { ++job->pins; ++index->pins; }
            ~Retain() {
                std::lock_guard lock(owner->mutex);
                if (--job->pins == 0 && job->released) job->cancelled = true;
                if (--index->pins == 0 && index->released) index->cancelled = true;
                owner->cleanup_requested = true; owner->changed.notify_all();
            }
        };
        auto snapshot = std::make_shared<QuerySnapshot>();
        snapshot->id=id; snapshot->index_id=index->id; snapshot->file=job->file; snapshot->index_file=index->file;
        snapshot->formatted=job->view.has_value(); snapshot->spec_hash=job->view?job->view->hash:"";
        snapshot->index_metadata=index->index_metadata; snapshot->fact_coverage=job->fact_coverage; snapshot->token=job->token; snapshot->count=job->count; snapshot->index_count=index->count;
        snapshot->authority=job->authority;
        snapshot->retention=std::make_shared<Retain>(owner,job,index);
        job->deadline=index->deadline=steady_ms()+lease_ms;
        return snapshot;
    }
    std::shared_ptr<const QuerySnapshot> pin_index(const std::string& id, const std::shared_ptr<Impl>& owner) {
        refresh();
        std::lock_guard lock(mutex);
        auto index = find_locked(id, false);
        if (index->released || index->state != "ready") throw std::runtime_error("collection: index nonready or released");
        Sqlite verified(index->file,true);
        entry_scope::verify(verified.db,index->index_metadata);
        struct Retain {
            std::shared_ptr<Impl> owner; std::shared_ptr<Job> index;
            Retain(std::shared_ptr<Impl> o, std::shared_ptr<Job> i):owner(std::move(o)),index(std::move(i)){++index->pins;}
            ~Retain(){std::lock_guard lock(owner->mutex);--index->pins;owner->cleanup_requested=true;owner->changed.notify_all();}
        };
        auto result=std::make_shared<QuerySnapshot>();
        result->id=result->index_id=id;result->index_file=result->file=index->file;
        result->token=index->token;result->index_metadata=index->index_metadata;result->fact_coverage=index->fact_coverage;
        result->count=result->index_count=index->count;
        result->authority=index->authority;
        result->retention=std::make_shared<Retain>(owner,index);
        index->deadline=steady_ms()+lease_ms;
        return result;
    }
    QueryResourceAllocation allocate_resource(const std::string& id, const std::shared_ptr<Impl>& owner) {
        std::lock_guard lock(mutex); reserve_locked(id);
        const auto file=directory/(unique_name()+".sqlite");
        struct Retain {
            std::shared_ptr<Impl> owner; fs::path file;
            Retain(std::shared_ptr<Impl> value, fs::path path):owner(std::move(value)),file(std::move(path)){++owner->external_resources;}
            ~Retain(){
                std::error_code ignored;fs::remove(file,ignored);auto journal=file;journal+="-journal";fs::remove(journal,ignored);
                --owner->external_resources;
            }
        };
        return {file,std::make_shared<Retain>(owner,file)};
    }
    std::vector<WindowRow> window(const std::string& id, std::int64_t start, std::int64_t limit,
                                  const std::optional<std::string>& locate = {}, std::uint64_t columns = UINT64_MAX) {
        if (start < 0 || limit < 1 || limit > 4096) throw std::runtime_error("function_index: window requires rank>=0 and limit 1..4096");
        if (locate && !valid_key(*locate)) throw std::runtime_error("function_index: address_key requires 16 lowercase hex digits");
        refresh();
        std::shared_ptr<Job> job, index;
        {
            std::lock_guard lock(mutex);
            job = find_locked(id, true); index = find_locked(job->index_id, false);
            if (job->state != "ready" || index->state != "ready") throw std::runtime_error("function_index: stale or nonready handle");
            job->touched = index->touched = Clock::now();
            job->deadline = index->deadline = steady_ms() + lease_ms;
        }
        require_fresh(job);
        Sqlite db(job->file, true);
        attach(db, index->file);
        entry_scope::verify(db.db,index->index_metadata,"snapshot");
        db.exec("PRAGMA query_only=ON;");
        std::string selected="SELECT p.rank,p.address_key";
        const std::pair<const char*,int> fields[]={{"addr",1},{"name",3},{"size",4},{"end_addr",5},
            {"flags",6},{"namespace",7},{"prototype",8},{"no_return",9},{"signature_source",10},{"segment_name",12}};
        bool needs_facts=false;
        for(const auto& [field,bit]:fields) {
            const bool requested=(columns & (UINT64_C(1)<<bit))!=0;
            selected+=requested ? ",f."+std::string(field) : ",NULL";
            needs_facts=needs_facts||requested;
        }
        const bool needs_display=job->view && (columns & (UINT64_C(1)<<11));
        if(job->view)selected+=needs_display ? ",r.display_fields" : ",NULL";
        selected+=" FROM positions p";
        if(needs_facts)selected+=" CROSS JOIN snapshot.functions f";
        if(needs_display)selected+=" CROSS JOIN rendered r";
        selected+=locate ? " WHERE p.address_key=?1" : " WHERE p.rank>=?1";
        if(needs_facts)selected+=" AND f.address_key=p.address_key";
        if(needs_display)selected+=" AND r.address_key=p.address_key";
        if(!locate)selected+=" ORDER BY p.rank LIMIT ?2";
        Statement scan(db, selected.c_str());
        if (locate) scan.text(1, *locate); else { scan.integer(1, start); scan.integer(2, limit); }
        std::vector<WindowRow> rows;
        std::size_t window_bytes=0;
        while (scan.next()) {
            if (xsql::vtab_interrupted()) throw std::runtime_error("function_index: query cancelled");
            WindowRow row; row.rank = scan.integer(0); row.key = scan.text(1);
            row.function.address = scan.integer(2); row.function.name = scan.text(3);
            row.function.size = scan.integer(4); row.function.end_ea = scan.integer(5);
            row.function.flags = scan.integer(6); row.function.namespace_name = scan.text(7); row.function.signature = scan.text(8);
            if (!scan.is_null(9)) row.function.no_return = scan.integer(9) != 0;
            if (!scan.is_null(10)) row.function.signature_source = scan.text(10);
            if (!scan.is_null(11)) row.segment_name = scan.text(11);
            if (job->view) row.display_fields = scan.text(12);
            window_bytes+=sizeof(WindowRow)+row.key.size()+row.function.name.size()+row.function.namespace_name.size()+
                row.function.signature.size()+(row.function.signature_source?row.function.signature_source->size():0)+
                (row.segment_name?row.segment_name->size():0)+(row.display_fields?row.display_fields->size():0);
            if(window_bytes>32*1024*1024)throw std::runtime_error("resource_exhausted: function query window exceeds32MiB; request fewer rows or fields");
            rows.push_back(std::move(row));
        }
        require_fresh(job);
        return rows;
    }
};

FunctionIndexService::FunctionIndexService(std::shared_ptr<Source> source, bool segment_enrichment,
                                           std::shared_ptr<SourceAuthority> authority,
                                           std::shared_ptr<StateStore> state_store)
    : impl_(std::make_shared<Impl>(std::move(source), segment_enrichment, std::move(authority))) {
    auto owner=impl_;
    sets_=std::make_unique<QuerySetService>(owner->source,
        [owner](const std::string& id){return owner->pin_query(id,owner);},
        [owner](const std::string& id){return owner->allocate_resource(id,owner);});
    collections_=std::make_unique<CollectionService>(owner->source,
        [owner](const std::string& id){return owner->pin_index(id,owner);},
        [owner](const std::string& id){return owner->allocate_resource(id,owner);}, *sets_,
        [owner](const std::string& id){return owner->pin_query(id,owner);},
        std::move(state_store));
}
FunctionIndexService::~FunctionIndexService() = default;
bool FunctionIndexService::supported() const { return impl_->supported(); }
bool FunctionIndexService::collections_configured() const { return collections_->configured(); }

void FunctionIndexService::register_tables(xsql::Database& db) {
    auto service = impl_;
    auto indexes = xsql::cached_table<StatusRow>("function_indexes").no_shared_cache()
        .estimate_rows([] { return std::size_t(64); })
        .cache_builder([service](std::vector<StatusRow>& rows) { guarded([&] { rows = service->statuses(false); }); })
        .column_text("index_id", [](const StatusRow& r) { return r.id; })
        .column_text("state", [service](const StatusRow& r) { service->touch(r.id); return r.state; })
        .column_int64("rows_scanned", [](const StatusRow& r) { return r.scanned; })
        .column_text("count_kind", [](const StatusRow& r) { return r.state == "ready" ? "exact" : "unknown"; })
        .column("row_count", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const StatusRow& r) {
            if (r.state == "ready") ctx.result_int64(r.count); else ctx.result_null();
        })
        .column_text("error", [](const StatusRow& r) { return r.error; })
        .column_text("source_context", [](const StatusRow& r) { return r.source_context; })
        .column_text_rw("action", [](const StatusRow&) { return std::string{}; },
            [service](StatusRow& r, const char* action) { return guarded([&] { service->action(r.id, false, action ? action : ""); }); })
        .column_int64("expires_unix_ms", [](const StatusRow& r) { return r.expires; })
        .column_text("fact_coverage", [](const StatusRow& r) { return r.fact_coverage; })
        .rowid([](const StatusRow& r) { return r.rowid; })
        .row_lookup([service](StatusRow& r, std::int64_t rowid) { return service->lookup(r, rowid, false); })
        .insertable([service](int argc, xsql::FunctionArg* argv) { return guarded([&] {
            for(int i=1;i<argc;++i)if(i!=7&&!argv[i].is_null())throw std::runtime_error("invalid_argument: function_indexes output columns are read-only");
            if (argument(argc, argv, 7) != "build") throw std::runtime_error("function_index: INSERT requires action=build");
            service->submit(argument(argc, argv, 0), "", "", "", "", "name", "sensitive");
        }); }).build();
    if (!db.register_and_create_cached_table(indexes)) throw std::runtime_error("function_index: registration failed");

    auto queries = xsql::cached_table<StatusRow>("function_queries").no_shared_cache()
        .estimate_rows([] { return std::size_t(64); })
        .cache_builder([service](std::vector<StatusRow>& rows) { guarded([&] { rows = service->statuses(true); }); })
        .column_text("query_id", [](const StatusRow& r) { return r.id; })
        .column_text("index_id", [](const StatusRow& r) { return r.index_id; })
        .column_text("sort", [](const StatusRow& r) { return r.sort; })
        .column_text("direction", [](const StatusRow& r) { return r.direction; })
        .column_text("literal", [](const StatusRow& r) { return r.literal; })
        .column_text("filter_fields", [](const StatusRow& r) { return r.filter_fields; })
        .column_text("case_mode", [](const StatusRow& r) { return r.case_mode; })
        .column_text("state", [service](const StatusRow& r) { service->touch(r.id); return r.state; })
        .column_int64("rows_scanned", [](const StatusRow& r) { return r.scanned; })
        .column_text("count_kind", [](const StatusRow& r) { return r.state == "ready" ? "exact" : "unknown"; })
        .column("row_count", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const StatusRow& r) {
            if (r.state == "ready") ctx.result_int64(r.count); else ctx.result_null();
        })
        .column_text("error", [](const StatusRow& r) { return r.error; })
        .column_text("source_context", [](const StatusRow& r) { return r.source_context; })
        .column_text_rw("action", [](const StatusRow&) { return std::string{}; },
            [service](StatusRow& r, const char* action) { return guarded([&] { service->action(r.id, true, action ? action : ""); }); })
        .column_int64("expires_unix_ms", [](const StatusRow& r) { return r.expires; })
        .column("spec_json", xsql::ColumnType::Text, [](xsql::FunctionContext& ctx, const StatusRow& r) {
            if (r.spec_json.empty()) ctx.result_null(); else ctx.result_text(r.spec_json);
        })
        .column("spec_hash", xsql::ColumnType::Text, [](xsql::FunctionContext& ctx, const StatusRow& r) {
            if (r.spec_hash.empty()) ctx.result_null(); else ctx.result_text(r.spec_hash);
        })
        .column_text("fact_coverage", [](const StatusRow& r) { return r.fact_coverage; })
        .rowid([](const StatusRow& r) { return r.rowid; })
        .row_lookup([service](StatusRow& r, std::int64_t rowid) { return service->lookup(r, rowid, true); })
        .insertable([service](int argc, xsql::FunctionArg* argv) { return guarded([&] {
            for(int i=7;i<argc;++i)if(i!=13&&i!=15&&!argv[i].is_null())throw std::runtime_error("invalid_argument: function_queries output columns are read-only");
            if (argument(argc, argv, 13) != "prepare") throw std::runtime_error("function_index: INSERT requires action=prepare");
            const auto index = argument(argc, argv, 1);
            if (index.empty()) throw std::runtime_error("function_index: query requires index_id");
            const bool v2 = argc > 15 && !argv[15].is_null();
            if (v2) for (int i = 2; i <= 6; ++i) if (!argv[i].is_null())
                throw std::runtime_error("invalid_argument: v2 and legacy input columns are mutually exclusive");
            service->submit(argument(argc, argv, 0), index, argument(argc, argv, 2), argument(argc, argv, 3),
                argument(argc, argv, 4), argument(argc, argv, 5, v2 ? "" : "name"), argument(argc, argv, 6, v2 ? "" : "sensitive"),
                v2 ? std::optional<std::string>(argument(argc, argv, 15)) : std::nullopt);
        }); }).build();
    if (!db.register_and_create_cached_table(queries)) throw std::runtime_error("function_index: registration failed");

    auto rows = xsql::generator_table<WindowRow>("function_query_rows")
        .estimate_rows([] { return std::size_t(128); })
        .full_scan_error("function_query_rows requires _query_id, _start_rank and _limit")
        .column_int64("rank", [](const WindowRow& r) { return r.rank; })
        .column_int64("addr", [](const WindowRow& r) { return r.function.address; })
        .column_text("address_key", [](const WindowRow& r) { return r.key; })
        .column_text("name", [](const WindowRow& r) { return r.function.name; })
        .column_int64("size", [](const WindowRow& r) { return r.function.size; })
        .column_int64("end_addr", [](const WindowRow& r) { return r.function.end_ea; })
        .column_int64("flags", [](const WindowRow& r) { return r.function.flags; })
        .column_text("namespace", [](const WindowRow& r) { return r.function.namespace_name; })
        .column_text("prototype", [](const WindowRow& r) { return r.function.signature; })
        .column("no_return", xsql::ColumnType::Integer, [](xsql::FunctionContext& ctx, const WindowRow& r) {
            if (r.function.no_return) ctx.result_int(*r.function.no_return); else ctx.result_null();
        })
        .column("signature_source", xsql::ColumnType::Text, [](xsql::FunctionContext& ctx, const WindowRow& r) {
            if (r.function.signature_source) ctx.result_text(*r.function.signature_source); else ctx.result_null();
        })
        .column("display_fields", xsql::ColumnType::Text, [](xsql::FunctionContext& ctx, const WindowRow& r) {
            if (r.display_fields) ctx.result_text(*r.display_fields); else ctx.result_null();
        })
        .column("segment_name", xsql::ColumnType::Text, [](xsql::FunctionContext& ctx, const WindowRow& r) {
            if (r.segment_name) ctx.result_text(*r.segment_name); else ctx.result_null();
        })
        .hidden_column_text("_query_id").hidden_column_int64("_start_rank").hidden_column_int64("_limit")
        .constraint_filter_projection({xsql::required_eq("_query_id", "query handle required"),
                            xsql::required_eq("_start_rank", "start rank required"), xsql::required_eq("_limit", "window limit required")},
            [service](const std::vector<xsql::GeneratorConstraintArg>& args, std::uint64_t columns) -> std::unique_ptr<xsql::Generator<WindowRow>> {
                std::unique_ptr<xsql::Generator<WindowRow>> result;
                guarded([&] {
                    std::string id; std::int64_t start = -1, limit = 0;
                    for (const auto& arg : args) {
                        if (arg.column_index == 13 && !arg.value.is_null()) id = arg.value.as_text();
                        else if (arg.column_index == 14 && xsql::exact_int64(arg.value)) start = *xsql::exact_int64(arg.value);
                        else if (arg.column_index == 15 && xsql::exact_int64(arg.value)) limit = *xsql::exact_int64(arg.value);
                    }
                    result = std::make_unique<WindowGenerator>(service->window(id, start, limit, {}, columns));
                }); return result;
            }).order_by_consumed("rank").build();
    if (!db.register_and_create_generator_table(rows)) throw std::runtime_error("function_index: registration failed");

    auto locations = xsql::generator_table<WindowRow>("function_query_locations")
        .estimate_rows([] { return std::size_t(1); })
        .full_scan_error("function_query_locations requires _query_id and _address_key")
        .column_int64("rank", [](const WindowRow& r) { return r.rank; })
        .hidden_column_text("_query_id").hidden_column_text("_address_key")
        .constraint_filter({xsql::required_eq("_query_id", "query handle required"), xsql::required_eq("_address_key", "address key required")},
            [service](const std::vector<xsql::GeneratorConstraintArg>& args) -> std::unique_ptr<xsql::Generator<WindowRow>> {
                std::unique_ptr<xsql::Generator<WindowRow>> result;
                guarded([&] {
                    std::string id, key;
                    for (const auto& arg : args) {
                        if (arg.column_index == 1 && !arg.value.is_null()) id = arg.value.as_text();
                        if (arg.column_index == 2 && !arg.value.is_null()) key = arg.value.as_text();
                    }
                    result = std::make_unique<WindowGenerator>(service->window(id, 0, 1, key, 0));
                }); return result;
            }).build();
    if (!db.register_and_create_generator_table(locations)) throw std::runtime_error("function_index: registration failed");
    sets_->register_tables(db);
    collections_->register_tables(db);
}
}
