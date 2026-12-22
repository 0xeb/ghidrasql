// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#include "internal/collections.hpp"
#include "internal/function_entry_scope.hpp"
#include "internal/bucket_metadata.hpp"
#include "internal/collection_metadata.hpp"
#include "internal/collection_projection.hpp"
#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdlib>
#include <deque>
#include <filesystem>
#include <iomanip>
#include <map>
#include <mutex>
#include <random>
#include <set>
#include <sqlite3.h>
#include <sstream>
#include <thread>
#include <xsql/database.hpp>
#include <xsql/json.hpp>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <aclapi.h>
#include <sddl.h>
#include <windows.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif
namespace ghidrasql {
namespace {
using Json = xsql::json;
namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;
constexpr std::int64_t MiB = 1024 * 1024;
std::int64_t milliseconds() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             Clock::now().time_since_epoch())
      .count();
}
[[noreturn]] void fail(const std::string &code, const std::string &message) {
  throw std::runtime_error(code + ": " + message);
}
std::string str(const Json &v) {
  if (!v.is_string())
    fail("invalid_argument", "text required");
  return v.get<std::string>();
}
std::int64_t number(const Json &v) {
  auto s = str(v);
  std::int64_t n = -1;
  auto r = std::from_chars(s.data(), s.data() + s.size(), n);
  if (r.ec != std::errc{} || r.ptr != s.data() + s.size() || n < 0 ||
      std::to_string(n) != s)
    fail("invalid_argument", "canonical nonnegative decimal required");
  return n;
}
std::string id(const Json &v) {
  auto s = str(v);
  if (s.empty() || s.size() > 128 ||
      !std::all_of(s.begin(), s.end(), [](unsigned char c) {
        return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
               c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.' ||
               c == ':';
      }))
    fail("invalid_argument", "identifier requires1..128 ASCII key bytes");
  return s;
}
void shape(const Json &j, std::initializer_list<const char *> fields) {
  if (!j.is_object() || j.size() != fields.size())
    fail("invalid_argument", "object fields");
  for (auto f : fields)
    if (!j.contains(f))
      fail("invalid_argument", std::string("missing ") + f);
}
Json parse(const std::string &input, std::size_t bytes = 65536) {
  if (input.size() > bytes)
    fail("invalid_argument", "JSON byte limit");
  std::vector<std::set<std::string>> keys;
  std::size_t nodes = 0;
  return Json::parse(input, [&](int depth, Json::parse_event_t e, Json &v) {
    if (depth > 16 || ((e == Json::parse_event_t::object_start ||
                        e == Json::parse_event_t::array_start ||
                        e == Json::parse_event_t::value) &&
                       ++nodes > 4096))
      fail("invalid_argument", "JSON structure limit");
    if (e == Json::parse_event_t::object_start)
      keys.emplace_back();
    if (e == Json::parse_event_t::key &&
        !keys.back().insert(v.get<std::string>()).second)
      fail("invalid_argument", "duplicate JSON key");
    if (e == Json::parse_event_t::object_end)
      keys.pop_back();
    return true;
  });
}
void metadata(const Json &j, int depth = 0) {
  if (depth == 0 && (!j.is_object() || j.dump().size() > 4096))
    fail("invalid_argument", "metadata object exceeds4096 bytes");
  if (depth > 8 || j.is_binary() || j.is_discarded() ||
      (j.is_number_float() && !std::isfinite(j.get<double>())))
    fail("invalid_argument", "metadata structure");
  if (j.is_structured())
    for (const auto &v : j)
      metadata(v, depth + 1);
}
std::string unique() {
  std::random_device rd;
  std::ostringstream s;
  for (int i = 0; i < 4; ++i)
    s << std::hex << std::setw(8) << std::setfill('0') << rd();
  return s.str();
}
std::string context(const SourceFreshnessToken &t) {
  return Json{{"binding_id", t.binding_id},
              {"modification_number", std::to_string(static_cast<std::uint64_t>(
                                          t.modification_number))}}
      .dump();
}
std::string path_text(const fs::path &p) {
  auto u = p.u8string();
  return {reinterpret_cast<const char *>(u.data()), u.size()};
}
std::int64_t owned_file_bytes(const fs::path &p) {
  std::error_code e;
  auto n = fs::file_size(p, e);
  return e ? 0 : static_cast<std::int64_t>(n);
}
std::int64_t durable_limit(const StateStore *state = nullptr) {
  if (state)
    return state->effective_max_bytes("GHIDRASQL_STATE_MAX_BYTES");
  if (const char *value = std::getenv("GHIDRASQL_STATE_MAX_BYTES");
      value && *value) {
    auto n = number(Json(value));
    if (n < 65536 || n > 64LL * 1024 * MiB)
      fail("invalid_argument", "state store quota65536..64GiB");
    return n;
  }
  return 64LL * 1024 * MiB;
}
struct EntityKeyProfile {
  std::string_view entity_profile;
  std::string_view key_profile;
};
constexpr EntityKeyProfile kSupportedEntityProfiles[] = {
    {"functions.facts.v2", "source_default_entry.v1"},
};
bool is_supported_entity_profile(std::string_view entity,
                                 std::string_view key) noexcept {
  for (const auto &p : kSupportedEntityProfiles)
    if (p.entity_profile == entity && p.key_profile == key)
      return true;
  return false;
}
struct Db {
  sqlite3 *db = nullptr;
  std::exception_ptr *progress_error = nullptr;
  explicit Db(const fs::path &p, bool readonly = false,
              const StateStore *state = nullptr) {
    const auto limit = durable_limit(state);
    if (!readonly && p.filename() == "state.sqlite" &&
        owned_file_bytes(p) > limit)
      fail("resource_exhausted",
           "existing state store exceeds configured quota");
    auto s = path_text(p);
    auto rc = sqlite3_open_v2(
        s.c_str(), &db,
        (readonly ? SQLITE_OPEN_READONLY
                  : SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE) |
            SQLITE_OPEN_FULLMUTEX,
        nullptr);
    if (rc != SQLITE_OK) {
      std::string e = db ? sqlite3_errmsg(db) : "open";
      if (db)
        sqlite3_close(db);
      db = nullptr;
      fail("collection_store", e);
    }
    sqlite3_busy_timeout(db, 250);
    try {
      exec("PRAGMA cache_size=-128;PRAGMA mmap_size=0;PRAGMA "
           "temp_store=MEMORY;PRAGMA threads=0;PRAGMA "
           "trusted_schema=OFF;PRAGMA foreign_keys=ON");
      if (!readonly && p.filename() == "state.sqlite")
        exec("PRAGMA max_page_count=" + std::to_string(limit / 4096));
    } catch (...) {
      sqlite3_close(db);
      db = nullptr;
      throw;
    }
  }
  ~Db() {
    if (db)
      sqlite3_close(db);
  }
  void exec(const std::string &sql) {
    int rc = sqlite3_exec(db, sql.c_str(), nullptr, nullptr, nullptr);
    if (rc != SQLITE_OK && progress_error && *progress_error)
      std::rethrow_exception(*progress_error);
    if (rc != SQLITE_OK)
      fail(rc == SQLITE_FULL                          ? "resource_exhausted"
           : rc == SQLITE_BUSY || rc == SQLITE_LOCKED ? "conflict"
                                                      : "collection_store",
           sqlite3_errmsg(db));
  }
};
struct Statement {
  Db &db;
  sqlite3_stmt *s = nullptr;
  Statement(Db &d, const std::string &sql) : db(d) {
    if (sqlite3_prepare_v2(db.db, sql.c_str(), -1, &s, nullptr) != SQLITE_OK)
      fail("collection_store", sqlite3_errmsg(db.db));
  }
  ~Statement() { sqlite3_finalize(s); }
  void text(int n, const std::string &v) {
    if (sqlite3_bind_text64(s, n, v.data(), v.size(), SQLITE_TRANSIENT,
                            SQLITE_UTF8) != SQLITE_OK)
      fail("resource_exhausted", "bind");
  }
  void integer(int n, std::int64_t v) {
    if (sqlite3_bind_int64(s, n, v) != SQLITE_OK)
      fail("resource_exhausted", "bind");
  }
  bool next() {
    int rc = sqlite3_step(s);
    if (rc == SQLITE_ROW)
      return true;
    if (rc == SQLITE_DONE)
      return false;
    if (db.progress_error && *db.progress_error)
      std::rethrow_exception(*db.progress_error);
    fail(rc == SQLITE_FULL                          ? "resource_exhausted"
         : rc == SQLITE_BUSY || rc == SQLITE_LOCKED ? "conflict"
                                                    : "collection_store",
         sqlite3_errmsg(db.db));
  }
  std::string text(int c) {
    auto p = sqlite3_column_text(s, c);
    return p ? std::string(reinterpret_cast<const char *>(p),
                           sqlite3_column_bytes(s, c))
             : std::string{};
  }
  std::int64_t integer(int c) { return sqlite3_column_int64(s, c); }
  void reset() {
    sqlite3_reset(s);
    sqlite3_clear_bindings(s);
  }
};
struct Transaction {
  Db &db;
  bool committed = false;
  Transaction(Db &d) : db(d) { db.exec("BEGIN IMMEDIATE"); }
  ~Transaction() {
    if (!committed) {
      sqlite3_progress_handler(db.db, 0, nullptr, nullptr);
      sqlite3_exec(db.db, "ROLLBACK", nullptr, nullptr, nullptr);
    }
  }
  void commit() {
    db.exec("COMMIT");
    committed = true;
  }
};
struct Row {
  std::int64_t rowid = 0;
  std::vector<Json> values;
};
struct Budget {
  std::int64_t timeout = 0, steps = 0, memory = 0, growth = 0, scratch = 0,
               deadline = 0, work = 0;
  static Budget decode(const Json &j) {
    shape(j, {"version", "timeout_ms", "max_work_steps", "max_memory_bytes",
              "max_durable_growth_bytes", "max_scratch_bytes"});
    if (str(j["version"]) != "collection_budget.v1")
      fail("invalid_argument", "budget version");
    Budget b;
    b.timeout = number(j["timeout_ms"]);
    b.steps = number(j["max_work_steps"]);
    b.memory = number(j["max_memory_bytes"]);
    b.growth = number(j["max_durable_growth_bytes"]);
    b.scratch = number(j["max_scratch_bytes"]);
    if (b.timeout < 1 || b.timeout > 3600000 || b.steps < 1000 ||
        b.steps > 1000000000000LL || b.memory < 16 * MiB ||
        b.memory > 256 * MiB || b.growth < 4096 ||
        b.growth > 64LL * 1024 * MiB || b.scratch < 65536 ||
        b.scratch > 128LL * 1024 * MiB)
      fail("invalid_argument", "budget outside supported limits");
    return b;
  }
};
struct Job {
  std::int64_t rowid = 0, expected = 0, expires = 0;
  std::string job, partition, key, request, budget, op,
      state = "queued", phase = "queued", error, result, resolution, committed;
  Json spec;
  std::string index_id, source_context;
  Budget limits;
  std::shared_ptr<const QuerySnapshot> index;
  QuerySetService::Enumerate enumerate;
  std::shared_ptr<const BucketMetadataPlan> plan;
  bool commit_attempted = false, commit_proven = false;
  std::atomic<bool> cancel{false}, released{false};
  std::atomic<std::int64_t> scanned{0}, staged{0}, changed{0},
      changed_metadata{0};
};
struct Anchor {
  std::int64_t version;
  std::string resolution, index_id, coverage;
  SourceFreshnessToken token;
  AuthorityLease authority;
};
const std::vector<std::string> schemas = {
    "partition_id TEXT,workspace_id TEXT,namespace_version TEXT,entity_profile "
    "TEXT,key_profile TEXT,lineage_json TEXT,root_bucket_id TEXT,bucket_count "
    "INTEGER,intent_count INTEGER,unresolved_count INTEGER,resolution_state "
    "TEXT,resolution_id TEXT,index_id TEXT,source_context TEXT,error "
    "TEXT,_partition_id TEXT HIDDEN",
    "bucket_id TEXT,group_key TEXT,order_key TEXT,metadata_json TEXT,is_root "
    "INTEGER,state TEXT,intent_count INTEGER,namespace_version "
    "TEXT,next_cursor_json TEXT,_partition_id TEXT HIDDEN,_expected_version "
    "TEXT HIDDEN,_cursor_json TEXT HIDDEN,_limit INTEGER HIDDEN,_bucket_id "
    "TEXT HIDDEN,_group_key TEXT HIDDEN",
    "intent_id TEXT,bucket_id TEXT,locator_json TEXT,resolution_state "
    "TEXT,address_key TEXT,namespace_version TEXT,next_intent_id "
    "TEXT,_partition_id TEXT HIDDEN,_expected_version TEXT "
    "HIDDEN,_after_intent_id TEXT HIDDEN,_limit INTEGER HIDDEN,_bucket_id TEXT "
    "HIDDEN,_resolution_state TEXT HIDDEN",
    "job_id TEXT,partition_id TEXT,idempotency_key TEXT,expected_version "
    "TEXT,request_json TEXT,budget_json TEXT,action TEXT,state TEXT,phase "
    "TEXT,scanned_count INTEGER,staged_count INTEGER,changed_assignment_count "
    "INTEGER,changed_metadata_count INTEGER,total_kind TEXT,total_count "
    "INTEGER,committed_version TEXT,result_set_id TEXT,resolution_id "
    "TEXT,index_id TEXT,source_context TEXT,error_code TEXT,error "
    "TEXT,expires_unix_ms INTEGER,_job_id TEXT HIDDEN,_partition_id TEXT "
    "HIDDEN,_idempotency_key TEXT HIDDEN"};
const int visible[] = {15, 9, 7, 23};
const int columns[] = {16, 15, 13, 26};
} // namespace
struct CollectionService::Impl {
  std::shared_ptr<Source> source;
  AcquireIndex acquire;
  Allocate allocate;
  QuerySetService &sets;
  std::shared_ptr<StateStore> state_store;
  fs::path directory, store;
  std::string workspace;
  std::mutex mutex;
  std::condition_variable changed;
  bool stopping = false;
  std::thread worker;
  std::map<std::string, std::shared_ptr<Job>> jobs;
  std::deque<std::shared_ptr<Job>> queue;
  std::map<std::string, Anchor> anchors;
  BucketMetadataService *staged_metadata = nullptr;
  std::atomic<bool> publication_latched{false};
  std::int64_t ttl = 1800000;
  Impl(std::shared_ptr<Source> s, AcquireIndex a, Allocate p,
       QuerySetService &q, std::shared_ptr<StateStore> st)
      : source(std::move(s)), acquire(std::move(a)), allocate(std::move(p)),
        sets(q), state_store(std::move(st)) {
    if (!state_store)
      return;
    directory = state_store->directory();
    store = state_store->db_path();
    workspace = state_store->store_id();
    state_store->ensure_subsystem("collections", 1, [](StateDb &db) {
      db.exec(
          "CREATE TABLE IF NOT EXISTS namespaces(id TEXT PRIMARY KEY,version "
          "INTEGER NOT NULL,entity TEXT NOT NULL,key_profile TEXT NOT "
          "NULL,lineage TEXT NOT NULL,root TEXT NOT NULL,context TEXT NOT "
          "NULL,bucket_count INTEGER NOT NULL DEFAULT 1,intent_count INTEGER "
          "NOT NULL DEFAULT 0);"
          "CREATE TABLE IF NOT EXISTS buckets(partition_id TEXT NOT NULL,id "
          "TEXT NOT NULL,group_key TEXT NOT NULL,order_key TEXT NOT "
          "NULL,metadata TEXT NOT NULL,state TEXT NOT NULL DEFAULT "
          "'live',intent_count INTEGER NOT NULL DEFAULT 0,PRIMARY "
          "KEY(partition_id,id));"
          "CREATE INDEX IF NOT EXISTS bucket_groups ON "
          "buckets(partition_id,group_key,state,order_key,id);"
          "CREATE TABLE IF NOT EXISTS intents(partition_id TEXT NOT NULL,id "
          "TEXT NOT NULL,address_key TEXT NOT NULL,bucket TEXT NOT NULL,PRIMARY "
          "KEY(partition_id,id),UNIQUE(partition_id,address_key));"
          "CREATE INDEX IF NOT EXISTS intent_buckets ON "
          "intents(partition_id,bucket,id);"
          "CREATE TABLE IF NOT EXISTS outcomes(job TEXT PRIMARY "
          "KEY,partition_id TEXT NOT NULL,idempotency TEXT NOT NULL,expected "
          "INTEGER NOT NULL,request TEXT NOT NULL,budget TEXT NOT NULL,state "
          "TEXT NOT NULL,phase TEXT NOT NULL,scanned INTEGER NOT NULL DEFAULT "
          "0,staged INTEGER NOT NULL DEFAULT 0,changed INTEGER NOT NULL "
          "DEFAULT 0,metadata_changed INTEGER NOT NULL DEFAULT 0,committed "
          "TEXT,error TEXT NOT NULL DEFAULT '',UNIQUE(partition_id,"
          "idempotency));");
      collection_metadata_schema(db.handle());
      db.exec("CREATE TABLE IF NOT EXISTS publication_uncertainty(job TEXT "
              "PRIMARY KEY)");
      // BEGIN IMMEDIATE in ensure_subsystem forces supported SQLite journal
      // recovery before inspecting the original atomic outcome. A pending v2
      // row without its committed receipt proves no durable publish occurred.
      db.exec("UPDATE outcomes SET state='error',phase='recovered',"
              "error='interrupted: service ended before durable completion' "
              "WHERE state IN ('queued','staging','resolving','committing') "
              "AND json_extract(request,'$.version')<>'collection_request.v2';"
              "UPDATE outcomes SET state='error',phase='recovered',"
              "error='interrupted: SQLite writer recovery proved no durable "
              "completion' "
              "WHERE state IN "
              "('queued','staging','committing','publication_unknown') "
              "AND committed IS NULL AND "
              "json_extract(request,'$.version')='collection_request.v2';"
              "DELETE FROM publication_uncertainty");
    });
    if (const char *v = std::getenv("GHIDRASQL_FUNCTION_INDEX_TTL_SECONDS");
        v && *v) {
      auto seconds = number(Json(v));
      if (seconds < 1 || seconds > 86400)
        fail("invalid_argument", "collection TTL");
      ttl = seconds * 1000;
    }
    worker = std::thread([this] { run(); });
  }
  void shutdown() {
    {
      std::lock_guard lock(mutex);
      stopping = true;
      for (auto &[k, j] : jobs)
        j->cancel = true;
    }
    changed.notify_all();
    if (worker.joinable())
      worker.join();
  }
  ~Impl() { shutdown(); }
  void configured() {
    if (store.empty())
      fail("not_supported", "external collection store not configured");
  }
  SourceFreshnessToken token() {
    SourceFreshnessToken t;
    if (!source->read_freshness_token(t) || t.program_id.empty() ||
        t.program_id == "0")
      fail("unavailable", "collection source freshness");
    return t;
  }
  void fresh(const QuerySnapshot &q) {
    q.authority.check();
    if (token() != q.token)
      fail("source_context_changed", "collection resolution stale");
    q.authority.check();
  }
  std::optional<Anchor> anchor(const std::string &partition,
                               std::int64_t version) {
    std::optional<Anchor> a;
    {
      std::lock_guard lock(mutex);
      auto i = anchors.find(partition);
      if (i != anchors.end())
        a = i->second;
    }
    if (!a || a->version != version)
      return {};
    try {
      a->authority.check();
      if (token() != a->token)
        fail("source_context_changed", "collection anchor stale");
      a->authority.check();
    } catch (...) {
      std::lock_guard lock(mutex);
      anchors.erase(partition);
      return {};
    }
    return a;
  }
  struct Namespace {
    std::string id, entity, profile, lineage, root, context;
    std::int64_t version = 0, buckets = 0, intents = 0;
  };
  Namespace ns(Db &db, const std::string &partition) {
    Statement s(db, "SELECT "
                    "id,version,entity,key_profile,lineage,root,context,bucket_"
                    "count,intent_count FROM namespaces WHERE id=?1");
    s.text(1, partition);
    if (!s.next())
      fail("not_found", "collection partition");
    return {s.text(0), s.text(2),    s.text(3),    s.text(4),   s.text(5),
            s.text(6), s.integer(1), s.integer(7), s.integer(8)};
  }
  void version(const Namespace &n, std::int64_t expected) {
    if (n.version != expected)
      fail("conflict", "namespace version changed");
  }
  void validate_request(const std::shared_ptr<Job> &j) {
    auto &s = j->spec;
    j->op = str(s.at("op"));
    if (j->op == "apply_bucket_metadata_plan") {
      shape(s, {"version", "op", "plan_id", "expected_plan_sha256",
                "assignment", "resolution_guard"});
      if (str(s["version"]) != "collection_request.v2")
        fail("invalid_argument", "apply version");
      id(s["plan_id"]);
      auto hash = str(s["expected_plan_sha256"]);
      if (hash.size() != 64 ||
          !std::all_of(hash.begin(), hash.end(), [](char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
          }))
        fail("invalid_argument", "plan hash requires64 lowercase hex bytes");
      auto &a = s["assignment"], &g = s["resolution_guard"];
      if (!a.is_null()) {
        shape(a, {"resolution_id", "index_id", "source_context", "set_id",
                  "destination_bucket_id"});
        id(a["resolution_id"]);
        id(a["index_id"]);
        str(a["source_context"]);
        id(a["set_id"]);
        id(a["destination_bucket_id"]);
        if (!g.is_null())
          fail("invalid_argument",
               "assignment and separate resolution guard are exclusive");
      }
      if (!g.is_null()) {
        shape(g, {"resolution_id", "index_id", "source_context"});
        id(g["resolution_id"]);
        id(g["index_id"]);
        str(g["source_context"]);
      }
      return;
    }
    if (str(s.at("version")) != "collection_request.v1")
      fail("invalid_argument", "request version");
    if (j->op == "create_partition") {
      shape(s,
            {"version", "op", "lineage_json", "entity_profile", "key_profile",
             "root_bucket_id", "root_metadata", "root_group_key",
             "root_order_key", "index_id", "source_context"});
      metadata(s["lineage_json"]);
      metadata(s["root_metadata"]);
      id(s["root_bucket_id"]);
      id(s["root_group_key"]);
      id(s["root_order_key"]);
      if (!is_supported_entity_profile(str(s["entity_profile"]),
                                       str(s["key_profile"])) ||
          j->expected != 0)
        fail("not_supported",
             "collection entity/key profile or create version");
    } else if (j->op == "mutate") {
      shape(s, {"version", "op", "metadata", "assignment"});
      auto &m = s["metadata"];
      if (!m.is_array() || m.size() > 256)
        fail("invalid_argument", "metadata patch limit");
      std::set<std::string> seen;
      for (auto &p : m) {
        auto op = str(p.at("op"));
        if (op == "retire")
          shape(p, {"op", "bucket_id"});
        else if (op == "register" || op == "replace") {
          shape(p, {"op", "bucket_id", "group_key", "order_key", "metadata"});
          id(p["group_key"]);
          id(p["order_key"]);
          metadata(p["metadata"]);
        } else
          fail("invalid_argument", "metadata patch op");
        if (!seen.insert(id(p["bucket_id"])).second)
          fail("invalid_argument", "duplicate bucket patch");
      }
      if (!s["assignment"].is_null()) {
        auto &a = s["assignment"];
        shape(a, {"resolution_id", "index_id", "source_context", "set_id",
                  "destination_bucket_id"});
        id(a["destination_bucket_id"]);
        id(a["set_id"]);
        id(a["resolution_id"]);
      }
    } else if (j->op == "resolve_bucket") {
      shape(s, {"version", "op", "resolution_id", "index_id", "source_context",
                "bucket_id"});
      id(s["bucket_id"]);
      id(s["resolution_id"]);
    } else
      fail("invalid_argument", "collection request op");
  }
  void start(const std::string &job, const std::string &partition,
             const std::string &key, const std::string &expected,
             const std::string &request, const std::string &budget) {
    configured();
    auto j = std::make_shared<Job>();
    j->job = id(Json(job));
    j->partition = id(Json(partition));
    j->key = id(Json(key));
    j->expected = number(Json(expected));
    j->spec = parse(request);
    j->limits = Budget::decode(parse(budget));
    validate_request(j);
    j->request = j->spec.dump();
    j->budget = parse(budget).dump();
    {
      std::lock_guard lock(mutex);
      for (auto &[name, old] : jobs)
        if (old->partition == partition && old->key == key) {
          if (old->expected != j->expected || old->request != j->request ||
              old->budget != j->budget)
            fail("conflict", "idempotency request differs");
          return;
        }
    }
    {
      Db db(store);
      Statement old(db, "SELECT job,expected,request,budget FROM outcomes "
                        "WHERE partition_id=?1 AND idempotency=?2");
      old.text(1, partition);
      old.text(2, key);
      if (old.next()) {
        if (old.integer(1) != j->expected || old.text(2) != j->request ||
            old.text(3) != j->budget)
          fail("conflict", "idempotency request differs");
        return;
      }
    }
    require_writable();
    if (j->op == "apply_bucket_metadata_plan") {
      if (!staged_metadata)
        fail("not_supported", "bucket plans unavailable");
      j->plan = staged_metadata->pin_plan(str(j->spec["plan_id"]), partition,
                                          j->expected,
                                          str(j->spec["expected_plan_sha256"]));
    }
    const Json *input = nullptr;
    if (j->op == "apply_bucket_metadata_plan" &&
        !j->spec["resolution_guard"].is_null())
      input = &j->spec["resolution_guard"];
    else if (j->op == "create_partition" || j->op == "resolve_bucket")
      input = &j->spec;
    else if (!j->spec["assignment"].is_null())
      input = &j->spec["assignment"];
    if (input) {
      j->index = acquire(id(input->at("index_id")));
      if (context(j->index->token) != str(input->at("source_context")))
        fail("source_context_changed", "index guard differs");
      fresh(*j->index);
      j->index_id = j->index->index_id;
      j->source_context = context(j->index->token);
    }
    if (j->op != "create_partition") {
      Db db(store);
      auto n = ns(db, partition);
      version(n, j->expected);
      if (input) {
        auto a = anchor(partition, n.version);
        if (!a || a->resolution != str(input->at("resolution_id")) ||
            a->token != j->index->token ||
            a->coverage != j->index->fact_coverage)
          fail("resolution_required",
               "namespace not fully resolved on this index");
      }
    }
    if ((j->op == "mutate" || j->op == "apply_bucket_metadata_plan") && input &&
        !j->spec["assignment"].is_null())
      j->enumerate = sets.pin_keys(str(input->at("set_id")), j->index);
    std::lock_guard lock(mutex);
    std::size_t active = 0;
    for (auto &[k, v] : jobs)
      if (v->state == "queued" || v->state == "staging" ||
          v->state == "resolving" || v->state == "committing")
        ++active;
    if (active >= 16)
      fail("resource_exhausted", "collection admission quota");
    if (jobs.contains(job))
      fail("conflict", "job ID used");
    while (jobs.size() >= 128) {
      auto old = std::find_if(jobs.begin(), jobs.end(), [](const auto &pair) {
        const auto &s = pair.second->state;
        return s != "queued" && s != "staging" && s != "resolving" &&
               s != "committing" && s != "publication_unknown";
      });
      if (old == jobs.end())
        fail("resource_exhausted", "job status quota");
      jobs.erase(old);
    }

    Db db(store);
    Statement put(
        db, "INSERT INTO "
            "outcomes(job,partition_id,idempotency,expected,request,budget,"
            "state,phase) VALUES(?1,?2,?3,?4,?5,?6,'queued','queued')");
    put.text(1, job);
    put.text(2, partition);
    put.text(3, key);
    put.integer(4, j->expected);
    put.text(5, j->request);
    put.text(6, j->budget);
    put.next();
    j->rowid = sqlite3_last_insert_rowid(db.db);
    j->expires = milliseconds() + ttl;
    jobs[job] = j;
    queue.push_back(j);
    changed.notify_all();
  }
  void require_writable() {
    if (publication_latched)
      fail("recovery_required",
           "workspace publication uncertainty blocks writes");
  }
  void action(std::int64_t rowid, const std::string &command) {
    configured();
    if (command != "cancel" && command != "release")
      fail("invalid_argument", "collection job action");
    std::lock_guard lock(mutex);
    for (auto &[id, j] : jobs)
      if (j->rowid == rowid) {
        if (j->state == "publication_unknown") {
          if (command == "release")
            fail("recovery_required",
                 "publication unknown; preserve original outcome");
          j->cancel = true;
          return; // Intent only: retain uncertainty and write latch.
        }
        if (j->op == "apply_bucket_metadata_plan" && command == "release" &&
            (j->state == "queued" || j->state == "staging" ||
             j->state == "committing"))
          fail("conflict", "observe durable apply completion before release");
        if (j->state == "queued" || j->state == "staging" ||
            j->state == "resolving")
          j->cancel = true;
        if (command == "release")
          j->released = true;
        return;
      }
    // Completed durable outcomes have no running work to cancel or resources to
    // release.
  }

  void check(const std::shared_ptr<Job> &j, std::int64_t steps = 1) {
    if (j->cancel)
      fail("cancelled", "collection job cancelled");
    if (milliseconds() >= j->limits.deadline ||
        (j->limits.work += steps) > j->limits.steps)
      fail("resource_exhausted", "collection deadline/work budget");
  }
  struct Progress {
    Impl *owner;
    std::shared_ptr<Job> job;
    std::exception_ptr error;
  };
  static int progress(void *p) {
    auto &v = *static_cast<Progress *>(p);
    try {
      v.owner->check(v.job, 1000);
      return 0;
    } catch (...) {
      v.error = std::current_exception();
      return 1;
    }
  }
  void attach(Db &db, const fs::path &path) {
    Statement s(db, "ATTACH DATABASE ?1 AS work");
    s.text(1, path_text(path));
    s.next();
    db.exec("PRAGMA work.cache_size=-128;PRAGMA work.mmap_size=0");
  }
  void bucket_live(Db &db, const std::string &p, const std::string &b) {
    Statement s(db,
                "SELECT state FROM buckets WHERE partition_id=?1 AND id=?2");
    s.text(1, p);
    s.text(2, b);
    if (!s.next() || s.text(0) != "live")
      fail("invalid_argument", "destination bucket not live");
  }
  void terminal(Db &db, const std::shared_ptr<Job> &j, const std::string &state,
                const std::string &committed, const std::string &error) {
    Statement s(
        db,
        "UPDATE outcomes SET "
        "state=?2,phase='complete',scanned=?3,staged=?4,changed=?5,metadata_"
        "changed=?6,committed=NULLIF(?7,''),error=?8 WHERE job=?1");
    s.text(1, j->job);
    s.text(2, state);
    s.integer(3, j->scanned);
    s.integer(4, j->staged);
    s.integer(5, j->changed);
    s.integer(6, j->changed_metadata);
    s.text(7, committed);
    s.text(8, error.substr(0, 2048));
    s.next();
  }
  void execute(const std::shared_ptr<Job> &j) {
    j->limits.deadline = milliseconds() + j->limits.timeout;
    const auto baseline = owned_file_bytes(store);
    const auto journal_reserve = 2 * baseline + 65536;
    if (journal_reserve + 131072 > j->limits.scratch)
      fail("resource_exhausted",
           "scratch budget cannot reserve durable rollback journal");
    const auto result_id = "collection-" + unique();
    auto allocation = allocate(result_id);
    Db stage(allocation.file);
    stage.exec("PRAGMA journal_mode=OFF;PRAGMA synchronous=OFF;PRAGMA "
               "max_page_count=" +
               std::to_string((j->limits.scratch - journal_reserve) / 4096));
    stage.exec(
        "CREATE TABLE members(member_rank INTEGER PRIMARY KEY,query_rank "
        "INTEGER NOT NULL,address_key TEXT NOT NULL UNIQUE)");
    Progress state{this, j, {}};
    sqlite3_progress_handler(stage.db, 1000, progress, &state);
    stage.progress_error = &state.error;

    if (j->enumerate) {
      Statement insert(stage, "INSERT INTO members VALUES(?1,0,?2)");
      stage.exec("BEGIN");
      j->enumerate(
          [&](const std::string &key) {
            check(j);
            insert.integer(1, j->staged);
            insert.text(2, key);
            insert.next();
            insert.reset();
            ++j->staged;
          },
          [&] { check(j); },
          [&](std::int64_t scanned) { j->scanned = scanned; });
      stage.exec("COMMIT");
    }
    check(j);
    if (j->index)
      fresh(*j->index);
    Db db(store, false, state_store.get());
    sqlite3_progress_handler(db.db, 1000, progress, &state);
    db.progress_error = &state.error;
    db.exec("PRAGMA max_page_count=" +
            std::to_string(
                std::min(durable_limit(state_store.get()),
                         baseline + j->limits.growth) /
                4096));
    if (j->enumerate)
      attach(db, allocation.file);
    if (j->plan) {
      Statement attach_plan(db, "ATTACH DATABASE ?1 AS metadata_plan");
      attach_plan.text(1, path_text(j->plan->allocation.file));
      attach_plan.next();
      db.exec("PRAGMA metadata_plan.cache_size=-128;PRAGMA "
              "metadata_plan.mmap_size=0");
    }
    Transaction tx(db);
    require_writable();
    if (2 * owned_file_bytes(store) + 65536 +
            owned_file_bytes(allocation.file) >
        j->limits.scratch)
      fail("resource_exhausted", "scratch rollback reservation changed");
    std::optional<Namespace> n;
    if (j->op != "create_partition") {
      n = ns(db, j->partition);
      version(*n, j->expected);
    }
    if (j->index && j->op != "create_partition") {
      auto a = anchor(j->partition, j->expected);
      if (!a || a->token != j->index->token ||
          a->coverage != j->index->fact_coverage)
        fail("resolution_required", "namespace resolution lost");
    }
    if (j->op == "create_partition") {
      {
        std::lock_guard lock(mutex);
        if (anchors.size() >= 64 && !anchors.contains(j->partition))
          fail("resource_exhausted", "live collection authority quota64");
      }

      Statement existing(db, "SELECT 1 FROM namespaces WHERE id=?1");
      existing.text(1, j->partition);
      if (existing.next())
        fail("conflict", "partition exists");
      Statement s(db, "INSERT INTO "
                      "namespaces(id,version,entity,key_profile,lineage,root,"
                      "context) VALUES(?1,1,?2,?3,?4,?5,?6)");
      s.text(1, j->partition);
      s.text(2, str(j->spec["entity_profile"]));
      s.text(3, str(j->spec["key_profile"]));
      s.text(4, j->spec["lineage_json"].dump());
      s.text(5, str(j->spec["root_bucket_id"]));
      s.text(6, context(j->index->token));
      s.next();
      Statement b(
          db,
          "INSERT INTO buckets(partition_id,id,group_key,order_key,metadata) "
          "VALUES(?1,?2,?3,?4,?5)");
      b.text(1, j->partition);
      b.text(2, str(j->spec["root_bucket_id"]));
      b.text(3, str(j->spec["root_group_key"]));
      b.text(4, str(j->spec["root_order_key"]));
      b.text(5, j->spec["root_metadata"].dump());
      b.next();
      ++j->changed_metadata;
      j->committed = "1";
    } else if (j->op == "mutate" || j->op == "apply_bucket_metadata_plan") {
      if (j->plan) {
        collection_plan_publish(db.db, *j->plan, [&] { check(j); });
        j->changed_metadata = j->plan->changed;
      }
      const Json empty_metadata = Json::array();
      const Json &patches = j->plan ? empty_metadata : j->spec["metadata"];
      for (const auto &p : patches) {
        auto op = str(p["op"]), bucket = str(p["bucket_id"]);
        if (op == "retire")
          continue;
        if (op == "register") {
          Statement existing(db,
                             "SELECT group_key,order_key,metadata,state FROM "
                             "buckets WHERE partition_id=?1 AND id=?2");
          existing.text(1, j->partition);
          existing.text(2, bucket);
          if (existing.next()) {
            if (existing.text(0) == str(p["group_key"]) &&
                existing.text(1) == str(p["order_key"]) &&
                existing.text(2) == p["metadata"].dump() &&
                existing.text(3) == "live")
              continue;
            fail("conflict", "bucket UUID already registered/retired");
          }
          Statement s(db, "INSERT INTO "
                          "buckets(partition_id,id,group_key,order_key,"
                          "metadata) VALUES(?1,?2,?3,?4,?5)");
          s.text(1, j->partition);
          s.text(2, bucket);
          s.text(3, str(p["group_key"]));
          s.text(4, str(p["order_key"]));
          s.text(5, p["metadata"].dump());
          s.next();
          ++j->changed_metadata;
          Statement count(
              db,
              "UPDATE namespaces SET bucket_count=bucket_count+1 WHERE id=?1");
          count.text(1, j->partition);
          count.next();
        } else {
          bucket_live(db, j->partition, bucket);
          Statement s(
              db, "UPDATE buckets SET group_key=?3,order_key=?4,metadata=?5 "
                  "WHERE partition_id=?1 AND id=?2 AND (group_key<>?3 OR "
                  "order_key<>?4 OR metadata<>?5)");
          s.text(1, j->partition);
          s.text(2, bucket);
          s.text(3, str(p["group_key"]));
          s.text(4, str(p["order_key"]));
          s.text(5, p["metadata"].dump());
          s.next();
          j->changed_metadata += sqlite3_changes(db.db);
        }
      }
      if (!j->spec["assignment"].is_null()) {
        const auto dest = str(j->spec["assignment"]["destination_bucket_id"]);
        bucket_live(db, j->partition, dest);
        Statement scan(
            db, "SELECT address_key FROM work.members ORDER BY member_rank"),
            old(db, "SELECT bucket FROM intents WHERE partition_id=?1 AND "
                    "address_key=?2"),
            put(db, "INSERT INTO intents(partition_id,id,address_key,bucket) "
                    "VALUES(?1,?2,?3,?4) ON CONFLICT(partition_id,address_key) "
                    "DO UPDATE SET bucket=excluded.bucket"),
            count(db, "UPDATE buckets SET intent_count=intent_count+?3 WHERE "
                      "partition_id=?1 AND id=?2"),
            total(db, "UPDATE namespaces SET intent_count=intent_count+1 WHERE "
                      "id=?1");
        while (scan.next()) {
          check(j);
          auto key = scan.text(0);
          old.text(1, j->partition);
          old.text(2, key);
          bool exists = old.next();
          auto previous = exists ? old.text(0) : std::string{};
          old.reset();
          if ((exists && previous == dest) || (!exists && dest == n->root))
            continue;
          put.text(1, j->partition);
          put.text(2, "entry-" + key);
          put.text(3, key);
          put.text(4, dest);
          put.next();
          put.reset();
          if (exists) {
            count.text(1, j->partition);
            count.text(2, previous);
            count.integer(3, -1);
            count.next();
            count.reset();
          } else {
            total.text(1, j->partition);
            total.next();
            total.reset();
          }
          count.text(1, j->partition);
          count.text(2, dest);
          count.integer(3, 1);
          count.next();
          count.reset();
          ++j->changed;
          if (j->changed % 4096 == 0)
            fresh(*j->index);
        }
      }
      for (const auto &p : patches)
        if (str(p["op"]) == "retire") {
          auto bucket = str(p["bucket_id"]);
          if (bucket == n->root)
            fail("invalid_argument", "cannot retire root");
          bucket_live(db, j->partition, bucket);
          Statement s(db, "UPDATE buckets SET state='retired' WHERE "
                          "partition_id=?1 AND id=?2 AND intent_count=0");
          s.text(1, j->partition);
          s.text(2, bucket);
          s.next();
          if (!sqlite3_changes(db.db))
            fail("invalid_argument", "retirement would strand intent");
          ++j->changed_metadata;
          Statement count(
              db,
              "UPDATE namespaces SET bucket_count=bucket_count-1 WHERE id=?1");
          count.text(1, j->partition);
          count.next();
        }
      if (j->changed || j->changed_metadata) {
        if (n->version == INT64_MAX)
          fail("resource_exhausted", "version exhausted");
        if (j->plan)
          collection_plan_maintain(db.db, j->partition, n->version + 1,
                                   [&] { check(j); });
        else
          collection_metadata_maintain(db.db, j->partition, n->version + 1,
                                       patches, [&] { check(j); });
        Statement bump(db, "UPDATE namespaces SET version=version+1 WHERE "
                           "id=?1 AND version=?2");
        bump.text(1, j->partition);
        bump.integer(2, j->expected);
        bump.next();
        j->committed = std::to_string(n->version + 1);
      } else
        j->committed = std::to_string(n->version);
    } else {
      bucket_live(db, j->partition, str(j->spec["bucket_id"]));
      const bool root = str(j->spec["bucket_id"]) == n->root;
      Db base(j->index->index_file, true);
      entry_scope::verify(base.db,j->index->index_metadata);
      sqlite3_progress_handler(base.db, 1000, progress, &state);
      base.progress_error = &state.error;
      Statement scan(
          root ? base : db,
          root ? "SELECT address_key FROM functions ORDER BY address_key"
               : "SELECT address_key FROM intents WHERE partition_id=?1 AND "
                 "bucket=?2 ORDER BY id");
      if (!root) {
        scan.text(1, j->partition);
        scan.text(2, str(j->spec["bucket_id"]));
      }
      Statement lookup(db, "SELECT bucket FROM intents WHERE partition_id=?1 "
                           "AND address_key=?2"),
          insert(stage, "INSERT INTO members VALUES(?1,0,?2)");
      stage.exec("BEGIN");
      while (scan.next()) {
        check(j);
        auto key = scan.text(0);
        bool include = true;
        if (root) {
          lookup.text(1, j->partition);
          lookup.text(2, key);
          if (lookup.next())
            include = lookup.text(0) == n->root;
          lookup.reset();
        }
        if (include) {
          insert.integer(1, j->staged);
          insert.text(2, key);
          insert.next();
          insert.reset();
          ++j->staged;
        }
        if (++j->scanned % 4096 == 0)
          fresh(*j->index);
      }
      stage.exec("COMMIT");
      check(j);
      fresh(*j->index);
      tx.commit();
      sets.import_keys(result_id, j->index, std::move(allocation), j->staged);
      {
        std::lock_guard lock(mutex);
        j->result = result_id;
        j->resolution = anchors.at(j->partition).resolution;
        anchors.at(j->partition).index_id = j->index->index_id;
      }
      Db out(store);
      terminal(out, j, "ready", "", "");
      return;
    }
    check(j);
    if (j->index)
      fresh(*j->index);
    {
      std::lock_guard lock(mutex);
      check(j);
      j->state = "committing";
      j->phase = "committing";
    }
    // No cancellation after this point can turn a durable commit into rollback.
    sqlite3_progress_handler(db.db, 0, nullptr, nullptr);
    terminal(db, j, "ready", j->committed, "");
    j->commit_attempted = true;
    if (j->plan)
      publication_latched = true;
    tx.commit();
    j->commit_proven = true;
    if (j->plan)
      publication_latched = false;
    bool current = true;
    if (j->index)
      try {
        fresh(*j->index);
      } catch (...) {
        current = false;
      }
    {
      std::lock_guard lock(mutex);
      if (j->index && current) {
        j->resolution = "resolution-" + unique();
        anchors.insert_or_assign(
            j->partition,
            Anchor{std::stoll(j->committed), j->resolution, j->index->index_id,
                   j->index->fact_coverage, j->index->token, j->index->authority});
      } else if (j->index) {
        anchors.erase(j->partition);
      } else if (j->plan) {
        // Pure metadata apply never certifies/carries source identity. An
        // explicit guard/assignment above is required for fresh resolution.
        if (j->committed != std::to_string(j->expected))
          anchors.erase(j->partition);
      } else {
        auto i = anchors.find(j->partition);
        if (i != anchors.end()) {
          i->second.version = std::stoll(j->committed);
          j->resolution = i->second.resolution;
        }
      }
    }
    if (!current) {
      Db out(store);
      terminal(out, j, "committed_stale", j->committed,
               "resolution_required: source changed after durable commit");
      std::lock_guard lock(mutex);
      j->state = "committed_stale";
      j->error = "resolution_required: source changed after durable commit";
    }
  }
  void finish(const std::shared_ptr<Job> &j, const std::string &error) {
    std::string state = "ready";
    if (!error.empty()) {
      auto sep = error.find(':');
      auto code = error.substr(0, sep);
      state =
          code == "conflict"    ? "conflict"
          : code == "cancelled" ? "cancelled"
          : code == "source_context_changed" || code == "resolution_required"
              ? "stale"
          : code == "resource_exhausted" ? "resource_exhausted"
                                         : "error";
      // v2 uncertainty is classified only by supported journal recovery plus
      // the original atomic receipt. An I/O failure leaves a write latch.
      if (j->op == "apply_bucket_metadata_plan" && j->commit_attempted &&
          !j->commit_proven)
        publication_latched = true;
      Db db(store);
      std::unique_ptr<Transaction> recovery;
      if (j->op == "apply_bucket_metadata_plan" && j->commit_attempted)
        recovery = std::make_unique<Transaction>(db);
      Statement outcome(db,
                        "SELECT committed,state FROM outcomes WHERE job=?1");
      outcome.text(1, j->job);
      const auto acknowledged_version = j->committed;
      j->committed.clear();
      if (outcome.next() && !outcome.text(0).empty()) {
        state = "committed_stale";
        j->committed = outcome.text(0);
      } else if (j->op == "apply_bucket_metadata_plan" && j->commit_proven) {
        j->committed = acknowledged_version;
        fail("recovery_required", "acknowledged commit receipt unavailable");
      } else {
        j->changed = 0;
        j->changed_metadata = 0;
      }
      terminal(db, j, state, j->committed, error);
      if (recovery) {
        db.exec("DELETE FROM publication_uncertainty");
        recovery->commit();
        publication_latched = false;
      }
    }
    std::lock_guard lock(mutex);
    if (j->state != "committed_stale")
      j->state = state;
    j->phase = "complete";
    j->error = error.empty() ? j->error : error.substr(0, 2048);
    j->index.reset();
    j->enumerate = {};
    j->plan.reset();
    j->expires = milliseconds() + ttl;
  }
  void run() {
    for (;;) {
      std::shared_ptr<Job> j;
      {
        std::unique_lock lock(mutex);
        changed.wait_for(lock, std::chrono::milliseconds(100),
                         [&] { return stopping || !queue.empty(); });
        if (stopping && queue.empty())
          return;
        auto now = milliseconds();
        for (auto it = jobs.begin(); it != jobs.end();) {
          auto &v = it->second;
          bool active = v->state == "queued" || v->state == "staging" ||
                        v->state == "resolving" || v->state == "committing";
          if (active && now >= v->expires)
            v->cancel = true;
          if (!active && v->state != "publication_unknown" &&
              (v->released || now >= v->expires))
            it = jobs.erase(it);
          else
            ++it;
        }
        if (queue.empty())
          continue;
        j = queue.front();
        queue.pop_front();
        j->state = j->op == "resolve_bucket" ? "resolving" : "staging";
        j->phase = j->state;
      }
      std::string error;
      try {
        execute(j);
      } catch (const std::exception &e) {
        error = e.what();
      } catch (...) {
        error = "collection_store: unexpected worker failure";
      }
      try {
        finish(j, error);
      } catch (const std::exception &e) {
        if (j->op == "apply_bucket_metadata_plan" && j->commit_attempted &&
            !j->commit_proven) {
          publication_latched = true;
          try {
            Db out(store);
            Transaction tx(out);
            Statement marker(
                out,
                "INSERT OR IGNORE INTO publication_uncertainty VALUES(?1)");
            marker.text(1, j->job);
            marker.next();
            Statement unknown(
                out, "UPDATE outcomes SET "
                     "state='publication_unknown',phase='recovery',committed="
                     "NULL,error='recovery_required: publication cannot be "
                     "classified' WHERE job=?1 AND committed IS NULL");
            unknown.text(1, j->job);
            unknown.next();
            tx.commit();
          } catch (...) { /* Preserve the in-memory latch when storage is
                             unavailable. */
          }
        }
        std::lock_guard lock(mutex);
        if (j->op == "apply_bucket_metadata_plan") {
          j->state = j->commit_proven      ? "committed_stale"
                     : j->commit_attempted ? "publication_unknown"
                                           : "error";
          if (j->commit_attempted && !j->commit_proven) {
            publication_latched = true;
            j->committed.clear();
          }
        } else
          j->state = j->committed.empty() ? "error" : "committed_stale";
        j->error = std::string("recovery_required: ") + e.what();
        j->index.reset();
        j->enumerate = {};
      }
    }
  }
  using Args = std::map<int, Json>;
  static std::string required(const Args &a, int c) {
    auto i = a.find(c);
    if (i == a.end() || i->second.is_null())
      fail("invalid_argument", "required collection equality input");
    return str(i->second);
  }
  static std::optional<std::string> optional(const Args &a, int c) {
    auto i = a.find(c);
    if (i == a.end())
      return {};
    if (i->second.is_null())
      fail("invalid_argument", "NULL collection input");
    return str(i->second);
  }
  static std::int64_t limit(const Args &a, int c) {
    auto n = number(Json(required(a, c)));
    if (n < 1 || n > 4096)
      fail("invalid_argument", "page limit1..4096");
    return n;
  }
  Row live_job(const std::shared_ptr<Job> &value) {
    auto &j = *value;
    j.expires = milliseconds() + ttl;
    const bool terminal = j.state != "queued" && j.state != "staging" &&
                          j.state != "resolving" && j.state != "committing";
    auto error = j.error;
    auto code =
        error.empty() ? std::string{} : error.substr(0, error.find(':'));
    Json committed =
        terminal && !j.committed.empty() ? Json(j.committed) : Json(nullptr);
    Json result =
        !j.released && !j.result.empty() ? Json(j.result) : Json(nullptr);
    return {j.rowid,
            {j.job,
             j.partition,
             j.key,
             std::to_string(j.expected),
             j.request,
             j.budget,
             "",
             j.state,
             j.phase,
             j.scanned.load(),
             j.staged.load(),
             j.changed.load(),
             j.changed_metadata.load(),
             (j.state == "ready" || j.state == "committed_stale") ? "exact"
                                                                  : "unknown",
             (j.state == "ready" || j.state == "committed_stale")
                 ? Json(j.staged.load())
                 : Json(nullptr),
             committed,
             result,
             j.op == "apply_bucket_metadata_plan" || j.resolution.empty()
                 ? Json(nullptr)
                 : Json(j.resolution),
             j.op == "apply_bucket_metadata_plan" || j.index_id.empty()
                 ? Json(nullptr)
                 : Json(j.index_id),
             j.op == "apply_bucket_metadata_plan" || j.source_context.empty()
                 ? Json(nullptr)
                 : Json(j.source_context),
             code,
             error,
             std::chrono::duration_cast<std::chrono::milliseconds>(
                 std::chrono::system_clock::now().time_since_epoch())
                     .count() +
                 ttl}};
  }
  std::vector<Row> read(int kind, const Args &args) {
    configured();
    if (kind == 3) {
      auto requested = optional(args, 23);
      if (!requested)
        requested = optional(args, 0);
      auto partition = optional(args, 24), key = optional(args, 25);
      if (!requested && !(partition && key))
        fail("invalid_argument", "job point/idempotency lookup required");
      if (requested && (partition || key))
        fail("invalid_argument", "ambiguous job lookup");
      if (requested)
        id(Json(*requested));
      else {
        id(Json(*partition));
        id(Json(*key));
      }
      std::lock_guard lock(mutex);
      for (auto &[name, j] : jobs)
        if (requested ? name == *requested
                      : j->partition == *partition && j->key == *key)
          return {live_job(j)};
    }
    Db db(store);
    std::vector<Row> result;
    if (kind == 3) {
      auto job = optional(args, 23);
      if (!job)
        job = optional(args, 0);
      auto partition = optional(args, 24), key = optional(args, 25);
      if (!job && !(partition && key))
        fail("invalid_argument", "job point/idempotency lookup required");
      if (job && (partition || key))
        fail("invalid_argument", "ambiguous job lookup");
      Statement s(
          db,
          job ? "SELECT "
                "rowid,job,partition_id,idempotency,expected,request,budget,"
                "state,phase,scanned,staged,changed,metadata_changed,committed,"
                "error FROM outcomes WHERE job=?1"
              : "SELECT "
                "rowid,job,partition_id,idempotency,expected,request,budget,"
                "state,phase,scanned,staged,changed,metadata_changed,committed,"
                "error FROM outcomes WHERE partition_id=?1 AND idempotency=?2");
      if (job)
        s.text(1, id(Json(*job)));
      else {
        s.text(1, id(Json(*partition)));
        s.text(2, id(Json(*key)));
      }
      if (!s.next())
        return result;
      Row row;
      row.rowid = s.integer(0);
      row.values = {s.text(1),
                    s.text(2),
                    s.text(3),
                    std::to_string(s.integer(4)),
                    s.text(5),
                    s.text(6),
                    "",
                    s.text(7),
                    s.text(8),
                    s.integer(9),
                    s.integer(10),
                    s.integer(11),
                    s.integer(12),
                    "unknown",
                    nullptr,
                    s.text(13).empty() ? Json(nullptr) : Json(s.text(13)),
                    nullptr,
                    nullptr,
                    nullptr,
                    nullptr,
                    "",
                    s.text(14),
                    nullptr};
      std::lock_guard lock(mutex);
      auto i = jobs.find(s.text(1));
      if (i != jobs.end()) {
        auto &j = *i->second;
        j.expires = milliseconds() + ttl;
        row.values[7] = j.state;
        row.values[8] = j.phase;
        row.values[9] = j.scanned.load();
        row.values[10] = j.staged.load();
        row.values[11] = j.changed.load();
        row.values[12] = j.changed_metadata.load();
        if (!j.released && !j.result.empty())
          row.values[16] = j.result;
        if (!j.resolution.empty())
          row.values[17] = j.resolution;
        if (!j.index_id.empty()) {
          row.values[18] = j.index_id;
          row.values[19] = j.source_context;
        }
        row.values[21] = j.error;
        row.values[22] =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch())
                .count() +
            std::max<std::int64_t>(0, j.expires - milliseconds());
      }
      auto error = str(row.values[21]);
      row.values[20] = error.empty() ? "" : error.substr(0, error.find(':'));
      result.push_back(std::move(row));
      return result;
    }
    const int pc = kind == 0 ? 15 : kind == 1 ? 9 : 7;
    auto partition = id(Json(required(args, pc)));
    Namespace n;
    try {
      n = ns(db, partition);
    } catch (const std::exception &e) {
      if (kind == 0 && std::string(e.what()).starts_with("not_found:"))
        return result;
      throw;
    }
    // Bucket metadata has no resolution fields. Do not probe a native source
    // merely to read its version-fenced metadata page.
    auto a = kind == 1 ? std::optional<Anchor>{} : anchor(partition, n.version);
    if (kind == 0) {
      result.push_back(
          {1,
           {partition, workspace, std::to_string(n.version), n.entity,
            n.profile, n.lineage, n.root, n.buckets, n.intents,
            a ? Json(0) : Json(n.intents),
            a ? "resolved" : "resolution_required",
            a ? Json(a->resolution) : Json(nullptr),
            a ? Json(a->index_id) : Json(nullptr),
            a ? Json(context(a->token)) : Json(nullptr),
            a ? ""
              : "resolution_required: current identity anchor unavailable"}});
      return result;
    }
    version(n, number(Json(required(args, pc + 1))));
    if (kind == 1) {
      auto bucket = optional(args, 13), group = optional(args, 14),
           cursor = optional(args, 11), count = optional(args, 12);
      if (bucket && (group || cursor || count))
        fail("invalid_argument", "point/page modes conflict");
      std::int64_t page = 1;
      Json seek = nullptr;
      Json after = nullptr;
      bool reverse = false, v2 = false;
      if (!bucket) {
        if (!cursor || !count)
          fail("invalid_argument", "bucket cursor/limit required");
        page = limit(args, 12);
        seek = parse(*cursor, 2048);
        if (group)
          id(Json(*group));
        v2 = seek.is_object() && seek.contains("version") &&
             seek["version"] == "bucket_cursor.v2";
        after = seek;
        if (v2) {
          if (group)
            shape(seek, {"version", "partition_id", "namespace_version", "mode",
                         "group_key", "direction", "after"});
          else
            shape(seek, {"version", "partition_id", "namespace_version", "mode",
                         "direction", "after"});
          if (str(seek["partition_id"]) != partition ||
              number(seek["namespace_version"]) != n.version)
            fail("conflict", "cursor partition/version");
          if (str(seek["mode"]) != (group ? "group" : "global") ||
              (group && str(seek["group_key"]) != *group))
            fail("invalid_argument", "cursor group/mode");
          const auto direction = str(seek["direction"]);
          if (direction != "asc" && direction != "desc")
            fail("invalid_argument", "cursor direction");
          reverse = direction == "desc";
          after = seek["after"];
          if (!after.is_null()) {
            if (group) {
              shape(after, {"order_key", "bucket_id"});
              id(after["order_key"]);
            } else
              shape(after, {"bucket_id"});
            id(after["bucket_id"]);
          }
        }
      }
      std::string sql =
          "SELECT id,group_key,order_key,metadata,state,intent_count FROM "
          "buckets WHERE partition_id=?1";
      if (bucket)
        sql += " AND id=?2";
      else if (group)
        sql += " AND group_key=?2 AND state='live'";
      if (!bucket && !v2 && !seek.is_null()) {
        if (group) {
          shape(seek, {"version", "partition_id", "namespace_version", "mode",
                       "group_key", "order_key", "bucket_id"});
          if (str(seek["mode"]) != "group" || str(seek["group_key"]) != *group)
            fail("invalid_argument", "cursor group/mode");
          id(seek["order_key"]);
        } else {
          shape(seek, {"version", "partition_id", "namespace_version", "mode",
                       "bucket_id"});
          if (str(seek["mode"]) != "global")
            fail("invalid_argument", "cursor mode");
        }
        if (str(seek["version"]) != "bucket_cursor.v1" ||
            str(seek["partition_id"]) != partition ||
            number(seek["namespace_version"]) != n.version)
          fail("conflict", "cursor partition/version");
        id(seek["bucket_id"]);
      }
      if (!bucket && !after.is_null())
        sql += group ? std::string(" AND (order_key,id)") +
                           (reverse ? "<" : ">") + "(?3,?4)"
                     : std::string(" AND id") + (reverse ? "<" : ">") + "?3";
      const std::string direction = reverse ? " DESC" : " ASC";
      sql += group ? " ORDER BY order_key COLLATE BINARY" + direction +
                         ",id COLLATE BINARY" + direction + " LIMIT ?5"
                   : " ORDER BY id COLLATE BINARY" + direction + " LIMIT ?5";
      Statement s(db, sql);
      s.text(1, partition);
      if (bucket)
        s.text(2, id(Json(*bucket)));
      else if (group)
        s.text(2, *group);
      if (!bucket && !after.is_null()) {
        s.text(3, group ? str(after["order_key"]) : str(after["bucket_id"]));
        if (group)
          s.text(4, str(after["bucket_id"]));
      }
      s.integer(5, page + 1);
      std::size_t bytes = 0;
      bool more = false;
      while (s.next()) {
        if (result.size() == static_cast<std::size_t>(page)) {
          more = true;
          break;
        }
        Row row;
        row.rowid = result.size() + 1;
        row.values = {s.text(0),
                      s.text(1),
                      s.text(2),
                      s.text(3),
                      s.text(0) == n.root ? 1 : 0,
                      s.text(4),
                      s.integer(5),
                      std::to_string(n.version),
                      nullptr};
        bytes += s.text(3).size() + 4096;
        if (bytes > 32 * MiB)
          fail("resource_exhausted", "bucket output budget");
        result.push_back(std::move(row));
      }
      if (more && !result.empty()) {
        const auto &last = result.back().values;
        Json next = {{"version", "bucket_cursor.v1"},
                     {"partition_id", partition},
                     {"namespace_version", std::to_string(n.version)},
                     {"mode", group ? "group" : "global"},
                     {"bucket_id", last[0]}};
        if (group) {
          next["group_key"] = *group;
          next["order_key"] = last[2];
        }
        if (v2) {
          next["version"] = "bucket_cursor.v2";
          next["direction"] = reverse ? "desc" : "asc";
          next["after"] = {{"bucket_id", last[0]}};
          if (group) {
            next["after"]["order_key"] = last[2];
            next.erase("order_key");
          }
          next.erase("bucket_id");
        }
        for (auto &row : result)
          row.values[8] = next.dump();
      }
    } else {
      auto after = required(args, 9);
      if (!after.empty())
        id(Json(after));
      auto page = limit(args, 10);
      auto bucket = optional(args, 11), state = optional(args, 12);
      if (state && *state != "resolved" && *state != "resolution_required")
        fail("invalid_argument", "intent state filter");
      if (state && ((*state == "resolved") != a.has_value()))
        return result;
      std::string sql = "SELECT id,bucket,address_key FROM intents WHERE "
                        "partition_id=?1 AND id>?2";
      if (bucket)
        sql += " AND bucket=?3";
      sql += " ORDER BY id LIMIT ?4";
      Statement s(db, sql);
      s.text(1, partition);
      s.text(2, after);
      if (bucket)
        s.text(3, id(Json(*bucket)));
      s.integer(4, page + 1);
      bool more = false;
      while (s.next()) {
        if (result.size() == static_cast<std::size_t>(page)) {
          more = true;
          break;
        }
        auto locator = Json{
            {"key_profile", n.profile},
            {"address_space", "source_default"},
            {"address_key", s.text(2)},
            {"historical_source_context",
             n.context}}.dump();
        result.push_back({static_cast<std::int64_t>(result.size() + 1),
                          {s.text(0), s.text(1), locator,
                           a ? "resolved" : "resolution_required",
                           a ? Json(s.text(2)) : Json(nullptr),
                           std::to_string(n.version), nullptr}});
      }
      if (more && !result.empty())
        for (auto &row : result)
          row.values[6] = result.back().values[0];
    }
    auto latest = ns(db, partition);
    version(latest, n.version);
    if (a && !anchor(partition, n.version)) {
      if (kind == 2)
        for (auto &row : result) {
          row.values[3] = "resolution_required";
          row.values[4] = nullptr;
        }
    }
    return result;
  }
  struct Module {
    std::shared_ptr<Impl> owner;
    int kind;
  };
  struct Table {
    sqlite3_vtab base{};
    Module *module = nullptr;
    sqlite3 *db = nullptr;
    std::string schema, name;
  };
  struct Cursor {
    sqlite3_vtab_cursor base{};
    std::vector<Row> rows;
    std::size_t position = 0;
  };
  static int error(sqlite3_vtab *v, const std::exception &e) {
    sqlite3_free(v->zErrMsg);
    v->zErrMsg = sqlite3_mprintf("%s", e.what());
    return SQLITE_ERROR;
  }
  static sqlite3_module module() {
    sqlite3_module m{};
    m.iVersion = 2;
    m.xCreate = m.xConnect = [](sqlite3 *db, void *aux, int,
                                const char *const *argv, sqlite3_vtab **out,
                                char **message) {
      try {
        auto *a = static_cast<Module *>(aux);
        auto sql = "CREATE TABLE x(" + schemas[a->kind] + ")";
        int rc = sqlite3_declare_vtab(db, sql.c_str());
        if (rc != SQLITE_OK)
          return rc;
        auto t = std::make_unique<Table>();
        t->module = a;
        t->db = db;
        t->schema = argv[1];
        t->name = argv[2];
        xsql::detail::write_surface_connected(db, argv[0], argv[1], argv[2]);
        *out = &t.release()->base;
        sqlite3_vtab_config(db, SQLITE_VTAB_CONSTRAINT_SUPPORT, 1);
        return SQLITE_OK;
      } catch (const std::exception &e) {
        *message = sqlite3_mprintf("%s", e.what());
        return SQLITE_ERROR;
      }
    };
    m.xDisconnect = [](sqlite3_vtab *v) {
      delete reinterpret_cast<Table *>(v);
      return SQLITE_OK;
    };
    m.xDestroy = [](sqlite3_vtab *v) {
      auto *t = reinterpret_cast<Table *>(v);
      xsql::detail::write_surface_destroyed(t->db, t->schema.c_str(),
                                            t->name.c_str());
      delete t;
      return SQLITE_OK;
    };
    m.xBestIndex = [](sqlite3_vtab *v, sqlite3_index_info *info) {
      try {
        auto *t = reinterpret_cast<Table *>(v);
        int next = 1;
        std::string plan;
        std::set<int> used;
        for (int i = 0; i < info->nConstraint; ++i) {
          auto &c = info->aConstraint[i];
          if (c.usable && c.op == SQLITE_INDEX_CONSTRAINT_EQ &&
              (c.iColumn >= visible[t->module->kind] ||
               t->module->kind == 3 && c.iColumn == 0) &&
              used.insert(c.iColumn).second) {
            info->aConstraintUsage[i].argvIndex = next++;
            info->aConstraintUsage[i].omit = 1;
            plan += std::to_string(c.iColumn) + ",";
          }
        }
        info->idxStr = sqlite3_mprintf("%s", plan.c_str());
        info->needToFreeIdxStr = 1;
        info->estimatedCost = next > 1 ? 1.0 : 1e12;
        info->estimatedRows = 4096;
        return SQLITE_OK;
      } catch (const std::bad_alloc &) {
        return SQLITE_NOMEM;
      } catch (const std::exception &e) {
        return error(v, e);
      }
    };
    m.xOpen = [](sqlite3_vtab *v, sqlite3_vtab_cursor **out) {
      auto *c = new (std::nothrow) Cursor;
      if (!c)
        return SQLITE_NOMEM;
      c->base.pVtab = v;
      *out = &c->base;
      return SQLITE_OK;
    };
    m.xClose = [](sqlite3_vtab_cursor *c) {
      delete reinterpret_cast<Cursor *>(c);
      return SQLITE_OK;
    };
    m.xFilter = [](sqlite3_vtab_cursor *cursor, int, const char *plan, int argc,
                   sqlite3_value **argv) {
      auto *c = reinterpret_cast<Cursor *>(cursor);
      auto *t = reinterpret_cast<Table *>(cursor->pVtab);
      try {
        Args args;
        std::string p = plan ? plan : "";
        std::size_t start = 0;
        for (int i = 0; i < argc; ++i) {
          auto end = p.find(',', start);
          int column = std::stoi(p.substr(start, end - start));
          start = end + 1;
          if (sqlite3_value_type(argv[i]) == SQLITE_NULL)
            args[column] = nullptr;
          else {
            auto *text = sqlite3_value_text(argv[i]);
            args[column] = std::string(reinterpret_cast<const char *>(text),
                                       sqlite3_value_bytes(argv[i]));
          }
        }
        c->position = 0;
        c->rows = t->module->owner->read(t->module->kind, args);
        return SQLITE_OK;
      } catch (const std::exception &e) {
        c->rows.clear();
        return error(cursor->pVtab, e);
      }
    };
    m.xNext = [](sqlite3_vtab_cursor *cursor) {
      ++reinterpret_cast<Cursor *>(cursor)->position;
      return SQLITE_OK;
    };
    m.xEof = [](sqlite3_vtab_cursor *cursor) {
      auto *c = reinterpret_cast<Cursor *>(cursor);
      return c->position >= c->rows.size() ? 1 : 0;
    };
    m.xColumn = [](sqlite3_vtab_cursor *cursor, sqlite3_context *ctx,
                   int column) {
      try {
        if (sqlite3_vtab_nochange(ctx))
          return SQLITE_OK;
        auto *c = reinterpret_cast<Cursor *>(cursor);
        const auto &row = c->rows.at(c->position);
        if (column < 0 || column >= static_cast<int>(row.values.size()) ||
            row.values[column].is_null()) {
          sqlite3_result_null(ctx);
          return SQLITE_OK;
        }
        const auto &v = row.values[column];
        if (v.is_number_integer())
          sqlite3_result_int64(ctx, v.get<std::int64_t>());
        else {
          auto s = str(v);
          sqlite3_result_text64(ctx, s.data(), s.size(), SQLITE_TRANSIENT,
                                SQLITE_UTF8);
        }
        return SQLITE_OK;
      } catch (const std::bad_alloc &) {
        sqlite3_result_error_nomem(ctx);
        return SQLITE_NOMEM;
      } catch (const std::exception &e) {
        sqlite3_result_error(ctx, e.what(), -1);
        return SQLITE_ERROR;
      }
    };
    m.xRowid = [](sqlite3_vtab_cursor *cursor, sqlite3_int64 *out) {
      auto *c = reinterpret_cast<Cursor *>(cursor);
      if (c->position >= c->rows.size())
        return SQLITE_ERROR;
      *out = c->rows[c->position].rowid;
      return SQLITE_OK;
    };
    m.xUpdate = [](sqlite3_vtab *v, int argc, sqlite3_value **argv,
                   sqlite3_int64 *out) {
      auto *t = reinterpret_cast<Table *>(v);
      try {
        if (t->module->kind != 3 || argc == 1)
          fail("read_only", "collection relation/delete");
        auto value = [&](int col) {
          auto *p = sqlite3_value_text(argv[col + 2]);
          return p ? std::string(reinterpret_cast<const char *>(p),
                                 sqlite3_value_bytes(argv[col + 2]))
                   : std::string{};
        };
        if (sqlite3_value_type(argv[0]) == SQLITE_NULL) {
          if (argc != columns[3] + 2)
            fail("invalid_argument", "collection INSERT arity");
          for (int i = 7; i < columns[3]; ++i)
            if (sqlite3_value_type(argv[i + 2]) != SQLITE_NULL)
              fail("read_only", "collection output/hidden column");
          if (value(6) != "start")
            fail("invalid_argument", "INSERT action=start required");
          t->module->owner->start(value(0), value(1), value(2), value(3),
                                  value(4), value(5));
          *out = 0;
        } else {
          if (sqlite3_value_int64(argv[0]) != sqlite3_value_int64(argv[1]))
            fail("read_only", "job rowid");
          for (int i = 0; i < columns[3]; ++i)
            if (i != 6 && !sqlite3_value_nochange(argv[i + 2]))
              fail("read_only", "only job action is writable");
          t->module->owner->action(sqlite3_value_int64(argv[0]), value(6));
          *out = sqlite3_value_int64(argv[0]);
        }
        return SQLITE_OK;
      } catch (const std::exception &e) {
        return error(v, e);
      }
    };
    return m;
  }
};
CollectionService::CollectionService(std::shared_ptr<Source> source,
                                     AcquireIndex acquire, Allocate allocate,
                                     QuerySetService &sets,
                                     QuerySetService::Acquire query,
                                     std::shared_ptr<StateStore> state)
    : impl_(std::make_shared<Impl>(std::move(source), std::move(acquire),
                                   std::move(allocate), sets,
                                   std::move(state))) {
  auto owner = impl_;
  projections_ = std::make_unique<CollectionProjectionService>(
      owner->source, std::move(query), owner->allocate, sets, owner->store,
      [owner](const std::string &partition, std::int64_t expected,
              const std::string &resolution, const QuerySnapshot *snapshot) {
        Db db(owner->store, true);
        auto n = owner->ns(db, partition);
        owner->version(n, expected);
        if (!snapshot)
          return;
        owner->fresh(*snapshot);
        auto a = owner->anchor(partition, expected);
        if (!a || a->resolution != resolution || a->token != snapshot->token ||
            a->coverage != snapshot->fact_coverage)
          fail("resolution_required", "projection namespace authority lost");
      },
      owner->ttl, [owner] { owner->require_writable(); });
  metadata_ = std::make_unique<BucketMetadataService>(
      owner->store, owner->workspace, owner->allocate, *projections_,
      owner->ttl);
  owner->staged_metadata = metadata_.get();
}
CollectionService::~CollectionService() {
  impl_->shutdown();
  metadata_.reset();
  projections_.reset();
}
bool CollectionService::configured() const { return !impl_->store.empty(); }
void CollectionService::register_tables(xsql::Database &db) {
  projections_->register_tables(db);
  metadata_->register_tables(db);
  static const sqlite3_module module = Impl::module();
  const char *names[] = {"collection_partitions", "collection_buckets",
                         "collection_intents", "collection_jobs"};
  for (int i = 0; i < 4; ++i) {
    auto *aux = new Impl::Module{impl_, i};
    std::string mod = std::string(names[i]) + "_module";
    if (!db.register_sqlite_module(
            mod.c_str(), &module, aux,
            [](void *p) { delete static_cast<Impl::Module *>(p); }, i == 3,
            false,
            i == 3 ? std::vector<std::string>{"action"}
                   : std::vector<std::string>{}) ||
        !db.create_table(names[i], mod.c_str()))
      fail("collection_store", "module registration/create");
  }
}
} // namespace ghidrasql
