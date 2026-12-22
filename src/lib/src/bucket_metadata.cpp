// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#include "internal/bucket_metadata.hpp"
#include "internal/collection_cache.hpp"
#include "internal/collection_hash.hpp"
#include "internal/collection_metadata.hpp"
#include "internal/collection_projection.hpp"
#include "internal/collection_sqlite.hpp"
#include "internal/metadata_tree.hpp"
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <deque>
#include <iomanip>
#include <map>
#include <mutex>
#include <random>
#include <sstream>
#include <thread>
#include <xsql/database.hpp>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif
namespace ghidrasql {
namespace {
using namespace collection_detail;
namespace fs = std::filesystem;
constexpr Int MiB = 1024 * 1024, resource_limit = 4096 * MiB,
              workspace_limit = 8192 * MiB;
Int now() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}
Int wall() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}
Int bytes(const fs::path &p) {
  std::error_code e;
  auto n = fs::file_size(p, e);
  return e ? 0 : static_cast<Int>(n);
}
std::string unique() {
  std::random_device r;
  std::ostringstream s;
  for (int i = 0; i < 4; ++i)
    s << std::hex << std::setw(8) << std::setfill('0') << r();
  return s.str();
}
void meta(const Json &j, int depth = 0) {
  if (!depth && (!j.is_object() || j.dump().size() > 4096))
    fail("invalid_argument", "metadata object size");
  if (depth > 8 || j.is_binary() || j.is_discarded() ||
      (j.is_number_float() && !std::isfinite(j.get<double>())))
    fail("invalid_argument", "metadata structure");
  if (j.is_structured())
    for (auto &v : j)
      meta(v, depth + 1);
}
[[noreturn]] void reason(const std::string &code, const std::string &why) {
  fail(code, why);
}
struct Limits {
  Int timeout, steps, memory, growth, scratch;
  explicit Limits(const Json &b) {
    shape(b, {"version", "timeout_ms", "max_work_steps", "max_memory_bytes",
              "max_durable_growth_bytes", "max_scratch_bytes"});
    if (str(b["version"]) != "collection_budget.v1")
      fail("invalid_argument", "budget version");
    timeout = number(b["timeout_ms"]);
    steps = number(b["max_work_steps"]);
    memory = number(b["max_memory_bytes"]);
    growth = number(b["max_durable_growth_bytes"]);
    scratch = number(b["max_scratch_bytes"]);
    if (timeout < 1 || timeout > 3600000 || steps < 1000 ||
        steps > 1000000000000LL || memory < 16 * MiB || memory > 256 * MiB ||
        growth < 4096 || growth > 65536 * MiB || scratch < 65536 ||
        scratch > 131072 * MiB)
      fail("invalid_argument", "budget outside supported limits");
  }
};
using collection_cache::regular_resource_file;
using collection_cache::ResourceFiles;
using collection_cache::ResourceLease;
struct BucketSet {
  std::string id, partition, definition, enumeration, origin_projection,
      origin_context;
  Int version = 0, count = 0;
  QueryResourceAllocation allocation;
  std::atomic<Int> expires{0};
};
struct Job {
  bool tree = false;
  fs::path reserved_tree_file;
  std::string job, partition, key, request, budget, op,
      state = "queued", phase = "queued", error, error_reason, result_id,
      result_kind;
  Json spec;
  Limits limits;
  Int expected = 0, rowid = 0, deadline = 0, work = 0;
  std::atomic<Int> expires{0};
  std::atomic<Int> scanned{0};
  std::atomic<bool> cancel{false};
  std::shared_ptr<BucketSet> input;
  std::shared_ptr<const BucketMetadataPlan> release_plan;
  std::shared_ptr<MetadataTreeResource> tree_input, tree_seed, tree_output;
  QuerySetService::Enumerate groups;
  Int total = 0;
  explicit Job(const Json &b) : limits(b) {}
};
struct Row {
  Int rowid;
  std::vector<Json> values;
};
using Args = std::map<int, Json>;
const std::vector<std::string> schemas = {
    "job_id TEXT,partition_id TEXT,idempotency_key TEXT,expected_version "
    "TEXT,request_json TEXT,budget_json TEXT,action TEXT,state TEXT,phase "
    "TEXT,buckets_scanned INTEGER,count_kind TEXT,total_count "
    "INTEGER,result_bucket_set_id TEXT,result_plan_id TEXT,error_code "
    "TEXT,error_reason TEXT,error TEXT,expires_unix_ms INTEGER,_job_id TEXT "
    "HIDDEN,_partition_id TEXT HIDDEN,_idempotency_key TEXT HIDDEN",
    "bucket_set_id TEXT,partition_id TEXT,namespace_version "
    "TEXT,definition_json TEXT,enumeration_profile TEXT,state TEXT,count_kind "
    "TEXT,bucket_count INTEGER,origin_projection_id TEXT,origin_source_context "
    "TEXT,namespace_is_current INTEGER,error TEXT,expires_unix_ms "
    "INTEGER,_bucket_set_id TEXT HIDDEN",
    "member_rank INTEGER,bucket_id TEXT,group_key TEXT,order_key "
    "TEXT,metadata_json TEXT,partition_id TEXT,namespace_version "
    "TEXT,_bucket_set_id TEXT HIDDEN,_start_rank INTEGER HIDDEN,_limit INTEGER "
    "HIDDEN",
    "plan_id TEXT,partition_id TEXT,namespace_version TEXT,bucket_set_id "
    "TEXT,request_json TEXT,plan_sha256 TEXT,index_registry_sha256 TEXT,state "
    "TEXT,count_kind TEXT,selected_bucket_count INTEGER,effective_bucket_count "
    "INTEGER,changed_metadata_count INTEGER,namespace_is_current INTEGER,error "
    "TEXT,expires_unix_ms INTEGER,_plan_id TEXT HIDDEN",
    "member_rank INTEGER,patch_kind TEXT,bucket_id TEXT,before_group_key "
    "TEXT,before_order_key TEXT,before_metadata_json TEXT,after_group_key "
    "TEXT,after_order_key TEXT,after_metadata_json TEXT,partition_id "
    "TEXT,namespace_version TEXT,_plan_id TEXT HIDDEN,_start_rank INTEGER "
    "HIDDEN,_limit INTEGER HIDDEN",
    "workspace_id TEXT,partition_id TEXT,namespace_version TEXT,root_bucket_id "
    "TEXT,live_bucket_count INTEGER,error TEXT,_partition_id TEXT HIDDEN",
    "job_id TEXT,partition_id TEXT,idempotency_key TEXT,expected_version "
    "TEXT,request_json TEXT,budget_json TEXT,action TEXT,state TEXT,phase "
    "TEXT,buckets_scanned INTEGER,count_kind TEXT,total_count "
    "INTEGER,result_kind TEXT,result_id TEXT,error_code TEXT,error_reason "
    "TEXT,error TEXT,expires_unix_ms INTEGER,_job_id TEXT HIDDEN,_partition_id "
    "TEXT HIDDEN,_idempotency_key TEXT HIDDEN",
    "index_id TEXT,workspace_id TEXT,partition_id TEXT,namespace_version "
    "TEXT,root_bucket_id TEXT,definition_json TEXT,definition_sha256 "
    "TEXT,state TEXT,count_kind TEXT,bucket_count INTEGER,namespace_is_current "
    "INTEGER,error TEXT,expires_unix_ms INTEGER,_index_id TEXT HIDDEN",
    "query_id TEXT,index_id TEXT,partition_id TEXT,namespace_version "
    "TEXT,definition_json TEXT,definition_sha256 TEXT,state TEXT,count_kind "
    "TEXT,matched_bucket_count INTEGER,eligible_bucket_count "
    "INTEGER,namespace_is_current INTEGER,error TEXT,expires_unix_ms "
    "INTEGER,_query_id TEXT HIDDEN",
    "view_id TEXT,index_id TEXT,query_id TEXT,partition_id "
    "TEXT,namespace_version TEXT,input_view_id TEXT,definition_json TEXT,state "
    "TEXT,count_kind TEXT,visible_bucket_count INTEGER,eligible_bucket_count "
    "INTEGER,namespace_is_current INTEGER,error TEXT,expires_unix_ms "
    "INTEGER,_view_id TEXT HIDDEN",
    "visible_rank INTEGER,eligible_rank INTEGER,bucket_id "
    "TEXT,parent_bucket_id TEXT,label TEXT,order_key TEXT,metadata_json "
    "TEXT,depth INTEGER,expanded INTEGER,eligible_child_count INTEGER,view_id "
    "TEXT,query_id TEXT,index_id TEXT,namespace_version TEXT,_view_id TEXT "
    "HIDDEN,_start_rank INTEGER HIDDEN,_limit INTEGER HIDDEN",
    "bucket_id TEXT,parent_bucket_id TEXT,is_root INTEGER,label TEXT,order_key "
    "TEXT,metadata_json TEXT,depth INTEGER,index_id TEXT,namespace_version "
    "TEXT,_index_id TEXT HIDDEN,_bucket_id TEXT HIDDEN",
    "bucket_id TEXT,state TEXT,visible_rank INTEGER,eligible_rank "
    "INTEGER,parent_bucket_id TEXT,ancestor_bucket_ids_json "
    "TEXT,hidden_by_bucket_id TEXT,view_id TEXT,query_id TEXT,index_id "
    "TEXT,namespace_version TEXT,_view_id TEXT HIDDEN,_bucket_id TEXT HIDDEN",
    "visible_rank INTEGER,eligible_rank INTEGER,bucket_id TEXT,"
    "parent_visible_rank INTEGER,has_next_sibling INTEGER,"
    "ancestor_has_next_sibling_json TEXT,view_id TEXT,query_id TEXT,"
    "index_id TEXT,namespace_version TEXT,_view_id TEXT HIDDEN,"
    "_start_rank INTEGER HIDDEN,_limit INTEGER HIDDEN"};
const int visible[] = {18, 13, 7, 15, 11, 6, 18, 13, 13, 14, 14, 9, 11, 10};
const int columns[] = {21, 14, 10, 16, 14, 7, 21, 14, 14, 15, 17, 11, 13, 13};
std::pair<Int, std::string> namespace_at(sqlite3 *db, const std::string &p,
                                         Int v) {
  Stmt s(db, "SELECT version,root FROM namespaces WHERE id=?1");
  s.text(1, p);
  if (!s.next())
    fail("not_found", "partition");
  if (s.integer(0) != v)
    fail("conflict", "namespace version changed");
  return {s.integer(0), s.text(1)};
}
void validate_definition(const Json &d) {
  if (!d.is_object() || !d.contains("op") || !d.contains("version") ||
      !d.contains("profile") || !d.contains("enumeration"))
    fail("invalid_argument", "bucket definition fields");
  auto op = str(d.at("op"));
  if (str(d.at("version")) != "bucket_selection.v1" ||
      str(d.at("profile")) != "live_nonroot.v1")
    fail("not_supported", "bucket selection profile");
  auto en = str(d.at("enumeration"));
  if (op == "keys") {
    shape(d, {"version", "op", "profile", "bucket_ids", "enumeration"});
    if (!d["bucket_ids"].is_array() || d["bucket_ids"].size() > 4096)
      fail("invalid_argument", "key seed limit");
    for (auto &k : d["bucket_ids"])
      id(k);
    if (en != "input" && en != "binary_id")
      fail("not_supported", "key enumeration");
  } else if (op == "all_live") {
    shape(d, {"version", "op", "profile", "enumeration"});
    if (en != "binary_id")
      fail("not_supported", "binary enumeration required");
  } else if (op == "group") {
    shape(d, {"version", "op", "profile", "group_key", "enumeration"});
    id(d["group_key"]);
    if (en != "binary_id")
      fail("not_supported", "binary enumeration required");
  } else if (op == "groups_from_rows") {
    shape(d, {"version", "op", "profile", "selection_id", "projection_id",
              "source_context", "enumeration"});
    id(d["selection_id"]);
    id(d["projection_id"]);
    str(d["source_context"]);
    if (en != "selection")
      fail("not_supported", "selection enumeration required");
  } else
    fail("not_supported", "bucket selection op");
}
void validate_prepare(const Json &s) {
  shape(s, {"version", "op", "bucket_set_id", "metadata", "transform",
            "validation"});
  id(s["bucket_set_id"]);
  auto &m = s["metadata"];
  if (!m.is_array() || m.size() > 256)
    fail("invalid_argument", "fixed metadata limit");
  std::set<std::string> ids;
  for (auto &p : m) {
    if (str(p.at("op")) != "register" && str(p.at("op")) != "replace")
      fail("not_supported", "register/replace only");
    shape(p, {"op", "bucket_id", "group_key", "order_key", "metadata"});
    if (!ids.insert(id(p["bucket_id"])).second)
      fail("invalid_argument", "duplicate fixed bucket");
    id(p["group_key"]);
    id(p["order_key"]);
    meta(p["metadata"]);
  }
  auto &t = s["transform"];
  shape(t, {"version", "destination_bucket_id", "overlap", "order"});
  id(t["destination_bucket_id"]);
  auto overlap = str(t["overlap"]);
  if (str(t["version"]) != "bucket_reparent.v1" ||
      (overlap != "reject" && overlap != "ancestors_dominate" &&
       overlap != "each"))
    fail("not_supported", "reparent profile");
  shape(t["order"], {"version"});
  if (str(t["order"]["version"]) != "ascii_lex_append.v1")
    fail("not_supported", "order profile");
  auto &v = s["validation"];
  shape(v, {"hierarchy", "labels"});
  shape(v["hierarchy"], {"version", "max_depth"});
  if (str(v["hierarchy"]["version"]) != "group_parent_bucket.v1" ||
      str(v["hierarchy"]["max_depth"]) != "256")
    fail("not_supported", "hierarchy profile");
  auto &l = v["labels"];
  shape(l, {"version", "path", "missing", "collation", "duplicates"});
  if (str(l["version"]) != "metadata_text_path.v1" ||
      l["path"] != Json::array({"name"}) || str(l["missing"]) != "error" ||
      str(l["collation"]) != "binary" ||
      (str(l["duplicates"]) != "allow" && str(l["duplicates"]) != "reject"))
    fail("not_supported", "labels profile");
}
std::string successor(std::string s) {
  id(Json(s));
  if (s.size() < 128)
    return s + '-';
  constexpr std::string_view a =
      "-.0123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz";
  for (std::size_t i = s.size(); i > 0; --i) {
    auto n = a.find(s[i - 1]);
    if (n + 1 < a.size()) {
      s.resize(i);
      s[i - 1] = a[n + 1];
      return s;
    }
  }
  reason("resource_exhausted", "order_key_space");
}
void hash_optional(Hash &h, Stmt &s, int c) {
  if (sqlite3_column_type(s.s, c) == SQLITE_NULL)
    h.add(std::string_view("\0", 1));
  else {
    h.add(std::string_view("\1", 1));
    h.lp(s.text(c));
  }
}
std::string plan_hash(const BucketMetadataPlan &p, sqlite3 *db,
                      const std::function<void()> &check,
                      const std::string &prefix = "") {
  Hash h;
  h.domain("collection_metadata_plan.v1");
  h.lp(p.workspace);
  h.lp(p.partition);
  h.lp(std::to_string(p.version));
  h.lp(p.set_id);
  h.lp(p.enumeration);
  h.lp(p.definition);
  h.lp(p.request);
  std::string raw;
  for (std::size_t i = 0; i < 64; i += 2)
    raw.push_back(static_cast<char>(
        std::stoi(p.registry_hash.substr(i, 2), nullptr, 16)));
  h.add(raw);
  h.u64(p.selected);
  h.u64(p.effective);
  h.u64(p.changed);
  Stmt s(db, "SELECT "
             "member_rank,patch_kind,bucket_id,before_group_key,before_order_"
             "key,before_metadata_json,after_group_key,after_order_key,after_"
             "metadata_json FROM " +
                 prefix + "patches ORDER BY member_rank");
  Int rank = 0;
  while (s.next()) {
    check();
    if (s.integer(0) != rank++)
      fail("collection_store", "plan rank gap");
    h.u64(s.integer(0));
    h.lp(s.text(1));
    h.lp(s.text(2));
    for (int c = 3; c < 9; ++c)
      hash_optional(h, s, c);
  }
  if (rank != p.changed)
    fail("collection_store", "plan changed count differs");
  return h.hex();
}
} // namespace
std::string collection_order_successor(std::string key) {
  return successor(std::move(key));
}
std::string collection_registry_hash(sqlite3 *db,
                                     const std::string &partition) {
  Hash h;
  h.domain("collection_metadata_index_registry.v1");
  Stmt count(db, "SELECT count(*) FROM metadata_indexes WHERE partition_id=?1 "
                 "AND state='ready'");
  count.text(1, partition);
  count.next();
  if (count.integer(0) > 8)
    fail("collection_store", "index registration quota");
  h.u64(count.integer(0));
  Stmt s(db,
         "SELECT index_id,profile,version FROM metadata_indexes WHERE "
         "partition_id=?1 AND state='ready' ORDER BY index_id COLLATE BINARY");
  s.text(1, partition);
  while (s.next()) {
    h.lp(s.text(0));
    h.lp(s.text(1));
    h.lp(std::to_string(s.integer(2)));
  }
  return h.hex();
}
struct BucketMetadataService::Impl {
  fs::path store, ledger;
  std::string workspace, ledger_identity;
  Allocate allocate_source;
  CollectionProjectionService &projections;
  Int ttl;
  std::mutex mutex;
  std::condition_variable changed;
  bool stopping = false;
  std::thread worker;
  std::map<std::string, std::shared_ptr<Job>> jobs;
  std::deque<std::shared_ptr<Job>> queue;
  std::map<std::string, std::shared_ptr<BucketSet>> sets;
  std::map<std::string, std::shared_ptr<BucketMetadataPlan>> plans;
  std::map<std::string, std::shared_ptr<MetadataTreeResource>> trees;
  std::shared_ptr<ResourceFiles> files = std::make_shared<ResourceFiles>();
  Impl(fs::path p, std::string ws, Allocate a,
       CollectionProjectionService &proj, Int lease)
      : store(std::move(p)), workspace(std::move(ws)),
        allocate_source(std::move(a)), projections(proj), ttl(lease) {
#ifdef GHIDRASQL_COLLECTION_PROJECTION_LAB
    if (!store.empty()) {
      try {
        initialize_ledger();
        reclaim_private_files();
      } catch (const std::exception &e) {
        fail("recovery_required",
             std::string("metadata ledger unavailable: ") + e.what());
      }
    }
#endif
    worker = std::thread([this] { run(); });
  }
  ~Impl() { shutdown(); }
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
  QueryResourceAllocation allocate(const std::string &name) {
    if (files->blocked)
      fail("recovery_required", "metadata cache cleanup failed");
    QueryResourceAllocation slot;
    try {
      slot = allocate_source(name);
    } catch (const std::exception &e) {
      if (std::string(e.what()).find("active resource quota exhausted") !=
          std::string::npos)
        reason("resource_exhausted", "resource_quota");
      throw;
    }
    auto path = store.parent_path() / ("metadata-resource-" + name + ".sqlite");
    if (fs::exists(fs::symlink_status(path)))
      fail("recovery_required", "metadata resource file already exists");
    auto retention =
        std::make_shared<ResourceLease>(files, path, std::move(slot.retention));
    return {path, std::move(retention)};
  }
  void reclaim_private_files() {
    // The collection owner lock is already exclusive. No resource from a past
    // generation is live; only exact ledger-proven regular cache files may go.
    Db keys(ledger, true);
    Stmt owner(keys.db, "SELECT result_kind FROM requests WHERE result_id=?1");
    constexpr std::string_view prefix = "metadata-resource-";
    Int count = 0;
    for (const auto &entry : fs::directory_iterator(store.parent_path())) {
      auto name = path_text(entry.path().filename());
      if (!name.starts_with(prefix))
        continue;
      if (++count > 256)
        fail("recovery_required", "metadata cache file quota");
      auto base = name;
      for (const auto *suffix : {"-journal", "-wal", "-shm"})
        if (base.ends_with(suffix)) {
          base.resize(base.size() - std::char_traits<char>::length(suffix));
          break;
        }
      if (!base.ends_with(".sqlite"))
        fail("recovery_required", "unrecognized metadata cache file");
      auto resource =
          base.substr(prefix.size(), base.size() - prefix.size() - 7);
      auto expected = resource.starts_with("metadata-tree-index-")
                          ? std::string("metadata_tree_index")
                      : resource.starts_with("metadata-tree-query-")
                          ? std::string("metadata_tree_query")
                      : resource.starts_with("metadata-tree-view-")
                          ? std::string("metadata_tree_view")
                      : resource.starts_with("bucket-set-")
                          ? std::string("bucket_set")
                      : resource.starts_with("metadata-plan-")
                          ? std::string("metadata_plan")
                          : std::string{};
      const auto head = expected == "bucket_set"           ? 11U
                        : expected == "metadata_plan"      ? 14U
                        : expected == "metadata_tree_view" ? 19U
                                                           : 20U;
      if (expected.empty() || resource.size() != head + 32 ||
          !std::all_of(resource.begin() + head, resource.end(), [](char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
          }))
        fail("recovery_required", "unrecognized metadata cache identity");
      owner.text(1, resource);
      if (!owner.next() || owner.text(0) != expected)
        fail("recovery_required", "metadata cache has no ownership ledger");
      owner.reset();
      std::error_code error;
      auto status = entry.symlink_status(error);
      if (error || !regular_resource_file(entry.path(), status))
        fail("recovery_required", "metadata cache file type");
      fs::remove(entry.path(), error);
      if (error)
        fail("recovery_required", "metadata cache reclamation failed");
    }
  }
  void configured() {
#ifndef GHIDRASQL_COLLECTION_PROJECTION_LAB
    fail("not_supported", "bucket metadata lab disabled");
#endif
    if (store.empty())
      fail("not_supported", "external collection workspace not configured");
  }
  void initialize_ledger() {
    ledger = store.parent_path() / "metadata-request-keys.sqlite";
    for (const char *suffix : {"", "-journal", "-wal", "-shm"}) {
      auto file = ledger;
      file += suffix;
      if (fs::is_symlink(fs::symlink_status(file)) ||
          (fs::exists(file) && !fs::is_regular_file(file)))
        fail("recovery_required", "metadata ledger file type");
    }
    Db org(store);
    exec(org.db, "CREATE TABLE IF NOT EXISTS metadata_request_ledger(identity "
                 "TEXT NOT NULL)");
    Stmt current(org.db, "SELECT identity FROM metadata_request_ledger");
    bool initialized = current.next();
    auto identity = initialized ? current.text(0) : unique();
    if (initialized && current.next())
      fail("recovery_required", "duplicate ledger identity");
    if (initialized && !fs::is_regular_file(ledger))
      fail("recovery_required", "initialized metadata ledger missing");
    if (!initialized && fs::exists(ledger))
      fail("recovery_required", "orphan metadata ledger requires recovery");
    attach(org.db, ledger, "request_keys");
    exec(org.db,
         "PRAGMA main.journal_mode=DELETE;PRAGMA main.synchronous=FULL;PRAGMA "
         "request_keys.journal_mode=DELETE;PRAGMA "
         "request_keys.synchronous=FULL;PRAGMA "
         "request_keys.max_page_count=32768");
    if (!initialized) {
      Tx tx(org.db);
      exec(org.db,
           "CREATE TABLE request_keys.identity(id TEXT NOT NULL,workspace TEXT "
           "NOT NULL,records INTEGER NOT NULL);CREATE TABLE "
           "request_keys.requests(partition_id TEXT NOT NULL,request_key TEXT "
           "NOT NULL,job_id TEXT NOT NULL UNIQUE,digest TEXT NOT "
           "NULL,result_kind TEXT,result_id TEXT UNIQUE,PRIMARY "
           "KEY(partition_id,request_key)) WITHOUT ROWID;"
           "CREATE TABLE request_keys.identifiers(id TEXT PRIMARY KEY,kind "
           "TEXT NOT NULL) WITHOUT ROWID");
      Stmt put(org.db, "INSERT INTO request_keys.identity VALUES(?1,?2,0)");
      put.text(1, identity);
      put.text(2, workspace);
      put.next();
      Stmt save(org.db, "INSERT INTO metadata_request_ledger VALUES(?1)");
      save.text(1, identity);
      save.next();
      tx.commit();
    }
    Stmt check(org.db, "SELECT id,workspace FROM request_keys.identity");
    if (!check.next() || check.text(0) != identity ||
        check.text(1) != workspace || check.next())
      fail("recovery_required", "metadata ledger identity mismatch");
    ledger_identity = identity;
    Stmt integrity(org.db, "PRAGMA request_keys.quick_check");
    if (!integrity.next() || integrity.text(0) != "ok" || integrity.next())
      fail("recovery_required", "metadata ledger corrupt");
    Stmt counts(org.db,
                "SELECT records,(SELECT count(*) FROM request_keys.requests),"
                "(SELECT count(*) FROM request_keys.identifiers),"
                "(SELECT count(*) FROM request_keys.requests WHERE result_id "
                "IS NOT NULL) "
                "FROM request_keys.identity");
    if (!counts.next() || counts.integer(0) < 0 ||
        counts.integer(0) > 1000000 || counts.integer(0) != counts.integer(1) ||
        counts.integer(2) != counts.integer(1) + counts.integer(3))
      fail("recovery_required", "metadata ledger record integrity");
  }
  void sweep() {
    auto n = now();
    for (auto i = trees.begin(); i != trees.end();)
      if (i->second->expires <= n)
        i = trees.erase(i);
      else
        ++i;
    for (auto i = sets.begin(); i != sets.end();)
      if (i->second->expires <= n)
        i = sets.erase(i);
      else
        ++i;
    for (auto i = plans.begin(); i != plans.end();)
      if (i->second->expires <= n)
        i = plans.erase(i);
      else
        ++i;
    for (auto i = jobs.begin(); i != jobs.end();)
      if (i->second->state != "publication_unknown" &&
          i->second->state != "queued" && i->second->state != "preparing" &&
          i->second->expires <= n)
        i = jobs.erase(i);
      else
        ++i;
  }
  Int owned() { return 2 * bytes(ledger) + files->owned(); }
  std::shared_ptr<BucketSet> get_set(const std::string &id) {
    auto i = sets.find(id);
    if (i == sets.end())
      fail("not_found", "bucket set");
    i->second->expires = now() + ttl;
    return i->second;
  }
  std::shared_ptr<BucketMetadataPlan> get_plan(const std::string &id) {
    auto i = plans.find(id);
    if (i == plans.end())
      fail("not_found", "metadata plan");
    i->second->expires = now() + ttl;
    return i->second;
  }
  std::shared_ptr<MetadataTreeResource> get_tree(const std::string &id,
                                                 const std::string &kind) {
    auto i = trees.find(id);
    if (i == trees.end() || i->second->kind != kind)
      fail("not_found", "metadata tree resource");
    auto r = i->second;
    if (r->blocked || (r->query && r->query->blocked))
      fail("recovery_required", "metadata tree cache outcome unavailable");
    r->expires = now() + ttl;
    return r;
  }
  void check(const std::shared_ptr<Job> &j, Int steps = 1) {
    if (j->cancel || now() >= j->expires.load())
      fail("cancelled", "metadata job cancelled/expired");
    if (now() >= j->deadline || (j->work += steps) > j->limits.steps)
      reason("resource_exhausted", "work_budget");
  }
  void snapshot_limits(const std::shared_ptr<Job> &j, Db &db) {
    auto room = workspace_limit - owned();
    auto bound = std::min({resource_limit, j->limits.scratch, room});
    if (bound < 131072)
      reason("resource_exhausted", "byte_limit");
    auto filename = sqlite3_db_filename(db.db, "main");
    if (!filename)
      fail("collection_store", "metadata reservation filename missing");
    auto path =
        fs::path(std::u8string(reinterpret_cast<const char8_t *>(filename)));
    files->reserve(path, bound);
    j->reserved_tree_file = path;
    exec(db.db, "PRAGMA journal_mode=OFF;PRAGMA synchronous=OFF;PRAGMA "
                "max_page_count=" +
                    std::to_string(bound / 4096));
  }
  MetadataTreeWork tree_work(const std::shared_ptr<Job> &j) {
    MetadataTreeWork w;
    w.store = store;
    w.job = j->job;
    w.workspace = workspace;
    w.partition = j->partition;
    w.version = j->expected;
    w.result_id = j->result_id;
    w.request = j->spec;
    w.input = j->tree_input;
    w.seed = j->tree_seed;
    w.output = j->tree_output;
    w.check = [this, j](Int n) { check(j, n); };
    w.scanned = [j] { ++j->scanned; };
    w.configure = [this, j](Db &db, bool shared) {
      std::lock_guard lock(mutex);
      if (!shared) {
        snapshot_limits(j, db);
        return;
      }
      auto query = j->tree_input->kind == "metadata_tree_query"
                       ? j->tree_input
                       : j->tree_input->query;
      auto existing = ResourceFiles::size(query->allocation.file);
      // Reserve the complete rollback journal and bounded new database growth.
      auto bound = std::min({resource_limit / 2, j->limits.scratch / 2,
                             (workspace_limit - owned() + existing) / 2,
                             existing + j->limits.growth});
      if (bound < existing || bound < 131072)
        reason("resource_exhausted", "byte_limit");
      files->reserve(query->allocation.file, 2 * bound);
      j->reserved_tree_file = query->allocation.file;
      exec(db.db, "PRAGMA journal_mode=DELETE;PRAGMA synchronous=FULL;PRAGMA "
                  "max_page_count=" +
                      std::to_string(bound / 4096));
    };
    return w;
  }
  void publish_tree(const std::shared_ptr<Job> &j) {
    auto r = j->tree_output;
    r->expires = now() + ttl;
    trees.emplace(r->id, r);
    j->total = r->count;
    j->state = "ready";
    j->error.clear();
    j->error_reason.clear();
  }
  void recover_tree(const std::shared_ptr<Job> &j) {
    if (j->state != "publication_unknown")
      return;
    auto w = tree_work(j);
    auto outcome = metadata_tree_recover(w);
    if (outcome == MetadataTreeRecovery::unavailable)
      return;
    if (outcome == MetadataTreeRecovery::committed) {
      try {
        publish_tree(j);
      } catch (...) {
        j->tree_output->uncertain = true;
        j->tree_output->query->blocked = true;
        throw;
      }
    } else {
      j->state = "error";
      j->error =
          "collection_store: original metadata tree publication rolled back";
      j->error_reason = "storage";
      j->result_id.clear();
    }
    j->phase = "complete";
    j->expires = now() + ttl;
    if (!j->reserved_tree_file.empty()) {
      files->unreserve(j->reserved_tree_file);
      j->reserved_tree_file.clear();
    }
    j->tree_input.reset();
    j->tree_seed.reset();
    j->tree_output.reset();
  }
  void tree_prepare(const std::shared_ptr<Job> &j) {
    if (j->op == "release") {
      std::lock_guard lock(mutex);
      check(j);
      if (j->tree_input->blocked ||
          (j->tree_input->query && j->tree_input->query->blocked))
        fail("recovery_required", "metadata tree cache outcome unavailable");
      trees.erase(str(j->spec["resource_id"]));
      j->state = "ready";
      return;
    }
    auto r = std::make_shared<MetadataTreeResource>();
    r->id = j->result_id;
    r->kind = j->result_kind;
    {
      std::lock_guard lock(mutex);
      j->tree_output = r;
      r->allocation = allocate(r->id);
    }
    auto w = tree_work(j);
    metadata_tree_prepare(w);
    // Hold the final metadata-only namespace fence through index publication.
    std::unique_ptr<Db> fence;
    std::unique_ptr<Tx> transaction;
    if (r->kind == "metadata_tree_index") {
      fence = std::make_unique<Db>(store, true);
      transaction = std::make_unique<Tx>(fence->db, false);
      namespace_at(fence->db, j->partition, j->expected);
    }
    std::lock_guard lock(mutex);
    // A committed shared-cache marker retains its original result even if
    // cancellation arrives after COMMIT acknowledgment.
    if (r->kind != "metadata_tree_view")
      check(j);
    if (r->kind != "metadata_tree_view" && owned() > workspace_limit)
      reason("resource_exhausted", "byte_limit");
    publish_tree(j);
  }
  std::string digest(const Job &j) {
    Hash h;
    h.domain("collection_metadata_request.v1");
    h.lp(j.partition);
    h.lp(std::to_string(j.expected));
    h.lp(j.request);
    h.lp(j.budget);
    return h.hex();
  }
  void start(const std::string &job, const std::string &partition,
             const std::string &key, const std::string &expected,
             const std::string &request, const std::string &budget,
             bool tree = false) {
    configured();
    auto b = parse(budget);
    auto j = std::make_shared<Job>(b);
    j->tree = tree;
    j->job = id(Json(job));
    j->partition = id(Json(partition));
    j->key = id(Json(key));
    j->expected = number(Json(expected));
    j->spec = parse(request);
    auto &s = j->spec;
    if (!s.is_object() || !s.contains("version") || !s.contains("op"))
      fail("invalid_argument", "metadata request fields");
    if (!tree && str(s.at("version")) != "collection_metadata_request.v1")
      fail("not_supported", "metadata request version");
    j->op = str(s.at("op"));
    if (tree) {
      j->result_kind = metadata_tree_validate(s);
    } else if (j->op == "capture_bucket_set") {
      shape(s, {"version", "op", "definition"});
      validate_definition(s["definition"]);
      j->result_kind = "bucket_set";
    } else if (j->op == "prepare_bucket_metadata_plan") {
      validate_prepare(s);
      j->result_kind = "metadata_plan";
    } else if (j->op == "release") {
      shape(s, {"version", "op", "resource_kind", "resource_id"});
      auto kind = str(s["resource_kind"]);
      if (kind != "bucket_set" && kind != "metadata_plan")
        fail("not_supported", "resource kind");
      id(s["resource_id"]);
    } else
      fail("not_supported", "metadata request op");
    j->request = s.dump();
    j->budget = b.dump();
    auto hash = digest(*j);
    std::lock_guard lock(mutex);
    sweep();
    Db keys(ledger, false, false);
    Stmt identity(keys.db, "SELECT id,workspace FROM identity");
    if (!identity.next() || identity.text(1) != workspace ||
        identity.text(0) != ledger_identity || identity.next())
      fail("recovery_required", "metadata ledger identity changed");
    Stmt old(keys.db, "SELECT job_id,digest FROM requests WHERE "
                      "partition_id=?1 AND request_key=?2");
    old.text(1, j->partition);
    old.text(2, j->key);
    if (old.next()) {
      if (old.text(1) != hash)
        fail("conflict", "idempotency request differs");
      auto live = jobs.find(old.text(0));
      if (live == jobs.end())
        fail("recovery_required", "original transient outcome unavailable");
      return;
    }
    if (files->blocked && j->op != "release")
      fail("recovery_required", "metadata cache cleanup failed");
    Int active = 0;
    for (auto &[k, v] : jobs)
      if (v->state == "queued" || v->state == "preparing" ||
          v->state == "publication_unknown")
        ++active;
    if (active >= 16)
      reason("resource_exhausted", "resource_quota");
    if (jobs.contains(job))
      fail("conflict", "job ID used");
    while (jobs.size() >= 128) {
      auto old = std::find_if(jobs.begin(), jobs.end(), [](const auto &item) {
        return item.second->state != "queued" &&
               item.second->state != "preparing" &&
               item.second->state != "publication_unknown";
      });
      if (old == jobs.end())
        reason("resource_exhausted", "resource_quota");
      jobs.erase(old);
    }
    if ((!tree && j->op != "release") || (tree && j->op == "prepare_index")) {
      Db org(store, true);
      Tx tx(org.db, false);
      namespace_at(org.db, j->partition, j->expected);
    }
    if (j->op == "prepare_bucket_metadata_plan") {
      j->input = get_set(str(s["bucket_set_id"]));
      if (j->input->partition != j->partition ||
          j->input->version != j->expected)
        fail("conflict", "bucket set namespace differs");
    }
    if (j->op == "capture_bucket_set" &&
        str(s["definition"]["op"]) == "groups_from_rows") {
      auto &d = s["definition"];
      j->groups = projections.pin_groups(str(d["selection_id"]),
                                         str(d["projection_id"]), j->partition,
                                         j->expected, str(d["source_context"]));
    }
    if (tree) {
      auto pin = [&](const char *field, const char *kind) {
        auto r = get_tree(str(s[field]), kind);
        if (r->workspace != workspace || r->partition != j->partition ||
            r->version != j->expected)
          fail("conflict", "metadata tree resource namespace differs");
        return r;
      };
      if (j->op == "prepare_query")
        j->tree_input = pin("index_id", "metadata_tree_index");
      if (j->op == "create_view") {
        j->tree_input = pin("query_id", "metadata_tree_query");
        if (!s["seed_view_id"].is_null()) {
          j->tree_seed = get_tree(str(s["seed_view_id"]), "metadata_tree_view");
          if (j->tree_seed->workspace != workspace ||
              j->tree_seed->partition != j->partition)
            fail("conflict", "metadata tree seed namespace differs");
        }
      }
      if (j->op == "expand_view")
        j->tree_input = pin("view_id", "metadata_tree_view");
      if (j->op == "release")
        j->tree_input = pin("resource_id", str(s["resource_kind"]).c_str());
      if (!j->result_kind.empty()) {
        Int reserved = 0;
        for (auto &[id, r] : trees)
          if (r->kind == j->result_kind)
            ++reserved;
        for (auto &[id, old] : jobs)
          if (old->tree && old->result_kind == j->result_kind &&
              (old->state == "queued" || old->state == "preparing" ||
               old->state == "publication_unknown"))
            ++reserved;
        if (reserved >= (j->result_kind == "metadata_tree_view" ? 16 : 8))
          reason("resource_exhausted", "resource_quota");
      }
    }
    if (!tree && j->op == "release") {
      if (str(s["resource_kind"]) == "bucket_set")
        j->input = get_set(str(s["resource_id"]));
      else
        j->release_plan = get_plan(str(s["resource_id"]));
      auto part = j->input ? j->input->partition : j->release_plan->partition;
      auto resource_version =
          j->input ? j->input->version : j->release_plan->version;
      if (part != j->partition || resource_version != j->expected)
        fail("conflict", "release resource partition/version differs");
    }
    if (!j->result_kind.empty())
      j->result_id =
          (j->result_kind == "bucket_set"            ? "bucket-set-"
           : j->result_kind == "metadata_plan"       ? "metadata-plan-"
           : j->result_kind == "metadata_tree_index" ? "metadata-tree-index-"
           : j->result_kind == "metadata_tree_query" ? "metadata-tree-query-"
                                                     : "metadata-tree-view-") +
          unique();
    exec(keys.db, "PRAGMA journal_mode=DELETE;PRAGMA synchronous=FULL;PRAGMA "
                  "max_page_count=32768");
    Tx tx(keys.db);
    Stmt count(keys.db, "SELECT records FROM identity");
    if (!count.next())
      fail("recovery_required", "ledger identity missing");
    if (count.integer(0) >= 1000000)
      reason("resource_exhausted", "resource_quota");
    // Reserve the ledger's worst rollback journal and a bounded B-tree split
    // before acceptance. Exhaustion never prunes request tombstones.
    if (2 * bytes(ledger) + 131072 > 256 * MiB || 131072 > j->limits.growth ||
        2 * bytes(ledger) + 131072 > j->limits.scratch ||
        owned() + 131072 > workspace_limit)
      reason("resource_exhausted", "byte_limit");
    Stmt identifier(keys.db, "INSERT INTO identifiers VALUES(?1,?2)");
    auto reserve_id = [&](const std::string &value, const std::string &kind) {
      identifier.text(1, value);
      identifier.text(2, kind);
      try {
        identifier.next();
      } catch (...) {
        if (sqlite3_errcode(keys.db) == SQLITE_CONSTRAINT)
          fail("conflict", "metadata identifier already reserved");
        throw;
      }
      identifier.reset();
    };
    reserve_id(j->job, "job");
    if (!j->result_id.empty())
      reserve_id(j->result_id, j->result_kind);
    Stmt put(keys.db, "INSERT INTO requests VALUES(?1,?2,?3,?4,?5,?6)");
    put.text(1, j->partition);
    put.text(2, j->key);
    put.text(3, j->job);
    put.text(4, hash);
    put.value(5, j->result_kind.empty() ? Json(nullptr) : Json(j->result_kind));
    put.value(6, j->result_id.empty() ? Json(nullptr) : Json(j->result_id));
    try {
      put.next();
    } catch (...) {
      if (sqlite3_errcode(keys.db) == SQLITE_CONSTRAINT)
        fail("conflict", "request/job/resource identity already reserved");
      throw;
    }
    exec(keys.db, "UPDATE identity SET records=records+1");
    tx.commit();
    j->rowid = static_cast<Int>(++sequence);
    j->expires = now() + ttl;
    jobs.emplace(job, j);
    queue.push_back(j);
    changed.notify_all();
  }
  std::uint64_t sequence = 0;
  void action(Int rowid, const std::string &command, bool tree = false) {
    configured();
    if (command != "cancel" && command != "release")
      fail("invalid_argument", "metadata job action");
    std::lock_guard lock(mutex);
    for (auto &[id, j] : jobs)
      if (j->rowid == rowid && j->tree == tree) {
        if (j->state == "publication_unknown") {
          if (command == "release")
            fail("recovery_required", "retain original unknown job");
          j->cancel = true;
          return;
        }
        bool active = j->state == "queued" || j->state == "preparing";
        if (command == "release") {
          if (active)
            fail("conflict", "observe terminal job before release");
          j->state = "released";
          j->result_id.clear();
          j->total = 0;
          j->expires = now() + ttl;
        } else if (active)
          j->cancel = true;
        return;
      }
    fail("not_found", "metadata job");
  }
  void capture(const std::shared_ptr<Job> &j) {
    auto r = std::make_shared<BucketSet>();
    r->id = j->result_id;
    r->partition = j->partition;
    r->version = j->expected;
    r->definition = j->spec["definition"].dump();
    auto &d = j->spec["definition"];
    auto op = str(d["op"]);
    auto en = str(d["enumeration"]);
    r->enumeration = en == "input"       ? "bucket_input_order.v1"
                     : en == "binary_id" ? "bucket_binary_id.v1"
                                         : "bucket_selection_order.v1";
    if (op == "groups_from_rows") {
      r->origin_projection = str(d["projection_id"]);
      r->origin_context = str(d["source_context"]);
    }
    r->allocation = allocate(r->id);
    Db out(r->allocation.file);
    {
      std::lock_guard lock(mutex);
      snapshot_limits(j, out);
    }
    exec(out.db, "CREATE TABLE members(member_rank INTEGER PRIMARY "
                 "KEY,bucket_id TEXT NOT NULL UNIQUE,group_key TEXT NOT "
                 "NULL,order_key TEXT NOT NULL,metadata_json TEXT NOT NULL)");
    std::exception_ptr error;
    Progress meter(out.db, [&](Int n) { check(j, n); }, error);
    auto body = [&] {
      Db org(store, true);
      Progress org_meter(org.db, [&](Int n) { check(j, n); }, error);
      Tx read(org.db, false);
      auto ns = namespace_at(org.db, j->partition, j->expected);
      Stmt count(org.db, "SELECT count(*) FROM buckets WHERE partition_id=?1 "
                         "AND state='live'");
      count.text(1, j->partition);
      count.next();
      if (count.integer(0) > 1000000)
        reason("resource_exhausted", "row_limit");
      Stmt insert(out.db, "INSERT INTO members VALUES(?1,?2,?3,?4,?5)");
      auto emit = [&](const std::string &bucket, const std::string &group,
                      const std::string &order, const std::string &metadata) {
        check(j);
        if (bucket == ns.second)
          fail("invalid_argument", "explicit root bucket");
        if (r->count >= 1000000)
          reason("resource_exhausted", "row_limit");
        insert.integer(1, r->count);
        insert.text(2, bucket);
        insert.text(3, group);
        insert.text(4, order);
        insert.text(5, metadata);
        insert.next();
        insert.reset();
        ++r->count;
        ++j->scanned;
      };
      Tx write(out.db);
      if (op == "keys" || op == "groups_from_rows") {
        Stmt point(org.db, "SELECT group_key,order_key,metadata,state FROM "
                           "buckets WHERE partition_id=?1 AND id=?2");
        Stmt seen(out.db, "SELECT 1 FROM members WHERE bucket_id=?1");
        auto one = [&](const std::string &bucket) {
          check(j);
          seen.text(1, bucket);
          bool duplicate = seen.next();
          seen.reset();
          if (duplicate)
            return;
          point.text(1, j->partition);
          point.text(2, bucket);
          if (!point.next() || point.text(3) != "live")
            fail("not_found", "selected bucket");
          emit(bucket, point.text(0), point.text(1), point.text(2));
          point.reset();
        };
        if (op == "keys") {
          if (en == "input")
            for (auto &k : d["bucket_ids"])
              one(str(k));
          else {
            std::set<std::string> keys;
            for (auto &k : d["bucket_ids"])
              keys.insert(str(k));
            for (auto &k : keys)
              one(k);
          }
        } else
          j->groups(one, [&] { check(j); }, [&](Int n) { j->scanned = n; });
      } else {
        Stmt scan(org.db,
                  "SELECT id,group_key,order_key,metadata FROM buckets WHERE "
                  "partition_id=?1 AND state='live' AND id<>?2" +
                      std::string(op == "group" ? " AND group_key=?3" : "") +
                      " ORDER BY id COLLATE BINARY");
        scan.text(1, j->partition);
        scan.text(2, ns.second);
        if (op == "group")
          scan.text(3, str(d["group_key"]));
        while (scan.next())
          emit(scan.text(0), scan.text(1), scan.text(2), scan.text(3));
      }
      write.commit();
    };
    try {
      body();
    } catch (...) {
      if (error)
        std::rethrow_exception(error);
      throw;
    }
    check(j);
    Db latest(store, true);
    Tx fence(latest.db, false);
    namespace_at(latest.db, j->partition, j->expected);
    std::lock_guard lock(mutex);
    check(j);
    sweep();
    if (sets.size() >= 8)
      reason("resource_exhausted", "resource_quota");
    if (owned() > workspace_limit)
      reason("resource_exhausted", "byte_limit");
    r->expires = now() + ttl;
    sets.emplace(r->id, r);
    j->total = r->count;
    j->state = "ready";
  }
  void prepare(const std::shared_ptr<Job> &j);
  void run() {
    for (;;) {
      std::shared_ptr<Job> j;
      {
        std::unique_lock lock(mutex);
        changed.wait_for(lock, std::chrono::milliseconds(100),
                         [&] { return stopping || !queue.empty(); });
        if (stopping && queue.empty())
          return;
        sweep();
        if (queue.empty())
          continue;
        j = queue.front();
        queue.pop_front();
        j->state = "preparing";
        j->phase = "preparing";
        j->deadline = now() + j->limits.timeout;
      }
      try {
        check(j);
        if (j->tree)
          tree_prepare(j);
        else if (j->op == "capture_bucket_set")
          capture(j);
        else if (j->op == "prepare_bucket_metadata_plan")
          prepare(j);
        else {
          std::lock_guard lock(mutex);
          check(j);
          auto &s = j->spec;
          if (str(s["resource_kind"]) == "bucket_set")
            sets.erase(str(s["resource_id"]));
          else
            plans.erase(str(s["resource_id"]));
          j->state = "ready";
        }
      } catch (const std::exception &e) {
        std::lock_guard lock(mutex);
        j->error = std::string(e.what()).substr(0, 2048);
        auto colon = j->error.find(':');
        auto c = j->error.substr(0, colon);
        auto detail = colon == std::string::npos ? std::string{}
                                                 : j->error.substr(colon + 2);
        bool stable = !detail.empty() && detail.size() <= 64 &&
                      std::all_of(detail.begin(), detail.end(), [](char c) {
                        return (c >= 'a' && c <= 'z') || c == '_' ||
                               (c >= '0' && c <= '9');
                      });
        j->error_reason = stable                    ? detail
                          : c == "collection_store" ? "storage"
                                                    : "";
        bool unknown = j->tree_output &&
                       (j->tree_output->uncertain || j->tree_output->committed);
        if (unknown) {
          j->tree_output->uncertain = true;
          j->tree_output->query->blocked = true;
        }
        j->state = unknown            ? "publication_unknown"
                   : c == "cancelled" ? "cancelled"
                   : c == "conflict"  ? "conflict"
                   : c == "source_context_changed" || c == "resolution_required"
                       ? "stale"
                   : c == "resource_exhausted" ? "resource_exhausted"
                                               : "error";
        if (unknown) {
          j->error =
              "recovery_required: metadata tree cache outcome unavailable";
          j->error_reason = "storage";
        } else
          j->result_id.clear();
      } catch (...) {
        std::lock_guard lock(mutex);
        bool unknown = j->tree_output &&
                       (j->tree_output->uncertain || j->tree_output->committed);
        if (unknown) {
          j->tree_output->uncertain = true;
          j->tree_output->query->blocked = true;
        }
        j->state = unknown ? "publication_unknown" : "error";
        j->error = "collection_store: unexpected metadata worker failure";
        j->error_reason = "storage";
        if (unknown)
          j->error =
              "recovery_required: metadata tree cache outcome unavailable";
        else
          j->result_id.clear();
      }
      {
        std::lock_guard lock(mutex);
        j->phase = j->state == "publication_unknown" ? "publication_unknown"
                                                     : "complete";
        j->expires = now() + ttl;
        j->input.reset();
        j->release_plan.reset();
        j->groups = {};
        if (j->state != "publication_unknown") {
          if (!j->reserved_tree_file.empty()) {
            files->unreserve(j->reserved_tree_file);
            j->reserved_tree_file.clear();
          }
          j->tree_input.reset();
          j->tree_seed.reset();
          j->tree_output.reset();
        }
      }
    }
  }
  static std::string required(const Args &a, int c) {
    auto i = a.find(c);
    if (i == a.end() || i->second.is_null())
      fail("invalid_argument", "required metadata equality input");
    return str(i->second);
  }
  Json current(const std::string &p, Int v) {
    try {
      Db db(store, true);
      Stmt s(db.db, "SELECT version FROM namespaces WHERE id=?1");
      s.text(1, p);
      if (s.next())
        return s.integer(0) == v ? 1 : 0;
    } catch (...) {
    }
    return nullptr;
  }
  std::vector<Row> read(int kind, const Args &a) {
    configured();
    std::unique_lock lock(mutex);
    sweep();
    if (kind == 13) {
      auto rid = id(Json(required(a, 10)));
      auto start = number(Json(required(a, 11)));
      auto limit = number(Json(required(a, 12)));
      auto view = get_tree(rid, "metadata_tree_view");
      // The immutable resource owns its storage and parent pins. No service
      // lock, namespace read or Source callback participates in the traversal.
      lock.unlock();
      auto values = metadata_tree_context_read(view, start, limit);
      std::vector<Row> rows;
      Int rowid = 0;
      for (auto &v : values)
        rows.push_back({++rowid, std::move(v)});
      return rows;
    }
    if (kind == 5) {
      auto p = id(Json(required(a, 6)));
      Db db(store, true);
      Tx tx(db.db, false);
      Stmt ns(db.db, "SELECT version,root FROM namespaces WHERE id=?1");
      ns.text(1, p);
      if (!ns.next())
        fail("not_found", "partition");
      Stmt count(db.db, "SELECT count(*) FROM buckets WHERE partition_id=?1 "
                        "AND state='live'");
      count.text(1, p);
      count.next();
      return {{1,
               {workspace, p, std::to_string(ns.integer(0)), ns.text(1),
                count.integer(0), nullptr}}};
    }
    if (kind >= 7) {
      auto rid = id(Json(required(a, visible[kind])));
      auto expected = kind == 7 || kind == 11 ? "metadata_tree_index"
                      : kind == 8             ? "metadata_tree_query"
                                              : "metadata_tree_view";
      auto r = get_tree(rid, expected);
      std::string bucket;
      Int start = 0, limit = 0;
      if (kind == 10) {
        start = number(Json(required(a, 15)));
        limit = number(Json(required(a, 16)));
      }
      if (kind == 11 || kind == 12)
        bucket = id(Json(required(a, visible[kind] + 1)));
      auto values =
          metadata_tree_read(kind, r, bucket, start, limit,
                             current(r->partition, r->version), wall() + ttl);
      std::vector<Row> rows;
      Int rowid = 0;
      for (auto &v : values)
        rows.push_back({++rowid, std::move(v)});
      return rows;
    }
    if (kind == 0 || kind == 6) {
      std::shared_ptr<Job> j;
      auto point = a.find(18);
      if (point == a.end())
        point = a.find(0);
      if (point != a.end()) {
        if (a.contains(19) || a.contains(20))
          fail("invalid_argument", "choose job ID or idempotency lookup");
        auto i = jobs.find(id(point->second));
        if (i != jobs.end())
          j = i->second;
      } else {
        auto p = id(Json(required(a, 19))), k = id(Json(required(a, 20)));
        for (auto &[name, candidate] : jobs)
          if (candidate->partition == p && candidate->key == k) {
            j = candidate;
            break;
          }
      }
      if (!j || j->tree != (kind == 6))
        return {};
      if (j->tree)
        recover_tree(j);
      j->expires = now() + ttl;
      bool ready = j->state == "ready" && !j->result_id.empty();
      auto code = j->error.empty()
                      ? Json(nullptr)
                      : Json(j->error.substr(0, j->error.find(':')));
      return {
          {j->rowid,
           {j->job, j->partition, j->key, std::to_string(j->expected),
            j->request, j->budget, "", j->state, j->phase, j->scanned.load(),
            ready ? "exact" : "unknown", ready ? Json(j->total) : Json(nullptr),
            j->tree ? ready ? Json(j->result_kind) : Json(nullptr)
            : ready && j->result_kind == "bucket_set" ? Json(j->result_id)
                                                      : Json(nullptr),
            j->tree ? ready ? Json(j->result_id) : Json(nullptr)
            : ready && j->result_kind == "metadata_plan" ? Json(j->result_id)
                                                         : Json(nullptr),
            code,
            j->error_reason.empty() ? Json(nullptr) : Json(j->error_reason),
            j->error.empty() ? Json(nullptr) : Json(j->error), wall() + ttl}}};
    }
    bool is_set = kind == 1 || kind == 2;
    auto rid = id(Json(required(a, visible[kind])));
    std::shared_ptr<BucketSet> set;
    std::shared_ptr<BucketMetadataPlan> plan;
    if (is_set)
      set = get_set(rid);
    else
      plan = get_plan(rid);
    auto part = is_set ? set->partition : plan->partition;
    auto v = is_set ? set->version : plan->version;
    if (kind == 1)
      return {{1,
               {set->id, part, std::to_string(v), set->definition,
                set->enumeration, "ready", "exact", set->count,
                set->origin_projection.empty() ? Json(nullptr)
                                               : Json(set->origin_projection),
                set->origin_context.empty() ? Json(nullptr)
                                            : Json(set->origin_context),
                current(part, v), nullptr, wall() + ttl}}};
    if (kind == 3)
      return {{1,
               {plan->id, part, std::to_string(v), plan->set_id, plan->request,
                plan->hash, plan->registry_hash, "ready", "exact",
                plan->selected, plan->effective, plan->changed,
                current(part, v), nullptr, wall() + ttl}}};
    auto start = number(Json(required(a, visible[kind] + 1))),
         limit = number(Json(required(a, visible[kind] + 2)));
    if (limit < 1 || limit > 4096)
      fail("invalid_argument", "window limit1..4096");
    Db db(is_set ? set->allocation.file : plan->allocation.file, true);
    Stmt scan(
        db.db,
        is_set
            ? "SELECT member_rank,bucket_id,group_key,order_key,metadata_json "
              "FROM members WHERE member_rank>=?1 ORDER BY member_rank LIMIT ?2"
            : "SELECT "
              "member_rank,patch_kind,bucket_id,before_group_key,before_order_"
              "key,before_metadata_json,after_group_key,after_order_key,after_"
              "metadata_json FROM patches WHERE member_rank>=?1 ORDER BY "
              "member_rank LIMIT ?2");
    scan.integer(1, start);
    scan.integer(2, limit);
    std::vector<Row> result;
    Int payload = 0;
    while (scan.next()) {
      Row row{scan.integer(0) + 1, {}};
      for (int c = 0; c < (is_set ? 5 : 9); ++c) {
        auto cell = scan.value(c);
        if (cell.is_string())
          payload += cell.get_ref<const std::string &>().size();
        else if (cell.is_number_integer())
          payload += sizeof(Int);
        row.values.push_back(std::move(cell));
      }
      row.values.push_back(part);
      row.values.push_back(std::to_string(v));
      payload += part.size() + std::to_string(v).size();
      if (payload > 32 * MiB)
        reason("resource_exhausted", "byte_limit");
      result.push_back(std::move(row));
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
               (t->module->kind == 0 || t->module->kind == 6) &&
                   c.iColumn == 0) &&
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
        if ((t->module->kind != 0 && t->module->kind != 6) || argc == 1)
          fail("read_only", "collection relation/delete");
        auto value = [&](int col) {
          auto *p = sqlite3_value_text(argv[col + 2]);
          return p ? std::string(reinterpret_cast<const char *>(p),
                                 sqlite3_value_bytes(argv[col + 2]))
                   : std::string{};
        };
        if (sqlite3_value_type(argv[0]) == SQLITE_NULL) {
          if (argc != columns[0] + 2)
            fail("invalid_argument", "collection INSERT arity");
          for (int i = 7; i < columns[0]; ++i)
            if (sqlite3_value_type(argv[i + 2]) != SQLITE_NULL)
              fail("read_only", "collection output/hidden column");
          if (value(6) != "start")
            fail("invalid_argument", "INSERT action=start required");
          t->module->owner->start(value(0), value(1), value(2), value(3),
                                  value(4), value(5), t->module->kind == 6);
          *out = 0;
        } else {
          if (sqlite3_value_int64(argv[0]) != sqlite3_value_int64(argv[1]))
            fail("read_only", "job rowid");
          for (int i = 0; i < columns[0]; ++i)
            if (i != 6 && !sqlite3_value_nochange(argv[i + 2]))
              fail("read_only", "only job action is writable");
          t->module->owner->action(sqlite3_value_int64(argv[0]), value(6),
                                   t->module->kind == 6);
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
void BucketMetadataService::Impl::prepare(const std::shared_ptr<Job> &j) {
  auto p = std::make_shared<BucketMetadataPlan>();
  p->id = j->result_id;
  p->partition = j->partition;
  p->workspace = workspace;
  p->version = j->expected;
  p->set_id = j->input->id;
  p->definition = j->input->definition;
  p->enumeration = j->input->enumeration;
  p->request = j->request;
  p->selected = j->input->count;
  p->allocation = allocate(p->id);
  Db db(p->allocation.file);
  {
    std::lock_guard lock(mutex);
    snapshot_limits(j, db);
  }
  exec(db.db, "CREATE TABLE graph(id TEXT PRIMARY KEY,group_key TEXT NOT "
              "NULL,order_key TEXT NOT NULL,metadata TEXT NOT NULL);"
              "CREATE INDEX graph_parents ON graph(group_key,order_key,id);"
              "CREATE TABLE original(id TEXT PRIMARY KEY,group_key TEXT NOT "
              "NULL,order_key TEXT NOT NULL,metadata TEXT NOT NULL);"
              "CREATE TABLE registry(index_id TEXT PRIMARY KEY,profile TEXT "
              "NOT NULL,version INTEGER NOT NULL);"
              "CREATE TABLE selected(member_rank INTEGER PRIMARY KEY,bucket_id "
              "TEXT UNIQUE NOT NULL,group_key TEXT NOT NULL,order_key TEXT NOT "
              "NULL,metadata_json TEXT NOT NULL);"
              "CREATE TABLE effective(member_rank INTEGER PRIMARY "
              "KEY,bucket_id TEXT UNIQUE NOT NULL);"
              "CREATE TABLE targets(bucket_id TEXT PRIMARY KEY);"
              "CREATE TABLE patches(member_rank INTEGER PRIMARY KEY,patch_kind "
              "TEXT NOT NULL,bucket_id TEXT UNIQUE NOT NULL,before_group_key "
              "TEXT,before_order_key TEXT,before_metadata_json "
              "TEXT,after_group_key TEXT NOT NULL,after_order_key TEXT NOT "
              "NULL,after_metadata_json TEXT NOT NULL)");
  std::exception_ptr error;
  Progress meter(db.db, [&](Int n) { check(j, n); }, error);
  std::string root;
  try {
    // Copy only bounded metadata under the organization read transaction. All
    // graph, label and ordering work happens after releasing that transaction.
    {
      Db org(store, true);
      Progress org_meter(org.db, [&](Int n) { check(j, n); }, error);
      Tx read(org.db, false);
      root = namespace_at(org.db, j->partition, j->expected).second;
      p->registry_hash = collection_registry_hash(org.db, j->partition);
      Stmt registry(
          org.db, "SELECT index_id,profile,version FROM metadata_indexes WHERE "
                  "partition_id=?1 AND state='ready' ORDER BY index_id");
      registry.text(1, j->partition);
      Stmt put_registry(db.db, "INSERT INTO registry VALUES(?1,?2,?3)");
      while (registry.next()) {
        if (registry.integer(2) != j->expected)
          reason("conflict", "index_registry_changed");
        for (int c = 0; c < 3; ++c)
          put_registry.value(c + 1, registry.value(c));
        put_registry.next();
        put_registry.reset();
      }
      Tx write(db.db);
      Stmt rows(org.db, "SELECT id,group_key,order_key,metadata FROM buckets "
                        "WHERE partition_id=?1 AND state='live' ORDER BY id");
      rows.text(1, j->partition);
      Stmt insert(db.db, "INSERT INTO graph VALUES(?1,?2,?3,?4)");
      Int count = 0;
      while (rows.next()) {
        check(j);
        if (++count > 1000000)
          reason("resource_exhausted", "row_limit");
        id(Json(rows.text(0)));
        id(Json(rows.text(1)));
        id(Json(rows.text(2)));
        for (int c = 0; c < 4; ++c)
          insert.text(c + 1, rows.text(c));
        insert.next();
        insert.reset();
        ++j->scanned;
      }
      Stmt exists(org.db,
                  "SELECT 1 FROM buckets WHERE partition_id=?1 AND id=?2");
      for (auto &patch : j->spec["metadata"])
        if (str(patch["op"]) == "register") {
          exists.text(1, j->partition);
          exists.text(2, str(patch["bucket_id"]));
          if (exists.next())
            fail("conflict", "bucket UUID already registered/retired");
          exists.reset();
        }
      write.commit();
    }
    exec(db.db, "INSERT INTO original SELECT * FROM graph");
    attach(db.db, j->input->allocation.file, "bucket_input");
    Tx working(db.db);
    exec(db.db, "INSERT INTO selected SELECT * FROM bucket_input.members");
    {
      Stmt mismatch(
          db.db,
          "SELECT 1 FROM selected s LEFT JOIN graph g ON g.id=s.bucket_id "
          "WHERE g.id IS NULL OR g.group_key<>s.group_key OR "
          "g.order_key<>s.order_key OR g.metadata<>s.metadata_json LIMIT 1");
      if (mismatch.next())
        fail("conflict", "bucket set metadata differs");
    }
    Stmt target(db.db, "INSERT INTO targets VALUES(?1)");
    auto mark = [&](const std::string &b) {
      if (b == root)
        return;
      target.text(1, b);
      target.next();
      target.reset();
    };
    Stmt selected(db.db, "SELECT 1 FROM selected WHERE bucket_id=?1"),
        get(db.db,
            "SELECT group_key,order_key,metadata FROM graph WHERE id=?1"),
        insert(db.db, "INSERT INTO graph VALUES(?1,?2,?3,?4)"),
        replace(db.db, "UPDATE graph SET group_key=?2,order_key=?3,metadata=?4 "
                       "WHERE id=?1");
    for (auto &patch : j->spec["metadata"]) {
      check(j);
      auto b = str(patch["bucket_id"]);
      selected.text(1, b);
      if (selected.next())
        fail("invalid_argument", "fixed patch overlaps selected bucket");
      selected.reset();
      bool registration = str(patch["op"]) == "register";
      get.text(1, b);
      bool exists = get.next();
      if (!registration && !exists)
        fail("not_found", "fixed replace bucket");
      if (b == root && (get.text(0) != str(patch["group_key"]) ||
                        get.text(1) != str(patch["order_key"])))
        fail("invalid_argument", "root group/order immutable");
      get.reset();
      auto &put = registration ? insert : replace;
      put.text(1, b);
      put.text(2, str(patch["group_key"]));
      put.text(3, str(patch["order_key"]));
      put.text(4, patch["metadata"].dump());
      put.next();
      put.reset();
      mark(b);
    }
    {
      Stmt count(db.db, "SELECT count(*) FROM graph");
      count.next();
      if (count.integer(0) > 1000000)
        reason("resource_exhausted", "row_limit");
    }
    auto destination = str(j->spec["transform"]["destination_bucket_id"]);
    get.text(1, destination);
    if (!get.next())
      fail("not_found", "destination bucket");
    get.reset();
    // Ancestor policy is evaluated against the captured hierarchy. It is
    // independent of the order in which final patches will be published.
    Stmt seed(
        db.db,
        "SELECT member_rank,bucket_id FROM selected ORDER BY member_rank"),
        parent(db.db, "SELECT group_key FROM original WHERE id=?1"),
        is_selected(db.db, "SELECT 1 FROM selected WHERE bucket_id=?1"),
        eff(db.db, "INSERT INTO effective VALUES(?1,?2)");
    auto overlap = str(j->spec["transform"]["overlap"]);
    while (seed.next()) {
      check(j);
      auto b = seed.text(1), ancestor = b;
      bool dominated = false;
      std::set<std::string> path;
      for (int depth = 0; ancestor != root; ++depth) {
        check(j);
        if (depth >= 256)
          reason("invalid_argument", "hierarchy_depth");
        if (!path.insert(ancestor).second)
          reason("invalid_argument", "hierarchy_cycle");
        parent.text(1, ancestor);
        if (!parent.next())
          reason("invalid_argument", "hierarchy_parent");
        ancestor = parent.text(0);
        parent.reset();
        is_selected.text(1, ancestor);
        bool found = is_selected.next();
        is_selected.reset();
        if (found) {
          dominated = true;
          if (overlap == "reject")
            reason("invalid_argument", "ancestor_overlap");
        }
      }
      if (dominated && overlap == "ancestors_dominate")
        continue;
      eff.integer(1, p->effective++);
      eff.text(2, b);
      eff.next();
      eff.reset();
      mark(b);
    }
    // Surviving siblings alone determine the append tail, including fixed
    // registrations/replacements. Effective same-parent members reappend.
    Stmt tail(db.db, "SELECT order_key FROM graph WHERE group_key=?1 AND "
                     "id<>?2 AND id NOT IN (SELECT bucket_id FROM effective) "
                     "ORDER BY order_key DESC,id DESC LIMIT 1");
    tail.text(1, destination);
    tail.text(2, root);
    std::string order = tail.next() ? tail.text(0) : std::string{};
    if (!order.empty())
      id(Json(order));
    Stmt move(db.db, "UPDATE graph SET group_key=?2,order_key=?3 WHERE id=?1"),
        moves(db.db, "SELECT bucket_id FROM effective ORDER BY member_rank");
    while (moves.next()) {
      check(j);
      order = order.empty() ? "-" : successor(order);
      move.text(1, moves.text(0));
      move.text(2, destination);
      move.text(3, order);
      move.next();
      move.reset();
    }
    // Validate the complete final graph with a bounded-depth root traversal.
    // Missing-parent and disconnected-cycle checks do not recurse forever.
    Stmt invalid(db.db,
                 "SELECT 1 FROM graph g LEFT JOIN graph p ON p.id=g.group_key "
                 "WHERE g.id<>?1 AND (p.id IS NULL OR p.id=g.id) LIMIT 1");
    invalid.text(1, root);
    if (invalid.next())
      reason("invalid_argument", "hierarchy_parent");
    exec(db.db,
         "CREATE TABLE graph_depth(id TEXT PRIMARY KEY,depth INTEGER NOT "
         "NULL);CREATE INDEX graph_depth_levels ON graph_depth(depth,id)");
    Stmt root_depth(db.db, "INSERT INTO graph_depth VALUES(?1,0)");
    root_depth.text(1, root);
    root_depth.next();
    // Stream indexed frontiers. INSERT SELECT from its own target may spool
    // an entire broad level in SQLite temp memory before inserting any row.
    Stmt frontier(db.db, "SELECT id FROM graph_depth WHERE depth=?1"),
        children(db.db, "SELECT id FROM graph WHERE group_key=?1 AND id<>?2"),
        put_depth(db.db, "INSERT INTO graph_depth VALUES(?1,?2)");
    for (Int depth = 0; depth <= 256; ++depth) {
      check(j);
      Int added = 0;
      frontier.integer(1, depth);
      while (frontier.next()) {
        check(j);
        children.text(1, frontier.text(0));
        children.text(2, root);
        while (children.next()) {
          check(j);
          if (depth == 256)
            reason("invalid_argument", "hierarchy_depth");
          put_depth.text(1, children.text(0));
          put_depth.integer(2, depth + 1);
          put_depth.next();
          put_depth.reset();
          ++added;
        }
        children.reset();
      }
      frontier.reset();
      if (!added)
        break;
    }
    Stmt depths(db.db, "SELECT count(*) FROM graph_depth"),
        total(db.db, "SELECT count(*) FROM graph");
    depths.next();
    total.next();
    if (depths.integer(0) != total.integer(0))
      reason("invalid_argument", "hierarchy_cycle");
    // Label validation is scoped to affected target-parent groups. Existing
    // unrelated duplicates remain valid; target no-ops still participate.
    exec(db.db, "CREATE TABLE checked_labels(bucket_id TEXT PRIMARY "
                "KEY,group_key TEXT NOT NULL,label TEXT NOT NULL);CREATE INDEX "
                "checked_pair ON checked_labels(group_key,label,bucket_id)");
    exec(db.db, "CREATE TABLE target_parents(id TEXT PRIMARY KEY);INSERT OR "
                "IGNORE INTO target_parents SELECT g.group_key FROM graph g "
                "JOIN targets t ON t.bucket_id=g.id");
    Stmt labels(db.db, "SELECT g.id,g.group_key,g.metadata FROM graph g JOIN "
                       "target_parents p ON p.id=g.group_key WHERE g.id<>?1");
    labels.text(1, root);
    Stmt labelput(db.db, "INSERT INTO checked_labels VALUES(?1,?2,?3)");
    while (labels.next()) {
      check(j);
      labelput.text(1, labels.text(0));
      labelput.text(2, labels.text(1));
      labelput.text(3, collection_metadata_label(Json::parse(labels.text(2)),
                                                 Json::array({"name"})));
      labelput.next();
      labelput.reset();
    }
    if (str(j->spec["validation"]["labels"]["duplicates"]) == "reject") {
      Stmt collision(
          db.db,
          "SELECT 1 FROM checked_labels l JOIN targets t ON "
          "t.bucket_id=l.bucket_id WHERE (SELECT count(*) FROM checked_labels "
          "x WHERE x.group_key=l.group_key AND x.label=l.label)>1 LIMIT 1");
      if (collision.next())
        reason("conflict", "label_collision");
    }
    Stmt profiles(db.db, "SELECT profile FROM registry ORDER BY index_id");
    while (profiles.next()) {
      auto profile = Json::parse(profiles.text(0));
      collection_metadata_profile(profile);
      Stmt all(db.db, "SELECT metadata FROM graph");
      while (all.next()) {
        check(j);
        collection_metadata_label(Json::parse(all.text(0)), profile["path"]);
      }
    }
    Stmt patch(db.db, "INSERT INTO patches VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)"),
        before(db.db,
               "SELECT group_key,order_key,metadata FROM original WHERE id=?1");
    auto diff = [&](const std::string &b) {
      check(j);
      get.text(1, b);
      if (!get.next())
        fail("collection_store", "final bucket missing");
      before.text(1, b);
      bool existed = before.next();
      bool changed = !existed || before.text(0) != get.text(0) ||
                     before.text(1) != get.text(1) ||
                     before.text(2) != get.text(2);
      if (changed) {
        patch.integer(1, p->changed++);
        patch.text(2, existed ? "replace" : "register");
        patch.text(3, b);
        for (int c = 0; c < 3; ++c) {
          patch.value(c + 4, existed ? Json(before.text(c)) : Json(nullptr));
          patch.text(c + 7, get.text(c));
        }
        patch.next();
        patch.reset();
      }
      get.reset();
      before.reset();
    };
    for (auto &fixed : j->spec["metadata"])
      diff(str(fixed["bucket_id"]));
    moves.reset();
    while (moves.next())
      diff(moves.text(0));
    check(j);
    p->hash = plan_hash(*p, db.db, [&] { check(j); });
    working.commit();
    Db latest(store, true);
    Tx read(latest.db, false);
    namespace_at(latest.db, j->partition, j->expected);
    if (collection_registry_hash(latest.db, j->partition) != p->registry_hash)
      reason("conflict", "index_registry_changed");
    std::lock_guard lock(mutex);
    check(j);
    sweep();
    if (plans.size() >= 8)
      reason("resource_exhausted", "resource_quota");
    if (owned() > workspace_limit)
      reason("resource_exhausted", "byte_limit");
    p->expires = now() + ttl;
    plans.emplace(p->id, p);
    j->total = p->changed;
    j->state = "ready";
  } catch (...) {
    if (error)
      std::rethrow_exception(error);
    throw;
  }
}
void collection_plan_publish(sqlite3 *db, const BucketMetadataPlan &p,
                             const std::function<void()> &check) {
  if (collection_registry_hash(db, p.partition) != p.registry_hash)
    reason("conflict", "index_registry_changed");
  if (plan_hash(p, db, check, "metadata_plan.") != p.hash)
    fail("conflict", "plan content/hash differs");
  Stmt scan(db, "SELECT "
                "patch_kind,bucket_id,before_group_key,before_order_key,before_"
                "metadata_json,after_group_key,after_order_key,after_metadata_"
                "json FROM metadata_plan.patches ORDER BY member_rank"),
      get(db, "SELECT group_key,order_key,metadata,state FROM buckets WHERE "
              "partition_id=?1 AND id=?2"),
      insert(
          db,
          "INSERT INTO buckets(partition_id,id,group_key,order_key,metadata) "
          "VALUES(?1,?2,?3,?4,?5)"),
      update(db, "UPDATE buckets SET group_key=?3,order_key=?4,metadata=?5 "
                 "WHERE partition_id=?1 AND id=?2"),
      count(db,
            "UPDATE namespaces SET bucket_count=bucket_count+1 WHERE id=?1");
  Int changed = 0;
  while (scan.next()) {
    check();
    auto b = scan.text(1);
    bool registration = scan.text(0) == "register";
    get.text(1, p.partition);
    get.text(2, b);
    bool exists = get.next();
    if (registration
            ? exists
            : (!exists || get.text(3) != "live" ||
               get.text(0) != scan.text(2) || get.text(1) != scan.text(3) ||
               get.text(2) != scan.text(4)))
      fail("conflict", "plan before image differs");
    get.reset();
    auto &put = registration ? insert : update;
    put.text(1, p.partition);
    put.text(2, b);
    for (int c = 0; c < 3; ++c)
      put.text(c + 3, scan.text(c + 5));
    put.next();
    put.reset();
    if (registration) {
      count.text(1, p.partition);
      count.next();
      count.reset();
    }
    ++changed;
  }
  if (changed != p.changed)
    fail("collection_store", "plan count differs");
}
void collection_plan_maintain(sqlite3 *db, const std::string &partition,
                              Int version, const std::function<void()> &check) {
  // The common maintainer is invoked with one bounded patch at a time. Index
  // coverage is published by this same transaction, including empty plans.
  Stmt scan(db,
            "SELECT bucket_id FROM metadata_plan.patches ORDER BY member_rank");
  while (scan.next()) {
    check();
    collection_metadata_maintain(
        db, partition, version,
        Json::array({Json{{"bucket_id", scan.text(0)}}}), check);
  }
  collection_metadata_maintain(db, partition, version, Json::array(), check);
}

BucketMetadataService::BucketMetadataService(std::filesystem::path p,
                                             std::string w, Allocate a,
                                             CollectionProjectionService &proj,
                                             std::int64_t ttl)
    : impl_(std::make_shared<Impl>(std::move(p), std::move(w), std::move(a),
                                   proj, ttl)) {}
BucketMetadataService::~BucketMetadataService() { impl_->shutdown(); }
std::shared_ptr<const BucketMetadataPlan>
BucketMetadataService::pin_plan(const std::string &id,
                                const std::string &partition, std::int64_t v,
                                const std::string &hash) {
  impl_->configured();
  std::lock_guard lock(impl_->mutex);
  impl_->sweep();
  auto p = impl_->get_plan(id);
  if (p->partition != partition || p->version != v || p->hash != hash)
    collection_detail::fail("conflict", "plan namespace/hash differs");
  return p;
}
void BucketMetadataService::register_tables(xsql::Database &db) {
  static const sqlite3_module module = Impl::module();
  const char *names[] = {"collection_metadata_jobs",
                         "collection_bucket_sets",
                         "collection_bucket_set_rows",
                         "collection_metadata_plans",
                         "collection_metadata_plan_rows",
                         "collection_metadata_tree_namespaces",
                         "collection_metadata_tree_jobs",
                         "collection_metadata_tree_indexes",
                         "collection_metadata_tree_queries",
                         "collection_metadata_tree_views",
                         "collection_metadata_tree_rows",
                         "collection_metadata_tree_groups",
                         "collection_metadata_tree_locations",
                         "collection_metadata_tree_row_contexts"};
  for (int i = 0; i < 14; ++i) {
    auto *aux = new Impl::Module{impl_, i};
    auto name = std::string(names[i]) + "_module";
    if (!db.register_sqlite_module(
            name.c_str(), &module, aux,
            [](void *p) { delete static_cast<Impl::Module *>(p); },
            i == 0 || i == 6, false,
            i == 0 || i == 6 ? std::vector<std::string>{"action"}
                             : std::vector<std::string>{}) ||
        !db.create_table(names[i], name.c_str()))
      collection_detail::fail("collection_store",
                              "metadata module registration");
  }
}
} // namespace ghidrasql
