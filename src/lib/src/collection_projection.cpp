// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#include "internal/collection_projection.hpp"
#include "internal/collection_metadata.hpp"
#include "internal/collection_sqlite.hpp"
#include "internal/projection_data.hpp"
#include "internal/projection_rank.hpp"
#include "internal/function_entry_scope.hpp"
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <deque>
#include <iomanip>
#include <map>
#include <mutex>
#include <random>
#include <sstream>
#include <thread>
#include <xsql/database.hpp>
namespace ghidrasql {
namespace {
using namespace collection_detail;
namespace fs = std::filesystem;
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
        steps > 1000000000000LL || memory < 16777216 || memory > 268435456 ||
        growth < 4096 || growth > 68719476736LL || scratch < 65536 ||
        scratch > 137438953472LL)
      fail("invalid_argument", "budget outside supported limits");
  }
};
struct Projection : ProjectionData {
  std::atomic<Int> expires{0};
  Int gc_scratch = 0;
  std::atomic<bool> needs_gc{false};
  std::mutex retired_mutex;
  std::vector<Int> retired_roots;
  Projection() { retired_roots.reserve(128); }
};
struct RetiredRoots {
  std::shared_ptr<Projection> projection;
  std::vector<Int> roots;
  bool committed = false;
  explicit RetiredRoots(std::shared_ptr<Projection> p)
      : projection(std::move(p)) {
    roots.reserve(128);
    std::lock_guard lock(projection->retired_mutex);
    roots.assign(projection->retired_roots.begin(),
                 projection->retired_roots.end());
    projection->retired_roots.clear();
  }
  ~RetiredRoots() {
    if (!committed) {
      std::lock_guard lock(projection->retired_mutex);
      projection->retired_roots.insert(projection->retired_roots.end(),
                                       roots.begin(), roots.end());
    }
  }
};
struct Root {
  std::shared_ptr<Projection> projection;
  QueryResourceAllocation allocation;
  Int id = 0, version = 1;
  std::atomic<Int> expires{0};
  bool default_expanded = false;
  const fs::path &rank_file() const { return projection->allocation.file; }
  ~Root() {
    if (!id || !projection)
      return;
    std::lock_guard lock(projection->retired_mutex);
    projection->retired_roots.push_back(id);
    projection->needs_gc = true;
  }
};
// Keep rank access explicit even while legacy roots still use their structural
// file. A retained root, rather than the current view HEAD, selects rank storage.
// Payload statements and attached facts always stay on the structural connection.
struct RankRead {
  std::unique_ptr<Db> file;
  std::unique_ptr<Progress> progress;
  sqlite3 *db;
  RankRead(const std::shared_ptr<Root> &root, sqlite3 *structural)
      : db(structural) {
    if (root && root->rank_file() != root->projection->allocation.file) {
      file = std::make_unique<Db>(root->rank_file(), true, false);
      db = file->db;
    }
  }
  void meter(std::function<void(Int)> check, std::exception_ptr &error) {
    if (file)
      progress = std::make_unique<Progress>(db, std::move(check), error);
  }
};
struct View {
  std::string id;
  std::shared_ptr<Root> head;
};
struct Selection {
  std::string id, op, definition, enumeration = "unordered.v1",
                                  traversal = "preorder";
  std::shared_ptr<Projection> projection;
  std::shared_ptr<Root> root;
  std::shared_ptr<Selection> left, right;
  std::vector<std::pair<Int, Int>> ranges;
  std::set<std::pair<std::string, std::string>> keys;
  std::vector<std::pair<std::string, std::string>> ordered_keys;
  struct Run {
    Int first, last;
    bool reverse;
    std::vector<std::pair<Int, Int>> mask;
    Run(Int lo, Int hi, bool rev) : first(lo), last(hi), reverse(rev) {}
  };
  std::vector<Run> ordered_runs;
  QueryResourceAllocation allocation;
  Int rows = -1, entries = -1, groups = -1, rowid = 0;
  std::atomic<Int> expires{0};
};
void selection_dag(const std::shared_ptr<Selection> &root) {
  std::map<const Selection *, int> heights;
  std::function<int(const std::shared_ptr<Selection> &)> visit =
      [&](const auto &s) -> int {
    if (!s)
      return 0;
    auto old = heights.find(s.get());
    if (old != heights.end())
      return old->second;
    if (heights.size() >= 64)
      fail("resource_exhausted", "selection DAG nodes64");
    heights.emplace(s.get(), 0);
    int height = 1 + std::max(visit(s->left), visit(s->right));
    if (height > 16)
      fail("resource_exhausted", "selection DAG depth16");
    heights[s.get()] = height;
    return height;
  };
  visit(root);
}
struct Job {
  std::string id, key, request, budget, op, state = "queued", phase = "queued",
                                            error;
  Json spec;
  Limits limits;
  std::atomic<bool> cancel{false};
  std::exception_ptr sqlite_error;
  Int rowid = 0, expires = 0, deadline = 0, work = 0;
  std::atomic<Int> entries{0}, groups{0};
  std::shared_ptr<Projection> projection;
  std::shared_ptr<Root> root;
  std::shared_ptr<Selection> selection;
  std::shared_ptr<const QuerySnapshot> query;
  std::string result_projection, result_view, result_set, result_selection,
      result_index;
  Int result_version = 0;
  Job(Json b) : limits(b) {}
};
struct Row {
  Int rowid = 0;
  std::vector<Json> values;
};
using Args = std::map<int, Json>;
// Schema constants are defined below the service implementation.
struct Schema {
  const char *name;
  std::vector<std::string> columns;
  int visible;
  std::string sql;
};
const std::vector<Schema> &schemas();
std::optional<std::string> optional(const Args &a, int n) {
  auto i = a.find(n);
  if (i == a.end() || i->second.is_null())
    return {};
  return str(i->second);
}
std::string required(const Args &a, int n) {
  auto v = optional(a, n);
  if (!v)
    fail("invalid_argument", "required hidden equality input missing");
  return *v;
}
Int integer(const Args &a, int n) { return number(Json(required(a, n))); }
std::pair<Int, Int> window(const Args &a, int start, int limit) {
  auto s = integer(a, start), n = integer(a, limit);
  if (n < 1 || n > 4096 || s > INT64_MAX - n)
    fail("invalid_argument", "rank/limit window");
  return {s, n};
}
std::vector<std::pair<Int, Int>> ranges(const Json &j, Int size) {
  if (!j.is_array() || j.size() > 4096)
    fail("invalid_argument", "range limit4096");
  std::vector<std::pair<Int, Int>> r;
  for (auto &v : j) {
    if (!v.is_array() || v.size() != 2)
      fail("invalid_argument", "half-open range pair");
    auto lo = number(v[0]), hi = number(v[1]);
    if (lo > hi || hi > size)
      fail("invalid_argument", "range outside captured view");
    if (lo < hi)
      r.emplace_back(lo, hi);
  }
  std::sort(r.begin(), r.end());
  std::vector<std::pair<Int, Int>> out;
  for (auto v : r) {
    if (!out.empty() && v.first <= out.back().second)
      out.back().second = std::max(out.back().second, v.second);
    else
      out.push_back(v);
  }
  return out;
}
} // namespace
struct CollectionProjectionService::Impl {
  std::shared_ptr<Source> source;
  QuerySetService::Acquire acquire;
  std::function<QueryResourceAllocation(const std::string &)> allocate_source;
  QuerySetService &sets;
  fs::path store;
  Validate validate;
  std::function<void()> write_guard;
  Int ttl;
  Int next_selection_rowid = 1, next_job_rowid = 1;
  std::mutex mutex;
  std::condition_variable changed;
  bool stopping = false;
  std::thread worker;
  std::map<std::string, std::shared_ptr<Job>> jobs;
  std::deque<std::shared_ptr<Job>> queue;
  std::map<std::string, std::shared_ptr<Projection>> projections;
  std::map<std::string, View> views;
  std::map<std::string, std::shared_ptr<Selection>> selections;
  // Durable ID ledger is query infrastructure, never source identity authority.
  Impl(std::shared_ptr<Source> s, QuerySetService::Acquire a,
       std::function<QueryResourceAllocation(const std::string &)> alloc,
       QuerySetService &q, fs::path file, Validate v, Int lease,
       std::function<void()> guard)
      : source(std::move(s)), acquire(std::move(a)),
        allocate_source(std::move(alloc)), sets(q), store(std::move(file)),
        validate(std::move(v)), write_guard(std::move(guard)), ttl(lease) {
    if (!store.empty()) {
      Db db(store);
      exec(db.db, "CREATE TABLE IF NOT EXISTS projection_ids(kind TEXT NOT "
                  "NULL,id TEXT NOT NULL,PRIMARY KEY(kind,id)) WITHOUT ROWID");
    }
    worker = std::thread([this] { run(); });
  }
  ~Impl() { shutdown(); }
  void shutdown() {
    {
      std::lock_guard lock(mutex);
      stopping = true;
      for (auto &[id, j] : jobs)
        j->cancel = true;
    }
    changed.notify_all();
    if (worker.joinable())
      worker.join();
  }
  QueryResourceAllocation allocate(const std::string &name) {
    try {
      return allocate_source(name);
    } catch (const std::exception &e) {
      if (std::string(e.what()).find("active resource quota exhausted") !=
          std::string::npos)
        fail("resource_exhausted", "shared physical/public resource quota64");
      throw;
    }
  }
  void configured() {
    if (store.empty())
      fail("not_supported", "external collection store not configured");
  }
  void fresh(const Projection &p) {
    p.query->authority.check();
    SourceFreshnessToken t;
    if (!source->read_freshness_token(t))
      fail("unavailable", "projection source freshness");
    if (t != p.query->token)
      fail("source_context_changed", "projection source is stale");
    p.query->authority.check();
  }
  void check(const std::shared_ptr<Job> &j, Int steps = 1) {
    if (j->cancel)
      fail("cancelled", "projection job cancelled");
    if (now() >= j->deadline || (j->work += steps) > j->limits.steps)
      fail("resource_exhausted", "projection deadline/work budget");
  }
  void sweep_locked() {
    auto time = now();
    for (auto i = projections.begin(); i != projections.end();)
      if (i->second->expires <= time)
        i = projections.erase(i);
      else
        ++i;
    for (auto i = views.begin(); i != views.end();)
      if (i->second.head->expires <= time)
        i = views.erase(i);
      else
        ++i;
    for (auto i = selections.begin(); i != selections.end();)
      if (i->second->expires <= time)
        i = selections.erase(i);
      else
        ++i;
    for (auto i = jobs.begin(); i != jobs.end();)
      if (i->second->expires <= time && i->second->state != "queued" &&
          i->second->state != "preparing" && i->second->state != "committing")
        i = jobs.erase(i);
      else
        ++i;
  }
  void reserve(const std::string &kind, const std::string &name) {
    // IDs never alias earlier outcomes/resources, including after restart.
    Db db(store);
    Stmt put(db.db, "INSERT INTO projection_ids VALUES(?1,?2)");
    put.text(1, kind);
    put.text(2, name);
    try {
      put.next();
    } catch (...) {
      if (sqlite3_extended_errcode(db.db) == SQLITE_CONSTRAINT_PRIMARYKEY)
        fail("conflict", "resource/job identifier already used");
      throw;
    }
  }
  std::shared_ptr<Projection> projection_locked(const std::string &name) {
    sweep_locked();
    auto i = projections.find(name);
    if (i == projections.end())
      fail("not_found", "live projection");
    i->second->expires = now() + ttl;
    return i->second;
  }
  std::shared_ptr<Root> root_locked(const std::string &name, Int version) {
    sweep_locked();
    auto i = views.find(name);
    if (i == views.end())
      fail("not_found", "live view");
    if (i->second.head->version != version)
      fail("conflict", "view version is not the public HEAD");
    auto root = i->second.head;
    root->expires = now() + ttl;
    return root;
  }
  std::shared_ptr<Selection> selection_locked(const std::string &name) {
    sweep_locked();
    auto i = selections.find(name);
    if (i == selections.end())
      fail("not_found", "live row selection");
    i->second->expires = now() + ttl;
    return i->second;
  }
  void compatible(const Projection &a, const Projection &b) {
    if (a.partition != b.partition || a.query->token != b.query->token ||
        a.query->fact_coverage != b.query->fact_coverage)
      fail("conflict", "incompatible projection partition/source/row profile");
  }
  std::optional<bool> current(const Projection &p) {
    try {
      validate(p.partition, p.version, "", nullptr);
      return true;
    } catch (const std::exception &e) {
      if (std::string(e.what()).starts_with("conflict:"))
        return false;
      return {};
    }
  }
  Int namespace_version(sqlite3 *db, const std::string &partition) {
    Stmt s(db, "SELECT version FROM namespaces WHERE id=?1");
    s.text(1, partition);
    if (!s.next())
      fail("not_found", "partition");
    return s.integer(0);
  }
  void validate_request(const std::shared_ptr<Job> &);
  void ordered_definition(const std::shared_ptr<Job> &);
  std::shared_ptr<Selection> create_ordered(const std::shared_ptr<Job> &);
  void start(const std::string &, const std::string &, const std::string &,
             const std::string &);
  void action(Int, const std::string &);
  void execute(const std::shared_ptr<Job> &);
  void run();
  void collect_retired(const std::shared_ptr<Projection> &);
  void create_selection(const std::string &, const std::string &);
  void selection_action(Int, const std::string &);
  bool member(const std::shared_ptr<Selection> &, const std::string &,
              const std::string &);
  bool eligible(const Projection &, const std::string &, const std::string &);
  std::shared_ptr<Selection> materialize(const std::shared_ptr<Job> &);
  void export_entries(const std::shared_ptr<Job> &);
  std::vector<Row> read(int, const Args &, std::uint64_t);
  std::vector<Json> view_row(const std::shared_ptr<Root> &, const std::string &,
                             Int, sqlite3 *, sqlite3 *, std::uint64_t);
  std::vector<Json> location(const std::shared_ptr<Root> &, const std::string &,
                             const std::string &, const std::string &);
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
    std::size_t at = 0;
  };
  static sqlite3_module module();
};
void CollectionProjectionService::Impl::validate_request(
    const std::shared_ptr<Job> &j) {
  auto &s = j->spec;
  if (str(s.at("version")) != "collection_projection_request.v1")
    fail("invalid_argument", "projection request version");
  j->op = str(s.at("op"));
  auto op = j->op;
  if (op == "prepare_projection") {
    shape(s, {"version", "op", "partition_id", "expected_namespace_version",
              "resolution_id", "query_id", "hierarchy", "label", "group_order",
              "include_empty_groups"});
    id(s["partition_id"]);
    number(s["expected_namespace_version"]);
    id(s["resolution_id"]);
    id(s["query_id"]);
    shape(s["hierarchy"], {"version", "max_depth"});
    if (str(s["hierarchy"]["version"]) != "group_parent_bucket.v1" ||
        str(s["hierarchy"]["max_depth"]) != "256")
      fail("not_supported", "hierarchy profile");
    shape(s["label"], {"version", "path", "missing"});
    if (str(s["label"]["version"]) != "metadata_text_path.v1" ||
        str(s["label"]["missing"]) != "error" ||
        s["label"]["path"] != Json::array({"name"}))
      fail("not_supported", "projection label profile");
    auto &g = s["group_order"];
    shape(g, {"version", "primary", "direction", "nulls", "collation"});
    if (str(g["version"]) != "group_order.v1" ||
        (str(g["primary"]) != "label" && str(g["primary"]) != "order_key") ||
        (str(g["direction"]) != "asc" && str(g["direction"]) != "desc") ||
        (str(g["nulls"]) != "first" && str(g["nulls"]) != "last") ||
        str(g["collation"]) != "binary")
      fail("not_supported", "group order profile");
    boolean(s["include_empty_groups"]);
    j->query = acquire(str(s["query_id"]));
    validate(str(s["partition_id"]), number(s["expected_namespace_version"]),
             str(s["resolution_id"]), j->query.get());
  } else if (op == "create_view") {
    shape(s, {"version", "op", "projection_id", "view_id", "seed"});
    j->projection = projection_locked(id(s["projection_id"]));
    id(s["view_id"]);
    auto &seed = s["seed"];
    auto mode = str(seed.at("op"));
    if (mode == "default") {
      shape(seed, {"op", "expanded"});
      boolean(seed["expanded"]);
    } else if (mode == "copy") {
      shape(seed, {"op", "view_id", "view_version"});
      j->root = root_locked(id(seed["view_id"]), number(seed["view_version"]));
      compatible(*j->projection, *j->root->projection);
    } else
      fail("invalid_argument", "view seed");
    validate(j->projection->partition, j->projection->version, "", nullptr);
  } else if (op == "set_expansion") {
    shape(s, {"version", "op", "view_id", "expected_view_version",
              "default_expanded", "changes"});
    auto view = id(s["view_id"]);
    j->root = root_locked(view, number(s["expected_view_version"]));
    if (views.at(view).head != j->root)
      fail("conflict", "view HEAD changed");
    j->projection = j->root->projection;
    auto &changes = s["changes"];
    if (!changes.is_array() || changes.size() > 256)
      fail("invalid_argument", "expansion changes limit256");
    if (!s["default_expanded"].is_null()) {
      boolean(s["default_expanded"]);
      if (!changes.empty())
        fail("invalid_argument", "default reset and changes are exclusive");
    }
    std::set<std::string> ids;
    for (auto &c : changes) {
      shape(c, {"bucket_id", "expanded"});
      if (!ids.insert(id(c["bucket_id"])).second)
        fail("invalid_argument", "duplicate expansion bucket");
      boolean(c["expanded"]);
    }
    validate(j->projection->partition, j->projection->version, "", nullptr);
  } else if (op == "create_ordered_row_selection") {
    shape(s, {"version", "op", "definition"});
    ordered_definition(j);
  } else if (op == "materialize_row_selection" ||
             op == "retarget_row_selection" || op == "first_row_selection") {
    if (op == "retarget_row_selection")
      shape(s, {"version", "op", "selection_id", "target_projection_id"});
    else if (op == "first_row_selection")
      shape(s, {"version", "op", "selection_id", "target_projection_id", "kind",
                "visibility", "view_id", "view_version"});
    else
      shape(s, {"version", "op", "selection_id", "target_projection_id",
                "view_id", "view_version", "order", "visibility"});
    j->selection = selection_locked(id(s["selection_id"]));
    auto target = id(s["target_projection_id"]);
    j->projection = target == j->selection->projection->id
                        ? j->selection->projection
                        : projection_locked(target);
    compatible(*j->selection->projection, *j->projection);
    if (op != "retarget_row_selection") {
      auto order = op == "first_row_selection" ? "selection" : str(s["order"]);
      auto visibility = str(s["visibility"]);
      if (order == "selection" &&
          j->selection->enumeration != "selection_order.v1")
        fail("not_supported", "ordered selection required");
      if (op == "first_row_selection") {
        auto kind = str(s["kind"]);
        if (kind != "any" && kind != "group" && kind != "entry")
          fail("invalid_argument", "first selection kind");
      }
      if (!((order == "eligible_preorder" && visibility == "eligible") ||
            (order == "visible" && visibility == "visible") ||
            (order == "selection" &&
             (visibility == "eligible" || visibility == "visible"))))
        fail(order == "selection" ? "invalid_argument" : "not_supported",
             "selection order/visibility pairing");
      if (visibility == "visible") {
        j->root = root_locked(id(s["view_id"]), number(s["view_version"]));
        if (j->root->projection != j->projection)
          fail("conflict", "selection target/view mismatch");
      } else if (!s["view_id"].is_null() || !s["view_version"].is_null())
        fail("invalid_argument", "eligible order requires explicit null view");
    }
  } else if (op == "entries_from_visible_ranges") {
    shape(s, {"version", "op", "view_id", "view_version", "ranges"});
    j->root = root_locked(id(s["view_id"]), number(s["view_version"]));
    j->projection = j->root->projection;
    Db db(j->root->rank_file(), true);
    ProjectionRankTree t(db.db, [] {});
    ranges(s["ranges"], t.counts(j->root->id).rows);
  } else if (op == "entries_from_row_selection") {
    shape(s, {"version", "op", "selection_id"});
    j->selection = selection_locked(id(s["selection_id"]));
    j->projection = j->selection->projection;
  } else if (op == "entries_in_group_subtrees") {
    shape(s, {"version", "op", "projection_id", "bucket_ids", "universe",
              "view_id", "view_version"});
    j->projection = projection_locked(id(s["projection_id"]));
    auto &ids = s["bucket_ids"];
    if (!ids.is_array() || ids.size() > 256)
      fail("invalid_argument", "subtree group limit256");
    std::set<std::string> unique;
    for (auto &v : ids)
      if (!unique.insert(id(v)).second)
        fail("invalid_argument", "duplicate subtree group");
    auto universe = str(s["universe"]);
    if (universe == "visible_entries") {
      j->root = root_locked(id(s["view_id"]), number(s["view_version"]));
      if (j->root->projection != j->projection)
        fail("conflict", "subtree target/view mismatch");
    } else if (universe != "query_matches" || !s["view_id"].is_null() ||
               !s["view_version"].is_null())
      fail("invalid_argument", "subtree universe/view");
  } else if (op == "prepare_metadata_index" || op == "drop_metadata_index") {
    if (op == "prepare_metadata_index") {
      shape(s, {"version", "op", "index_id", "partition_id",
                "expected_namespace_version", "profile"});
      collection_metadata_profile(s["profile"]);
    } else
      shape(s, {"version", "op", "index_id", "partition_id",
                "expected_namespace_version"});
    id(s["index_id"]);
    id(s["partition_id"]);
    number(s["expected_namespace_version"]);
  } else if (op == "release") {
    shape(s, {"version", "op", "resource_kind", "resource_id"});
    auto kind = str(s["resource_kind"]);
    if (kind != "projection" && kind != "view")
      fail("invalid_argument", "release resource kind");
    id(s["resource_id"]);
  } else
    fail("not_supported", "projection operation");
  if (j->projection)
    fresh(*j->projection);
}
void CollectionProjectionService::Impl::ordered_definition(
    const std::shared_ptr<Job> &j) {
  auto &d = j->spec["definition"];
  if (str(d.at("version")) != "ordered_row_selection.v1")
    fail("invalid_argument", "ordered selection version");
  auto s = std::make_shared<Selection>();
  s->op = str(d.at("op"));
  s->definition = d.dump();
  s->enumeration = "selection_order.v1";
  if (s->op == "keys") {
    shape(d, {"version", "op", "projection_id", "keys"});
    s->projection = projection_locked(id(d["projection_id"]));
    if (!d["keys"].is_array() || d["keys"].size() > 4096)
      fail("invalid_argument", "typed key limit4096");
    for (auto &k : d["keys"]) {
      auto kind = str(k.at("kind"));
      if (kind == "group") {
        shape(k, {"kind", "bucket_id"});
        s->ordered_keys.emplace_back(kind, id(k["bucket_id"]));
      } else if (kind == "entry") {
        shape(k, {"kind", "address_key"});
        key(k["address_key"]);
        s->ordered_keys.emplace_back(kind, str(k["address_key"]));
      } else
        fail("invalid_argument", "typed row kind");
    }
  } else if (s->op == "all_visible" || s->op == "runs") {
    if (s->op == "all_visible")
      shape(d, {"version", "op", "view_id", "view_version", "direction",
                "traversal"});
    else
      shape(d,
            {"version", "op", "view_id", "view_version", "runs", "traversal"});
    s->traversal = str(d["traversal"]);
    if (s->traversal != "preorder" && s->traversal != "postorder")
      fail("invalid_argument", "ordered traversal profile");
    s->root = root_locked(id(d["view_id"]), number(d["view_version"]));
    s->projection = s->root->projection;
    Db db(s->root->rank_file(), true);
    ProjectionRankTree tree(db.db, [] {});
    auto count = tree.counts(s->root->id).rows;
    auto reverse = [](const Json &v) {
      auto direction = str(v);
      if (direction != "asc" && direction != "desc")
        fail("invalid_argument", "ordered run direction");
      return direction == "desc";
    };
    if (s->op == "all_visible") {
      bool rev = reverse(d["direction"]);
      if (count)
        s->ordered_runs.push_back({0, count, rev});
    } else {
      if (!d["runs"].is_array() || d["runs"].size() > 4096)
        fail("invalid_argument", "ordered run limit4096");
      for (auto &r : d["runs"]) {
        shape(r, {"start", "end", "direction"});
        auto lo = number(r["start"]), hi = number(r["end"]);
        if (lo >= hi || hi > count)
          fail("invalid_argument", "ordered run outside captured view");
        s->ordered_runs.push_back({lo, hi, reverse(r["direction"])});
      }
      s->op = "ranges";
    }
  } else if (s->op == "copy") {
    shape(d, {"version", "op", "selection_id"});
    s->left = selection_locked(id(d["selection_id"]));
    if (s->left->enumeration != "selection_order.v1")
      fail("not_supported", "ordered selection required");
    s->projection = s->left->projection;
  } else if (s->op == "append" || s->op == "remove" || s->op == "intersect" ||
             s->op == "toggle") {
    shape(d, {"version", "op", "left_selection_id", "right_selection_id"});
    s->left = selection_locked(id(d["left_selection_id"]));
    s->right = selection_locked(id(d["right_selection_id"]));
    if (s->left->enumeration != "selection_order.v1" ||
        ((s->op == "append" || s->op == "toggle") &&
         s->right->enumeration != "selection_order.v1"))
      fail("not_supported", "ordered selection required");
    if (s->left->projection != s->right->projection)
      fail("conflict", "retarget before ordered algebra across projections");
    s->projection = s->left->projection;
  } else
    fail("not_supported", "ordered selection operation");
  selection_dag(s);
  j->projection = s->projection;
  j->selection = std::move(s);
}
void CollectionProjectionService::Impl::start(const std::string &name,
                                              const std::string &keyname,
                                              const std::string &request,
                                              const std::string &budget) {
  configured();
  id(Json(name));
  id(Json(keyname));
  auto spec = parse(request), b = parse(budget);
  auto j = std::make_shared<Job>(b);
  j->id = name;
  j->key = keyname;
  j->spec = spec;
  j->request = spec.dump();
  j->budget = b.dump();
  j->expires = now() + ttl;
  std::lock_guard lock(mutex);
  sweep_locked();
  int active = 0;
  for (auto &[id, old] : jobs) {
    if (old->key == keyname) {
      if (old->request != j->request || old->budget != j->budget)
        fail("conflict", "projection idempotency content differs");
      return;
    }
    if (id == name)
      fail("conflict", "job identifier already used");
    if (old->state == "queued" || old->state == "preparing" ||
        old->state == "committing")
      ++active;
  }
  // Explicit release relinquishes recovery ownership. Reclaim only those
  // statuses under pressure; unobserved outcomes keep their full lease.
  {
    Db db(store, true);
    Stmt known(
        db.db,
        "SELECT 1 FROM projection_ids WHERE kind='idempotency' AND id=?1");
    known.text(1, keyname);
    if (known.next())
      fail("not_found", "projection idempotency outcome unknown or released");
  }
  while (jobs.size() >= 128) {
    auto oldest = jobs.end();
    for (auto it = jobs.begin(); it != jobs.end(); ++it)
      if (it->second->state == "released" &&
          (oldest == jobs.end() || it->second->rowid < oldest->second->rowid))
        oldest = it;
    if (oldest == jobs.end())
      break;
    jobs.erase(oldest);
  }
  if (active >= 16 || jobs.size() >= 128)
    fail("resource_exhausted", "projection job status quota");
  if (next_job_rowid == INT64_MAX)
    fail("resource_exhausted", "job rowid space exhausted");
  try {
    validate_request(j);
  } catch (const Json::exception &e) {
    fail("invalid_argument", e.what());
  }
  reserve("job", name);
  reserve("idempotency", keyname);
  if (j->op == "create_view")
    reserve("view", str(j->spec["view_id"]));
  j->rowid = next_job_rowid++;
  jobs.emplace(name, j);
  queue.push_back(j);
  changed.notify_all();
}
void CollectionProjectionService::Impl::action(Int rowid,
                                               const std::string &command) {
  std::lock_guard lock(mutex);
  for (auto &[name, j] : jobs)
    if (j->rowid == rowid) {
      if (command == "cancel") {
        j->cancel = true;
        return;
      }
      if (command != "release")
        fail("invalid_argument", "job action cancel/release");
      if (j->state == "queued" || j->state == "preparing" ||
          j->state == "committing")
        fail("conflict", "cancel and observe terminal outcome before release");
      j->state = "released";
      j->result_projection.clear();
      j->result_view.clear();
      j->result_version = 0;
      j->result_set.clear();
      j->result_selection.clear();
      j->result_index.clear();
      j->projection.reset();
      j->root.reset();
      j->selection.reset();
      j->query.reset();
      return;
    }
  fail("not_found", "projection job");
}
void CollectionProjectionService::Impl::execute(const std::shared_ptr<Job> &j) {
  auto &s = j->spec;
  check(j);
  auto op = j->op;
  if (op == "prepare_metadata_index" || op == "drop_metadata_index") {
    auto baseline = bytes(store), reserve_bytes = 2 * baseline + 65536;
    if (reserve_bytes > j->limits.scratch)
      fail("resource_exhausted", "metadata rollback journal reservation");
    Db db(store);
    Progress budget(db.db, [&](Int n) { check(j, n); }, j->sqlite_error);
    Int cap = 68719476736LL;
    if (auto env = std::getenv("GHIDRASQL_STATE_MAX_BYTES"); env && *env)
      cap = number(Json(env));
    exec(db.db,
         "PRAGMA max_page_count=" +
             std::to_string(std::min(cap, baseline + j->limits.growth) / 4096));
    Tx tx(db.db);
    write_guard();
    auto partition = str(s["partition_id"]), index = str(s["index_id"]);
    auto v = number(s["expected_namespace_version"]);
    if (namespace_version(db.db, partition) != v)
      fail("conflict", "namespace version changed");
    if (op == "prepare_metadata_index")
      collection_metadata_prepare(db.db, index, partition, v, s["profile"],
                                  [&] {
                                    check(j);
                                    ++j->groups;
                                  });
    else
      collection_metadata_drop(db.db, index, partition, v);
    check(j);
    {
      std::lock_guard lock(mutex);
      j->state = "committing";
      j->phase = "committing";
    }
    budget.clear();
    tx.commit();
    if (op == "prepare_metadata_index")
      j->result_index = index;
    return;
  }
  if (op == "release") {
    std::lock_guard lock(mutex);
    if (str(s["resource_kind"]) == "projection")
      projections.erase(str(s["resource_id"]));
    else
      views.erase(str(s["resource_id"]));
    return;
  }
  if (op == "prepare_projection") {
    auto p = std::make_shared<Projection>();
    p->id = "projection-" + unique();
    p->partition = str(s["partition_id"]);
    p->version = number(s["expected_namespace_version"]);
    p->resolution = str(s["resolution_id"]);
    p->query = j->query;
    p->policy = Json{{"version", "collection_projection_policy.v1"},
                     {"hierarchy", s["hierarchy"]},
                     {"label", s["label"]},
                     {"group_order", s["group_order"]},
                     {"include_empty_groups", s["include_empty_groups"]}}
                    .dump();
    p->expires = now() + ttl;
    p->allocation = allocate(p->id);
    {
      Db db(p->allocation.file);
      exec(db.db,
           "PRAGMA max_page_count=" + std::to_string(j->limits.scratch / 4096));
    }
    build_projection_data(
        *p, store, s, j->limits.scratch, [&] { check(j); },
        [&](Int n) { check(j, n); }, j->sqlite_error,
        [&](Int entries, Int groups) {
          j->entries = entries;
          j->groups = groups;
        });
    fresh(*p);
    check(j);
    Db db(store, true);
    Tx tx(db.db, false);
    if (namespace_version(db.db, p->partition) != p->version)
      fail("conflict", "namespace changed before publication");
    validate(p->partition, p->version, p->resolution, p->query.get());
    std::lock_guard lock(mutex);
    projections.emplace(p->id, p);
    j->result_projection = p->id;
    j->state = "ready";
    j->phase = "complete";
    return;
  }
  if (op == "create_view" || op == "set_expansion") {
    auto p = j->projection;
    fresh(*p);
    auto root = std::make_shared<Root>();
    root->projection = p;
    root->allocation = allocate("view-root-" + unique());
    root->expires = now() + ttl;
    if (op != "create_view" && j->root->version == INT64_MAX)
      fail("resource_exhausted", "view version exhausted");
    root->version = op == "create_view" ? 1 : j->root->version + 1;
    if (root->version <= 0)
      fail("resource_exhausted", "view version exhausted");
    const auto baseline = bytes(p->allocation.file);
    if (2 * baseline + 65536 > j->limits.scratch)
      fail("resource_exhausted", "view rollback journal reservation");
    Db file(p->allocation.file);
    auto *db = file.db;
    Progress budget(db, [&](Int n) { check(j, n); }, j->sqlite_error);
    exec(db, "PRAGMA max_page_count=" +
                 std::to_string((j->limits.scratch - 65536) / 8192));
    Tx tx(db);
    ProjectionRankTree t(db, [&] { check(j); });
    RetiredRoots retired(p);
    for (auto old : retired.roots)
      t.release(old);
    Int id = 0;
    if (op == "set_expansion" && s["default_expanded"].is_null()) {
      id = j->root->id;
      root->default_expanded = j->root->default_expanded;
      t.retain(id);
    } else if (op == "create_view" && str(s["seed"]["op"]) == "copy") {
      root->default_expanded = j->root->default_expanded;
      id = root->default_expanded ? p->open_root : p->closed_root;
      t.retain(id);
      Db original(j->root->projection->allocation.file, true);
      RankRead original_ranks(j->root, original.db);
      original_ranks.meter([&](Int n) { check(j, n); }, j->sqlite_error);
      ProjectionRankTree old(original_ranks.db, [&] { check(j); });
      Stmt scan(db,
                "SELECT bucket,block,desc_last FROM groups WHERE bucket<>?1"),
          lookup(original.db, "SELECT block FROM groups WHERE bucket=?1");
      scan.text(1, p->root);
      while (scan.next()) {
        check(j);
        lookup.text(1, scan.text(0));
        if (lookup.next()) {
          bool value = old.expanded(j->root->id, j->root->projection->blocks,
                                    lookup.integer(0));
          if (value != root->default_expanded) {
            auto next =
                t.set_expanded(id, p->blocks, scan.integer(1),
                               scan.integer(1) + 1, scan.integer(2), value);
            t.release(id);
            id = next;
          }
        }
        lookup.reset();
      }
    } else {
      root->default_expanded = op == "create_view"
                                   ? boolean(s["seed"]["expanded"])
                                   : boolean(s["default_expanded"]);
      id = root->default_expanded ? p->open_root : p->closed_root;
      t.retain(id);
    }
    if (op == "set_expansion") {
      Stmt group(
          db,
          "SELECT block,desc_last FROM groups WHERE bucket=?1 AND bucket<>?2");
      for (auto &change : s["changes"]) {
        check(j);
        group.text(1, str(change["bucket_id"]));
        group.text(2, p->root);
        if (!group.next())
          fail("not_found", "expansion group");
        auto next = t.set_expanded(id, p->blocks, group.integer(0),
                                   group.integer(0) + 1, group.integer(1),
                                   boolean(change["expanded"]));
        t.release(id);
        id = next;
        group.reset();
      }
    }
    t.collect(256);
    check(j);
    fresh(*p);
    Db org(store, true);
    Tx fence(org.db, false);
    if (namespace_version(org.db, p->partition) != p->version)
      fail("conflict", "namespace changed before view publication");
    validate(p->partition, p->version, "", nullptr);
    auto name = str(s["view_id"]);
    std::lock_guard lock(mutex);
    if (op == "create_view") {
      if (views.contains(name))
        fail("conflict", "view exists");
    } else if (views.at(name).head != j->root)
      fail("conflict", "view HEAD changed");
    tx.commit();
    retired.committed = true;
    p->gc_scratch = j->limits.scratch;
    p->needs_gc = true;
    root->id = id;
    auto &v = views[name];
    v.id = name;
    v.head = root;
    j->result_view = name;
    j->result_version = root->version;
    j->state = "ready";
    j->phase = "complete";
    return;
  }
  if (op == "materialize_row_selection" || op == "retarget_row_selection" ||
      op == "first_row_selection" || op == "create_ordered_row_selection") {
    auto selection = op == "create_ordered_row_selection" ? create_ordered(j)
                                                          : materialize(j);
    std::lock_guard lock(mutex);
    check(j);
    if (next_selection_rowid == INT64_MAX)
      fail("resource_exhausted", "selection rowid space exhausted");
    selection->rowid = next_selection_rowid++;
    selections.emplace(selection->id, selection);
    j->result_selection = selection->id;
    return;
  }
  export_entries(j);
}
void CollectionProjectionService::Impl::collect_retired(
    const std::shared_ptr<Projection> &p) {
  try {
    if (2 * bytes(p->allocation.file) + 65536 > p->gc_scratch)
      return;
    Db db(p->allocation.file);
    sqlite3_busy_timeout(db.db, 5);
    Tx tx(db.db);
    RetiredRoots retired(p);
    auto deadline = now() + 200;
    ProjectionRankTree tree(db.db, [&] {
      if (now() > deadline)
        fail("resource_exhausted", "bounded deferred GC deadline");
    });
    for (auto root : retired.roots)
      tree.release(root);
    tree.collect(256);
    Stmt pending(db.db, "SELECT 1 FROM rank_gc LIMIT 1");
    bool more = pending.next();
    tx.commit();
    retired.committed = true;
    std::lock_guard lock(p->retired_mutex);
    p->needs_gc = more || !p->retired_roots.empty();
  } catch (...) {
    p->needs_gc = true;
  }
}
void CollectionProjectionService::Impl::run() {
  for (;;) {
    std::shared_ptr<Job> j;
    std::shared_ptr<Projection> gc;
    {
      std::unique_lock lock(mutex);
      changed.wait_for(lock, std::chrono::milliseconds(250),
                       [&] { return stopping || !queue.empty(); });
      sweep_locked();
      if (stopping && queue.empty())
        return;
      if (queue.empty()) {
        for (auto &[id, p] : projections)
          if (p->needs_gc) {
            gc = p;
            break;
          }
        if (!gc)
          for (auto &[id, v] : views)
            if (v.head->projection->needs_gc) {
              gc = v.head->projection;
              break;
            }
        if (!gc)
          for (auto &[id, s] : selections)
            if (s->projection->needs_gc) {
              gc = s->projection;
              break;
            }
      } else {
        j = queue.front();
        queue.pop_front();
        j->state = "preparing";
        j->phase = "preparing";
        j->deadline = now() + j->limits.timeout;
      }
    }
    if (gc) {
      collect_retired(gc);
      continue;
    }
    if (!j)
      continue;
    std::string error, state = "ready";
    try {
      execute(j);
    } catch (const std::exception &e) {
      error = std::string(e.what()).substr(0, 2048);
      if (j->sqlite_error) {
        try {
          std::rethrow_exception(j->sqlite_error);
        } catch (const std::exception &cause) {
          error = std::string(cause.what()).substr(0, 2048);
        }
      }
      auto code = error.substr(0, error.find(':'));
      state = code == "cancelled"                ? "cancelled"
              : code == "conflict"               ? "conflict"
              : code == "resource_exhausted"     ? "resource_exhausted"
              : code == "source_context_changed" ? "stale"
                                                 : "error";
    }
    std::lock_guard lock(mutex);
    j->error = error;
    if (j->state != "released")
      j->state = state;
    j->phase = "complete";
    j->expires = now() + ttl;
    j->projection.reset();
    j->root.reset();
    j->selection.reset();
    j->query.reset();
  }
}
namespace {
std::optional<ProjectionRankTree::Position>
position(sqlite3 *db, const std::string &kind, const std::string &name,
         std::string *bucket = nullptr) {
  Stmt s(db, kind == "group" ? "SELECT block,0,bucket FROM groups WHERE "
                               "bucket=?1 AND eligible=1 AND block IS NOT NULL"
                             : "SELECT b.block_id,e.member_rank,e.bucket FROM "
                               "entries e JOIN blocks b ON b.bucket=e.bucket "
                               "AND b.is_group=0 WHERE e.address_key=?1");
  s.text(1, name);
  if (!s.next())
    return {};
  if (bucket)
    *bucket = s.text(2);
  return ProjectionRankTree::Position{s.integer(0), s.integer(1)};
}

// Compile a retained selection once per operation/window. Bounded node and file
// caches avoid opening SQLite for every member in a million-row export.
class MemberEvaluator {
  struct Reader {
    std::unique_ptr<Stmt> group, entry, materialized;
    sqlite3 *db = nullptr, *ranks = nullptr;
  };
  std::map<std::string, std::unique_ptr<Db>> files_;
  std::vector<std::unique_ptr<Progress>> progress_;
  std::map<const Selection *, Reader> readers_;
  std::function<void()> check_;
  std::function<void(Int)> vm_check_;
  std::exception_ptr *sqlite_error_ = nullptr;
  sqlite3 *file(const fs::path &path) {
    auto key = path_text(path);
    auto i = files_.find(key);
    if (i != files_.end())
      return i->second->db;
    auto db = std::make_unique<Db>(path, true);
    exec(db->db, "PRAGMA cache_size=-32");
    auto *raw = db->db;
    if (sqlite_error_)
      progress_.push_back(
          std::make_unique<Progress>(raw, vm_check_, *sqlite_error_));
    files_.emplace(key, std::move(db));
    return raw;
  }
  Reader &reader(const std::shared_ptr<Selection> &s) {
    auto it = readers_.find(s.get());
    if (it != readers_.end())
      return it->second;
    if (readers_.size() >= 64)
      fail("resource_exhausted", "selection DAG nodes64");
    Reader r;
    r.db = file(s->projection->allocation.file);
    r.ranks = s->root ? file(s->root->rank_file()) : r.db;
    r.group = std::make_unique<Stmt>(
        r.db, "SELECT block,0 FROM groups WHERE bucket=?1 AND eligible=1 AND "
              "block IS NOT NULL");
    r.entry = std::make_unique<Stmt>(
        r.db, "SELECT b.block_id,e.member_rank FROM entries e JOIN blocks b ON "
              "b.bucket=e.bucket AND b.is_group=0 WHERE e.address_key=?1");
    if (s->op == "materialized")
      r.materialized = std::make_unique<Stmt>(
          file(s->allocation.file),
          "SELECT 1 FROM members WHERE kind=?1 AND identity=?2");
    return readers_.emplace(s.get(), std::move(r)).first->second;
  }

public:
  explicit MemberEvaluator(std::function<void()> check,
                           std::function<void(Int)> vm_check = {},
                           std::exception_ptr *sqlite_error = nullptr)
      : check_(std::move(check)), vm_check_(std::move(vm_check)),
        sqlite_error_(sqlite_error) {}
  sqlite3 *database(const fs::path &path) { return file(path); }
  bool member(const std::shared_ptr<Selection> &s, const std::string &kind,
              const std::string &identity, int depth = 1) {
    check_();
    if (depth > 16)
      fail("resource_exhausted", "selection DAG depth16");
    auto &r = reader(s);
    auto &q = kind == "group" ? *r.group : *r.entry;
    q.text(1, identity);
    bool found = q.next();
    ProjectionRankTree::Position pos;
    if (found)
      pos = {q.integer(0), q.integer(1)};
    q.reset();
    if (!found)
      return false;
    if (s->op == "keys")
      return s->keys.contains({kind, identity});
    if (s->op == "materialized") {
      r.materialized->text(1, kind);
      r.materialized->text(2, identity);
      bool match = r.materialized->next();
      r.materialized->reset();
      return match;
    }
    if (s->op == "retarget" || s->op == "copy")
      return member(s->left, kind, identity, depth + 1);
    if (s->op == "union" || s->op == "append")
      return member(s->left, kind, identity, depth + 1) ||
             member(s->right, kind, identity, depth + 1);
    if (s->op == "intersect")
      return member(s->left, kind, identity, depth + 1) &&
             member(s->right, kind, identity, depth + 1);
    if (s->op == "difference" || s->op == "remove")
      return member(s->left, kind, identity, depth + 1) &&
             !member(s->right, kind, identity, depth + 1);
    if (s->op == "toggle")
      return member(s->left, kind, identity, depth + 1) !=
             member(s->right, kind, identity, depth + 1);
    ProjectionRankTree t(r.ranks, check_);
    auto rank = t.locate(s->root->id, s->projection->blocks, pos);
    if (!rank)
      return false;
    if (s->op == "all_visible")
      return true;
    auto it = std::upper_bound(s->ranges.begin(), s->ranges.end(),
                               std::pair<Int, Int>{*rank, INT64_MAX});
    return it != s->ranges.begin() && *rank < std::prev(it)->second;
  }
};
// Enumerate immutable sequence nodes. Stable dedup uses compact run subtraction
// and membership predicates, never an entity-sized in-memory seen-key set.
class OrderedEnumerator {
  MemberEvaluator &members_;
  std::function<void()> check_;
  std::string kind_;
  std::function<void(const std::string &)> scanned_;
  bool postorder(const std::shared_ptr<Selection> &s, const Selection::Run &run,
                 const std::function<bool(const std::string &,
                                          const std::string &)> &visit) {
    auto *db = members_.database(s->projection->allocation.file);
    ProjectionRankTree tree(members_.database(s->root->rank_file()), check_);
    struct Frame {
      std::string bucket;
      Int header = -1, child = -1, entry = -1;
      Int leaf = -1, entry_first = 0, entry_count = 0;
      Int first_child = 0, last_child = 0;
      int phase = 0;
      bool expanded = true, entries_ready = false, children_ready = false;
    };
    std::vector<Frame> stack;
    auto frame = [&](std::string bucket, Int header) {
      Frame out;
      out.bucket = std::move(bucket);
      out.header = header;
      if (run.reverse)
        out.child = out.entry = INT64_MAX;
      if (header >= 0)
        out.expanded =
            tree.expanded(s->root->id, s->projection->blocks, header);
      if (!out.expanded && !run.reverse)
        out.phase = 2;
      return out;
    };
    stack.push_back(frame(s->projection->root, -1));
    Stmt child(
        db,
        run.reverse
            ? "SELECT bucket,block,child_rank FROM groups WHERE parent=?1 AND "
              "eligible=1 AND child_rank<?2 ORDER BY child_rank DESC LIMIT 1"
            : "SELECT bucket,block,child_rank FROM groups WHERE parent=?1 AND "
              "eligible=1 AND child_rank>?2 ORDER BY child_rank ASC LIMIT 1"),
        entry(db, "SELECT address_key FROM entries WHERE bucket=?1 AND "
                  "member_rank=?2"),
        leaf(db, "SELECT block_id,row_weight FROM blocks WHERE bucket=?1 AND "
                 "is_group=0"),
        child_count(db, "SELECT child_groups FROM groups WHERE bucket=?1"),
        child_point(db, "SELECT block FROM groups WHERE parent=?1 AND "
                        "eligible=1 AND child_rank=?2");
    auto selected = [&](ProjectionRankTree::Position pos) {
      auto rank = tree.locate(s->root->id, s->projection->blocks, pos);
      if (!rank)
        return false;
      auto it = std::upper_bound(run.mask.begin(), run.mask.end(),
                                 std::pair<Int, Int>{*rank, INT64_MAX});
      return it != run.mask.begin() && *rank < std::prev(it)->second;
    };
    while (!stack.empty()) {
      check_();
      auto &f = stack.back();
      if (f.phase == 3) {
        stack.pop_back();
        continue;
      }
      if (f.phase == (run.reverse ? 0 : 2)) {
        ++f.phase;
        if (!f.expanded)
          f.phase = 3;
        if (f.header >= 0 && selected({f.header, 0}) &&
            !visit("group", f.bucket))
          return false;
      } else if (f.phase == 1) {
        if (kind_ == "group") {
          ++f.phase;
          continue;
        }
        if (!f.entries_ready) {
          f.entries_ready = true;
          leaf.text(1, f.bucket);
          if (leaf.next()) {
            f.leaf = leaf.integer(0);
            f.entry_count = leaf.integer(1);
          }
          leaf.reset();
          auto rank = f.leaf < 0
                          ? std::optional<Int>{}
                          : tree.locate(s->root->id, s->projection->blocks,
                                        {f.leaf, 0});
          if (!rank || !f.entry_count) {
            ++f.phase;
            continue;
          }
          f.entry_first = *rank;
          f.entry = run.reverse ? f.entry_count : -1;
        }
        auto offset = f.entry + (run.reverse ? -1 : 1);
        if (offset < 0 || offset >= f.entry_count) {
          ++f.phase;
          continue;
        }
        auto wanted = f.entry_first + offset;
        if (run.reverse) {
          auto it = std::upper_bound(run.mask.begin(), run.mask.end(),
                                     std::pair<Int, Int>{wanted, INT64_MAX});
          if (it == run.mask.begin()) {
            ++f.phase;
            continue;
          }
          wanted = std::min(wanted, std::prev(it)->second - 1);
        } else {
          auto it = std::lower_bound(
              run.mask.begin(), run.mask.end(), wanted,
              [](const auto &range, Int rank) { return range.second <= rank; });
          if (it == run.mask.end()) {
            ++f.phase;
            continue;
          }
          wanted = std::max(wanted, it->first);
        }
        if (wanted < f.entry_first || wanted - f.entry_first >= f.entry_count) {
          ++f.phase;
          continue;
        }
        f.entry = wanted - f.entry_first;
        entry.text(1, f.bucket);
        entry.integer(2, f.entry);
        if (!entry.next())
          fail("collection_store", "postorder entry missing");
        auto identity = entry.text(0);
        entry.reset();
        if (!visit("entry", identity))
          return false;
      } else {
        if (!f.children_ready) {
          f.children_ready = true;
          child_count.text(1, f.bucket);
          if (!child_count.next())
            fail("collection_store", "postorder parent missing");
          auto count = child_count.integer(0);
          child_count.reset();
          auto upper = [&](Int rank) {
            Int lo = 0, hi = count;
            while (lo < hi) {
              check_();
              auto mid = lo + (hi - lo) / 2;
              child_point.text(1, f.bucket);
              child_point.integer(2, mid);
              if (!child_point.next())
                fail("collection_store", "postorder child index gap");
              auto block = child_point.integer(0);
              child_point.reset();
              auto visible =
                  tree.locate(s->root->id, s->projection->blocks, {block, 0});
              if (!visible)
                fail("collection_store", "postorder child visibility mismatch");
              if (*visible <= rank)
                lo = mid + 1;
              else
                hi = mid;
            }
            return lo;
          };
          // Direct child headers are monotone in visible preorder. Seek the
          // child containing the mask's first rank and stop past its last rank;
          // unrelated sibling prefixes/suffixes never require enumeration.
          auto first = upper(run.mask.front().first);
          f.first_child = first ? first - 1 : 0;
          f.last_child = upper(run.mask.back().second - 1);
          f.child = run.reverse ? f.last_child : f.first_child - 1;
        }
        if (run.reverse ? f.child <= f.first_child
                        : f.child >= f.last_child - 1) {
          ++f.phase;
          continue;
        }
        child.text(1, f.bucket);
        child.integer(2, f.child);
        if (!child.next()) {
          child.reset();
          ++f.phase;
          continue;
        }
        auto bucket = child.text(0);
        auto block = child.integer(1);
        f.child = child.integer(2);
        child.reset();
        if (f.child < f.first_child || f.child >= f.last_child)
          fail("collection_store", "postorder child range mismatch");
        if (stack.size() >= 257)
          fail("resource_exhausted", "postorder hierarchy depth256");
        stack.push_back(frame(bucket, block));
      }
    }
    return true;
  }

public:
  using Visit = std::function<bool(const std::string &, const std::string &)>;
  OrderedEnumerator(MemberEvaluator &members, std::function<void()> check,
                    std::string kind = "any",
                    std::function<void(const std::string &)> scanned = {})
      : members_(members), check_(std::move(check)), kind_(std::move(kind)),
        scanned_(std::move(scanned)) {}
  bool each(const std::shared_ptr<Selection> &s, const Visit &visit,
            int depth = 1) {
    check_();
    if (depth > 16)
      fail("resource_exhausted", "ordered selection depth16");
    if (s->enumeration != "selection_order.v1")
      fail("not_supported", "ordered selection required");
    auto emit = [&](const std::string &kind, const std::string &identity) {
      check_();
      if (scanned_)
        scanned_(kind);
      return kind_ != "any" && kind_ != kind ? true : visit(kind, identity);
    };
    if (s->op == "keys") {
      for (auto &[kind, identity] : s->ordered_keys)
        if (!emit(kind, identity))
          return false;
      return true;
    }
    if (s->op == "materialized") {
      Stmt scan(members_.database(s->allocation.file),
                kind_ == "any"
                    ? "SELECT kind,identity FROM members ORDER BY member_rank"
                    : "SELECT kind,identity FROM members WHERE kind=?1 ORDER "
                      "BY member_rank");
      if (kind_ != "any")
        scan.text(1, kind_);
      while (scan.next())
        if (!emit(scan.text(0), scan.text(1)))
          return false;
      return true;
    }
    if (s->op == "copy")
      return each(s->left, visit, depth + 1);
    if (s->op == "retarget")
      return each(
          s->left,
          [&](const auto &kind, const auto &identity) {
            return !members_.member(s, kind, identity) || visit(kind, identity);
          },
          depth + 1);
    if (s->left) {
      bool keep_matches = s->op == "intersect";
      if (!each(
              s->left,
              [&](const auto &kind, const auto &identity) {
                if (s->op == "append")
                  return visit(kind, identity);
                return members_.member(s->right, kind, identity) !=
                           keep_matches ||
                       visit(kind, identity);
              },
              depth + 1))
        return false;
      if (s->op != "append" && s->op != "toggle")
        return true;
      return each(
          s->right,
          [&](const auto &kind, const auto &identity) {
            return members_.member(s->left, kind, identity) ||
                   visit(kind, identity);
          },
          depth + 1);
    }
    auto *db = members_.database(s->projection->allocation.file);
    ProjectionRankTree tree(members_.database(s->root->rank_file()), check_);
    Stmt block(db, "SELECT is_group,bucket FROM blocks WHERE block_id=?1"),
        entry(db, "SELECT address_key FROM entries WHERE bucket=?1 AND "
                  "member_rank=?2");
    for (const auto &run : s->ordered_runs) {
      if (s->traversal == "postorder") {
        if (!postorder(s, run, emit))
          return false;
        continue;
      }
      for (std::size_t i = 0; i < run.mask.size(); ++i) {
        auto range = run.mask[run.reverse ? run.mask.size() - 1 - i : i];
        Int rank = run.reverse ? range.second - 1 : range.first;
        while (true) {
          check_();
          auto pos = tree.select(s->root->id, s->projection->blocks, rank);
          block.integer(1, pos.block);
          if (!block.next())
            fail("collection_store", "ordered run block missing");
          bool group = block.integer(0) != 0;
          auto identity = block.text(1);
          block.reset();
          if (!group && kind_ == "group") {
            Stmt weight(db, "SELECT row_weight FROM blocks WHERE block_id=?1");
            weight.integer(1, pos.block);
            if (!weight.next())
              fail("collection_store", "group iterator block missing");
            if (run.reverse) {
              auto first = rank - pos.offset;
              if (first <= range.first)
                break;
              rank = first - 1;
            } else {
              auto end = rank + (weight.integer(0) - pos.offset);
              if (end >= range.second)
                break;
              rank = end;
            }
            continue;
          }
          if (!group) {
            entry.text(1, identity);
            entry.integer(2, pos.offset);
            if (!entry.next())
              fail("collection_store", "ordered run entry missing");
            identity = entry.text(0);
            entry.reset();
          }
          if (!emit(group ? "group" : "entry", identity))
            return false;
          if (run.reverse ? rank == range.first : rank == range.second - 1)
            break;
          rank += run.reverse ? -1 : 1;
        }
      }
    }
    return true;
  }
};
std::vector<Json> cells(int kind, const std::map<std::string, Json> &values) {
  auto &schema = schemas().at(kind);
  std::vector<Json> out(schema.visible, nullptr);
  for (int i = 0; i < schema.visible; ++i) {
    auto v = values.find(schema.columns[i]);
    if (v != values.end())
      out[i] = v->second;
  }
  return out;
}
} // namespace
bool CollectionProjectionService::Impl::eligible(const Projection &p,
                                                 const std::string &kind,
                                                 const std::string &name) {
  Db db(p.allocation.file, true);
  return position(db.db, kind, name).has_value();
}
bool CollectionProjectionService::Impl::member(
    const std::shared_ptr<Selection> &s, const std::string &kind,
    const std::string &name) {
  MemberEvaluator evaluator([] {});
  return evaluator.member(s, kind, name);
}
void CollectionProjectionService::Impl::create_selection(
    const std::string &name, const std::string &definition) {
  configured();
  id(Json(name));
  auto d = parse(definition);
  if (str(d.at("version")) != "collection_row_selection.v1")
    fail("invalid_argument", "row selection version");
  auto op = str(d.at("op"));
  auto s = std::make_shared<Selection>();
  s->id = name;
  s->op = op;
  s->definition = d.dump();
  s->expires = now() + ttl;
  std::lock_guard lock(mutex);
  sweep_locked();
  if (selections.contains(name))
    fail("conflict", "selection exists");
  if (op == "all_visible" || op == "ranges") {
    if (op == "all_visible")
      shape(d, {"version", "op", "view_id", "view_version"});
    else
      shape(d, {"version", "op", "view_id", "view_version", "ranges"});
    s->root = root_locked(id(d["view_id"]), number(d["view_version"]));
    s->projection = s->root->projection;
    Db db(s->root->rank_file(), true);
    ProjectionRankTree t(db.db, [] {});
    auto count = t.counts(s->root->id);
    if (op == "all_visible") {
      s->rows = count.rows;
      s->entries = count.entries;
    } else {
      s->ranges = ranges(d["ranges"], count.rows);
      s->rows = s->entries = 0;
      for (auto [lo, hi] : s->ranges) {
        s->rows += hi - lo;
        s->entries += t.entries_before(s->root->id, s->projection->blocks, hi) -
                      t.entries_before(s->root->id, s->projection->blocks, lo);
      }
    }
    s->groups = s->rows - s->entries;
  } else if (op == "keys") {
    shape(d, {"version", "op", "projection_id", "keys"});
    s->projection = projection_locked(id(d["projection_id"]));
    auto &keys = d["keys"];
    if (!keys.is_array() || keys.size() > 4096)
      fail("invalid_argument", "typed key limit4096");
    s->rows = s->entries = s->groups = 0;
    for (auto &k : keys) {
      auto kind = str(k.at("kind"));
      std::string identity;
      if (kind == "group") {
        shape(k, {"kind", "bucket_id"});
        identity = id(k["bucket_id"]);
      } else if (kind == "entry") {
        shape(k, {"kind", "address_key"});
        key(k["address_key"]);
        identity = str(k["address_key"]);
      } else
        fail("invalid_argument", "typed row kind");
      if (eligible(*s->projection, kind, identity) &&
          s->keys.insert({kind, identity}).second) {
        ++s->rows;
        if (kind == "group")
          ++s->groups;
        else
          ++s->entries;
      }
    }
  } else if (op == "union" || op == "intersect" || op == "difference") {
    shape(d, {"version", "op", "left_selection_id", "right_selection_id"});
    s->left = selection_locked(id(d["left_selection_id"]));
    s->right = selection_locked(id(d["right_selection_id"]));
    if (s->left->enumeration == "selection_order.v1" ||
        s->right->enumeration == "selection_order.v1")
      fail("not_supported", "use explicit ordered selection algebra");
    s->projection = s->left->projection;
    compatible(*s->projection, *s->right->projection);
    // Algebra within a profile may cross collapse versions, but metadata/filter
    // intersection is explicit through retarget, never implicit ordinal reuse.
    if (s->projection != s->right->projection)
      fail("conflict", "retarget selection before algebra across projections");
  } else
    fail("not_supported", "row selection operation");
  std::set<const Selection *> seen;
  std::function<void(const std::shared_ptr<Selection> &, int)> visit =
      [&](auto &n, int depth) {
        if (!n)
          return;
        if (depth > 16)
          fail("resource_exhausted", "selection DAG depth16");
        if (!seen.insert(n.get()).second)
          return;
        if (seen.size() > 64)
          fail("resource_exhausted", "selection DAG nodes64");
        visit(n->left, depth + 1);
        visit(n->right, depth + 1);
      };
  visit(s, 1);
  fresh(*s->projection);
  reserve("selection", name);
  s->allocation = allocate("selection-node-" + unique());
  s->rowid = next_selection_rowid++;
  selections.emplace(name, s);
}
void CollectionProjectionService::Impl::selection_action(
    Int rowid, const std::string &action) {
  if (action != "release" && action != "cancel")
    fail("invalid_argument", "selection action cancel/release");
  std::lock_guard lock(mutex);
  for (auto it = selections.begin(); it != selections.end(); ++it)
    if (it->second->rowid == rowid) {
      selections.erase(it);
      return;
    }
  fail("not_found", "row selection");
}
namespace {
// Explicit background enumeration. At most one bucket leaf cursor and one
// identity are resident, independent of N/F. Ready window reads use rank seek.
template <class Visit>
void each_row(const Projection &p, sqlite3 *db,
              const std::function<void()> &check, Visit visit) {
  Stmt blocks(db, "SELECT block_id,is_group,bucket,row_weight FROM blocks "
                  "ORDER BY block_id"),
      entries(db, "SELECT address_key,member_rank,query_rank FROM entries "
                  "WHERE bucket=?1 ORDER BY member_rank");
  while (blocks.next()) {
    check();
    auto block = blocks.integer(0), group = blocks.integer(1);
    if (!blocks.integer(3))
      continue;
    auto bucket = blocks.text(2);
    if (group)
      visit("group", bucket, bucket, ProjectionRankTree::Position{block, 0},
            Int(-1));
    else {
      entries.text(1, bucket);
      while (entries.next()) {
        check();
        visit("entry", entries.text(0), bucket,
              ProjectionRankTree::Position{block, entries.integer(1)},
              entries.integer(2));
      }
      entries.reset();
    }
  }
}
} // namespace
std::shared_ptr<Selection> CollectionProjectionService::Impl::create_ordered(
    const std::shared_ptr<Job> &j) {
  auto s = j->selection;
  check(j);
  fresh(*s->projection);
  s->id = "row-selection-" + unique();
  s->expires = now() + ttl;
  s->allocation = allocate(s->id);
  Db data(s->projection->allocation.file, true);
  Progress meter(data.db, [&](Int n) { check(j, n); }, j->sqlite_error);
  if (s->op == "keys") {
    std::vector<std::pair<std::string, std::string>> kept;
    s->rows = s->entries = s->groups = 0;
    for (auto &k : s->ordered_keys) {
      check(j);
      if (position(data.db, k.first, k.second) && s->keys.insert(k).second) {
        kept.push_back(k);
        ++s->rows;
        if (k.first == "entry")
          ++s->entries;
        else
          ++s->groups;
      }
    }
    s->ordered_keys = std::move(kept);
  } else if (s->op == "all_visible") {
    RankRead ranks(s->root, data.db);
    ranks.meter([&](Int n) { check(j, n); }, j->sqlite_error);
    ProjectionRankTree tree(ranks.db, [&] { check(j); });
    auto count = tree.counts(s->root->id);
    s->rows = count.rows;
    s->entries = count.entries;
    s->groups = count.rows - count.entries;
    if (!s->ordered_runs.empty())
      s->ordered_runs[0].mask = {{0, count.rows}};
  } else if (s->op == "ranges") {
    std::map<Int, Int> covered;
    std::vector<Selection::Run> kept;
    for (auto run : s->ordered_runs) {
      check(j);
      std::vector<Selection::Run> pieces;
      auto cursor = run.first;
      auto it = covered.upper_bound(cursor);
      if (it != covered.begin())
        --it;
      for (; it != covered.end() && it->first < run.last; ++it) {
        check(j);
        if (it->second <= cursor)
          continue;
        if (it->first > cursor)
          pieces.push_back(
              {cursor, std::min(it->first, run.last), run.reverse});
        cursor = std::max(cursor, it->second);
        if (cursor >= run.last)
          break;
      }
      if (cursor < run.last)
        pieces.push_back({cursor, run.last, run.reverse});
      if (!pieces.empty()) {
        for (const auto &piece : pieces)
          run.mask.emplace_back(piece.first, piece.last);
        kept.push_back(std::move(run));
      }
      auto lo = run.first, hi = run.last;
      it = covered.lower_bound(lo);
      if (it != covered.begin() && std::prev(it)->second >= lo)
        --it;
      while (it != covered.end() && it->first <= hi) {
        check(j);
        lo = std::min(lo, it->first);
        hi = std::max(hi, it->second);
        it = covered.erase(it);
      }
      covered.emplace(lo, hi);
    }
    s->ordered_runs = std::move(kept);
    for (auto range : covered)
      s->ranges.emplace_back(range.first, range.second);
    if (s->ranges.empty())
      s->rows = s->entries = s->groups = 0;
  } else if (s->op == "copy") {
    s->rows = s->left->rows;
    s->entries = s->left->entries;
    s->groups = s->left->groups;
  }
  check(j);
  fresh(*s->projection);
  return s;
}
std::shared_ptr<Selection>
CollectionProjectionService::Impl::materialize(const std::shared_ptr<Job> &j) {
  auto out = std::make_shared<Selection>();
  out->id = "row-selection-" + unique();
  out->expires = now() + ttl;
  out->projection = j->projection;
  out->left = j->selection;
  if (j->op == "retarget_row_selection") {
    selection_dag(out);
    out->op = "retarget";
    out->enumeration = j->selection->enumeration == "selection_order.v1"
                           ? "selection_order.v1"
                           : "unordered.v1";
    out->definition = out->enumeration == "selection_order.v1"
                          ? j->request
                          : Json{{"version", "collection_row_selection.v1"},
                                 {"op", "retarget"},
                                 {"selection_id", j->selection->id},
                                 {"target_projection_id", j->projection->id}}
                                .dump();
    out->allocation = allocate(out->id);
    fresh(*out->projection);
    return out;
  }
  out->op = "materialized";
  bool ordered =
      j->op == "first_row_selection" || str(j->spec["order"]) == "selection";
  out->enumeration = ordered ? "selection_order.v1"
                     : str(j->spec["order"]) == "visible"
                         ? "visible_order.v1"
                         : "eligible_preorder.v1";
  out->root = j->root;
  out->allocation = allocate(out->id);
  out->definition = j->request;
  out->rows = out->entries = out->groups = 0;
  Db data(out->projection->allocation.file, true), file(out->allocation.file);
  Progress file_budget(
      file.db, [&](Int n) { check(j, n); }, j->sqlite_error),
      data_budget(data.db, [&](Int n) { check(j, n); }, j->sqlite_error);
  exec(file.db,
       "PRAGMA journal_mode=OFF;PRAGMA synchronous=OFF;PRAGMA max_page_count=" +
           std::to_string(j->limits.scratch / 4096));
  exec(file.db,
       "CREATE TABLE members(member_rank INTEGER PRIMARY KEY,kind TEXT NOT "
       "NULL,identity TEXT NOT NULL,bucket TEXT NOT NULL,query_rank "
       "INTEGER,visible_rank INTEGER,UNIQUE(kind,identity))");
  if (ordered)
    exec(file.db,
         "CREATE INDEX members_kind_rank ON members(kind,member_rank)");
  Tx tx(file.db);
  Stmt put(file.db, "INSERT INTO members VALUES(?1,?2,?3,?4,?5,?6)");
  RankRead ranks(j->root, data.db);
  ranks.meter([&](Int n) { check(j, n); }, j->sqlite_error);
  ProjectionRankTree t(ranks.db, [&] { check(j); });
  MemberEvaluator evaluator([&] { check(j); }, [&](Int n) { check(j, n); },
                            &j->sqlite_error);
  auto put_row = [&](const std::string &kind, const std::string &identity,
                     const std::string &bucket,
                     ProjectionRankTree::Position pos, Int qr) {
    if (!ordered) {
      if (kind == "entry")
        ++j->entries;
      else
        ++j->groups;
    }
    std::optional<Int> vr;
    if (j->root) {
      vr = t.locate(j->root->id, out->projection->blocks, pos);
      if (!vr)
        return;
    }
    if (!evaluator.member(j->selection, kind, identity))
      return;
    put.integer(1, out->rows++);
    put.text(2, kind);
    put.text(3, identity);
    put.text(4, bucket);
    if (qr >= 0)
      put.integer(5, qr);
    else
      sqlite3_bind_null(put.s, 5);
    if (vr)
      put.integer(6, *vr);
    else
      sqlite3_bind_null(put.s, 6);
    put.next();
    put.reset();
    if (kind == "entry")
      ++out->entries;
    else
      ++out->groups;
  };
  if (ordered) {
    Stmt entry(data.db, "SELECT query_rank FROM entries WHERE address_key=?1");
    OrderedEnumerator sequence(
        evaluator, [&] { check(j); },
        j->op == "first_row_selection" ? str(j->spec["kind"]) : "any",
        [&](const auto &kind) {
          if (kind == "entry")
            ++j->entries;
          else
            ++j->groups;
        });
    sequence.each(j->selection, [&](const auto &kind, const auto &identity) {
      std::string bucket;
      auto pos = position(data.db, kind, identity, &bucket);
      if (!pos) {
        check(j);
        return true;
      }
      Int qr = -1;
      if (kind == "entry") {
        entry.text(1, identity);
        if (!entry.next())
          fail("collection_store", "ordered target entry missing");
        qr = entry.integer(0);
        entry.reset();
      }
      put_row(kind, identity, bucket, *pos, qr);
      return j->op != "first_row_selection" || out->rows == 0;
    });
  } else {
    each_row(*out->projection, data.db, [&] { check(j); }, put_row);
  }
  check(j);
  fresh(*out->projection);
  tx.commit();
  out->left.reset();
  return out;
}
void CollectionProjectionService::Impl::export_entries(
    const std::shared_ptr<Job> &j) {
  auto p = j->projection;
  auto result = "projection-entries-" + unique();
  auto allocation = allocate(result);
  Db data(p->allocation.file, true), file(allocation.file);
  Progress file_budget(
      file.db, [&](Int n) { check(j, n); }, j->sqlite_error),
      data_budget(data.db, [&](Int n) { check(j, n); }, j->sqlite_error);
  exec(file.db,
       "PRAGMA journal_mode=OFF;PRAGMA synchronous=OFF;PRAGMA max_page_count=" +
           std::to_string(j->limits.scratch / 4096));
  exec(file.db,
       "CREATE TABLE members(member_rank INTEGER PRIMARY KEY,query_rank "
       "INTEGER NOT NULL,address_key TEXT NOT NULL UNIQUE)");
  Tx tx(file.db);
  Stmt put(file.db, "INSERT INTO members VALUES(?1,?2,?3)");
  RankRead ranks(j->root, data.db);
  ranks.meter([&](Int n) { check(j, n); }, j->sqlite_error);
  ProjectionRankTree t(ranks.db, [&] { check(j); });
  Int count = 0;
  std::vector<std::pair<Int, Int>> selected_ranges, subtrees;
  if (j->op == "entries_from_visible_ranges")
    selected_ranges = ranges(j->spec["ranges"], t.counts(j->root->id).rows);
  if (j->op == "entries_in_group_subtrees") {
    Stmt group(
        data.db,
        "SELECT block,desc_last FROM groups WHERE bucket=?1 AND bucket<>?2");
    for (auto &bucket : j->spec["bucket_ids"]) {
      group.text(1, str(bucket));
      group.text(2, p->root);
      if (!group.next())
        fail("not_found", "subtree group");
      subtrees.emplace_back(group.integer(0) + 1, group.integer(1) + 1);
      group.reset();
    }
  }
  MemberEvaluator evaluator([&] { check(j); });
  each_row(
      *p, data.db, [&] { check(j); },
      [&](const std::string &kind, const std::string &identity,
          const std::string &, ProjectionRankTree::Position pos, Int qr) {
        if (kind != "entry")
          return;
        ++j->entries;
        bool include = false;
        if (j->selection)
          include = evaluator.member(j->selection, kind, identity);
        else if (j->op == "entries_from_visible_ranges") {
          auto vr = t.locate(j->root->id, p->blocks, pos);
          if (vr)
            for (auto [lo, hi] : selected_ranges)
              if (*vr >= lo && *vr < hi) {
                include = true;
                break;
              }
        } else {
          for (auto [lo, hi] : subtrees)
            if (pos.block >= lo && pos.block < hi) {
              include = true;
              break;
            }
          if (include && j->root && !t.locate(j->root->id, p->blocks, pos))
            include = false;
        }
        if (include) {
          put.integer(1, count++);
          put.integer(2, qr);
          put.text(3, identity);
          put.next();
          put.reset();
        }
      });
  check(j);
  fresh(*p);
  tx.commit();
  sets.import_keys(result, p->query, std::move(allocation), count);
  j->result_set = result;
}
std::vector<Json> CollectionProjectionService::Impl::location(
    const std::shared_ptr<Root> &root, const std::string &view,
    const std::string &kind, const std::string &identity) {
  auto p = root->projection;
  Db db(p->allocation.file, true);
  RankRead ranks(root, db.db);
  ProjectionRankTree tree(ranks.db, [] {});
  auto pos = position(db.db, kind, identity);
  std::string state = "absent", bucket, parent;
  Json expanded = nullptr, vr = nullptr, path = Json::array();
  if (kind == "group") {
    bucket = identity;
    Stmt group(db.db, "SELECT bucket,parent,eligible,block FROM groups WHERE "
                      "bucket=?1 AND bucket<>?2");
    group.text(1, identity);
    group.text(2, p->root);
    if (group.next()) {
      bucket = identity;
      parent = group.text(1);
      state = group.integer(2) ? "hidden" : "filtered";
      expanded = tree.expanded(root->id, p->blocks, group.integer(3)) ? 1 : 0;
    }
  } else {
    Stmt entry(db.db, "SELECT bucket FROM entries WHERE address_key=?1");
    entry.text(1, identity);
    if (entry.next()) {
      bucket = entry.text(0);
      parent = bucket;
      state = "hidden";
    } else {
      // A captured base entry absent from Q is filtered, rather than absent.
      Db facts(p->query->index_file, true);
      entry_scope::verify(facts.db,p->query->index_metadata);
      Stmt exists(facts.db, "SELECT 1 FROM functions WHERE address_key=?1");
      exists.text(1, identity);
      if (exists.next()) {
        state = "filtered";
        Stmt owner(db.db,
                   "SELECT bucket FROM captured_intents WHERE address_key=?1");
        owner.text(1, identity);
        bucket = owner.next() ? owner.text(0) : p->root;
        parent = bucket;
      }
    }
  }
  if (pos) {
    auto rank = tree.locate(root->id, p->blocks, *pos);
    if (rank) {
      state = "visible";
      vr = *rank;
    }
  }
  if (!parent.empty()) {
    std::vector<Json> reverse;
    Stmt ancestor(db.db, "SELECT parent,label FROM groups WHERE bucket=?1");
    for (int d = 0; parent != p->root; ++d) {
      if (d >= 256)
        fail("collection_store", "ancestor depth");
      ancestor.text(1, parent);
      if (!ancestor.next())
        fail("collection_store", "ancestor missing");
      reverse.push_back(
          Json{{"bucket_id", parent}, {"label", ancestor.text(1)}});
      parent = ancestor.text(0);
      ancestor.reset();
    }
    for (auto it = reverse.rbegin(); it != reverse.rend(); ++it)
      path.push_back(*it);
  }
  return cells(
      5, {{"row_kind", kind},
          {"bucket_id", bucket.empty() ? Json(nullptr) : Json(bucket)},
          {"address_key", kind == "entry" ? Json(identity) : Json(nullptr)},
          {"location_state", state},
          {"visible_rank", vr},
          {"expanded", expanded},
          {"ancestor_label_path_json", path.dump()},
          {"projection_id", p->id},
          {"namespace_version", std::to_string(p->version)},
          {"view_id", view},
          {"view_version", std::to_string(root->version)}});
}
std::vector<Json> CollectionProjectionService::Impl::view_row(
    const std::shared_ptr<Root> &root, const std::string &view, Int rank,
    sqlite3 *db, sqlite3 *ranks, std::uint64_t columns) {
  auto p = root->projection;
  ProjectionRankTree tree(ranks, [] {});
  auto pos = tree.select(root->id, p->blocks, rank);
  Stmt block(db, "SELECT is_group,bucket FROM blocks WHERE block_id=?1");
  block.integer(1, pos.block);
  if (!block.next())
    fail("collection_store", "visible block missing");
  bool is_group = block.integer(0);
  auto bucket = block.text(1);
  Stmt group(db, "SELECT "
                 "parent,label,metadata,depth,group_rank,direct_count,child_"
                 "groups,child_rank FROM groups WHERE bucket=?1");
  group.text(1, bucket);
  if (!group.next())
    fail("collection_store", "visible owner missing");
  auto parent = is_group ? group.text(0) : bucket;
  std::map<std::string, Json> out = {
      {"visible_rank", rank},
      {"row_kind", is_group ? "group" : "entry"},
      {"bucket_id", bucket},
      {"parent_bucket_id", parent},
      {"depth", is_group ? group.integer(3) - 1 : group.integer(3)},
      {"child_row_count", is_group ? group.integer(5) + group.integer(6) : 0},
      {"projection_id", p->id},
      {"namespace_version", std::to_string(p->version)},
      {"view_id", view},
      {"view_version", std::to_string(root->version)},
      {"query_id", p->query->id},
      {"spec_hash", p->query->spec_hash},
      {"fact_coverage", p->query->fact_coverage},
      {"source_context", context(p->query->token)}};
  Int sibling_ordinal = 0;
  if (is_group) {
    out["group_rank"] = group.integer(4);
    out["label"] = group.text(1);
    out["metadata_json"] = group.text(2);
    out["expanded"] = tree.expanded(root->id, p->blocks, pos.block) ? 1 : 0;
    sibling_ordinal = group.integer(7);
  } else {
    Stmt entry(db, "SELECT address_key,query_rank FROM entries WHERE bucket=?1 "
                   "AND member_rank=?2");
    entry.text(1, bucket);
    entry.integer(2, pos.offset);
    if (!entry.next())
      fail("collection_store", "visible entry missing");
    auto key = entry.text(0);
    auto qr = entry.integer(1);
    out["address_key"] = key;
    out["member_rank"] = pos.offset;
    out["query_rank"] = qr;
    sibling_ordinal = group.integer(6) + pos.offset;
    const char *names[] = {"addr",        "name",      "size",
                           "end_addr",    "flags",     "namespace",
                           "prototype",   "no_return", "signature_source",
                           "segment_name"};
    std::string sql = "SELECT ";
    bool needs_facts = false;
    auto &fields = schemas()[4].columns;
    auto requested = [&](const char *name) {
      auto bit = std::find(fields.begin(), fields.end(), name) - fields.begin();
      return (columns & (UINT64_C(1) << bit)) != 0;
    };
    for (int i = 0; i < 10; ++i) {
      if (i)
        sql += ",";
      bool want = requested(names[i]);
      sql += want ? names[i] : "NULL";
      needs_facts = needs_facts || want;
    }
    if (needs_facts) {
      Stmt facts(db, sql + " FROM facts.functions WHERE address_key=?1");
      facts.text(1, key);
      if (!facts.next())
        fail("collection_store", "entry facts missing");
      for (int i = 0; i < 10; ++i)
        out[names[i]] = facts.value(i);
    }
    if (p->query->formatted && requested("display_fields")) {
      Stmt display(
          db, "SELECT display_fields FROM q.rendered WHERE address_key=?1");
      display.text(1, key);
      if (!display.next())
        fail("collection_store", "entry display missing");
      out["display_fields"] = display.text(0);
    }
  }
  Stmt parent_group(db,
                    "SELECT parent,block,child_groups,direct_count,child_rank "
                    "FROM groups WHERE bucket=?1");
  parent_group.text(1, parent);
  if (!parent_group.next())
    fail("collection_store", "parent missing");
  out["has_next_sibling"] =
      sibling_ordinal + 1 < parent_group.integer(2) + parent_group.integer(3)
          ? 1
          : 0;
  if (parent != p->root) {
    auto parent_rank =
        tree.locate(root->id, p->blocks, {parent_group.integer(1), 0});
    if (!parent_rank)
      fail("collection_store", "visible row has hidden parent");
    out["parent_visible_rank"] = *parent_rank;
  }
  Json ancestors = Json::array();
  std::vector<bool> reverse;
  auto ancestor = parent;
  parent_group.reset();
  for (int depth = 0; ancestor != p->root; ++depth) {
    if (depth >= 256)
      fail("collection_store", "ancestor depth");
    parent_group.text(1, ancestor);
    if (!parent_group.next())
      fail("collection_store", "ancestor missing");
    auto above = parent_group.text(0);
    auto ordinal = parent_group.integer(4);
    parent_group.reset();
    parent_group.text(1, above);
    if (!parent_group.next())
      fail("collection_store", "ancestor parent missing");
    reverse.push_back(ordinal + 1 <
                      parent_group.integer(2) + parent_group.integer(3));
    parent_group.reset();
    ancestor = above;
  }
  for (auto it = reverse.rbegin(); it != reverse.rend(); ++it)
    ancestors.push_back(*it);
  out["ancestor_next_siblings_json"] = ancestors.dump();
  return cells(4, out);
}

namespace {
const std::vector<Schema> &schemas() {
  static const std::vector<Schema> result = {
      {"collection_projection_jobs",
       {"job_id",
        "idempotency_key",
        "request_json",
        "budget_json",
        "action",
        "state",
        "phase",
        "entries_scanned",
        "groups_scanned",
        "count_kind",
        "result_projection_id",
        "result_view_id",
        "result_view_version",
        "result_set_id",
        "result_selection_id",
        "result_index_id",
        "error_code",
        "error",
        "expires_unix_ms",
        "_job_id",
        "_idempotency_key"},
       19,
       "job_id TEXT,idempotency_key TEXT,request_json TEXT,budget_json "
       "TEXT,action TEXT,state TEXT,phase TEXT,entries_scanned "
       "INTEGER,groups_scanned INTEGER,count_kind TEXT,result_projection_id "
       "TEXT,result_view_id TEXT,result_view_version TEXT,result_set_id "
       "TEXT,result_selection_id TEXT,result_index_id TEXT,error_code "
       "TEXT,error TEXT,expires_unix_ms INTEGER,_job_id TEXT "
       "HIDDEN,_idempotency_key TEXT HIDDEN"},
      {"collection_projection_info",
       {"projection_id", "partition_id", "root_bucket_id", "namespace_version",
        "query_id", "index_id", "spec_hash", "source_context", "fact_coverage",
        "policy_json", "state", "matching_entry_count", "eligible_group_count",
        "structural_group_count", "namespace_is_current", "error",
        "expires_unix_ms", "_projection_id"},
       17,
       "projection_id TEXT,partition_id TEXT,root_bucket_id "
       "TEXT,namespace_version TEXT,query_id TEXT,index_id TEXT,spec_hash "
       "TEXT,source_context TEXT,fact_coverage TEXT,policy_json TEXT,state "
       "TEXT,matching_entry_count INTEGER,eligible_group_count "
       "INTEGER,structural_group_count INTEGER,namespace_is_current "
       "INTEGER,error TEXT,expires_unix_ms INTEGER,_projection_id TEXT HIDDEN"},
      {"collection_projection_groups",
       {"group_rank", "bucket_id", "parent_bucket_id", "label", "order_key",
        "metadata_json", "eligible", "direct_match_count",
        "subtree_match_count", "eligible_child_group_count", "projection_id",
        "namespace_version", "_projection_id", "_bucket_id",
        "_parent_bucket_id", "_start_rank", "_limit"},
       12,
       "group_rank INTEGER,bucket_id TEXT,parent_bucket_id TEXT,label "
       "TEXT,order_key TEXT,metadata_json TEXT,eligible "
       "INTEGER,direct_match_count INTEGER,subtree_match_count "
       "INTEGER,eligible_child_group_count INTEGER,projection_id "
       "TEXT,namespace_version TEXT,_projection_id TEXT HIDDEN,_bucket_id TEXT "
       "HIDDEN,_parent_bucket_id TEXT HIDDEN,_start_rank INTEGER HIDDEN,_limit "
       "INTEGER HIDDEN"},
      {"collection_view_info",
       {"view_id", "view_version", "projection_id", "default_expanded", "state",
        "count_kind", "visible_row_count", "visible_entry_count",
        "namespace_is_current", "error", "expires_unix_ms", "_view_id",
        "_view_version"},
       11,
       "view_id TEXT,view_version TEXT,projection_id TEXT,default_expanded "
       "INTEGER,state TEXT,count_kind TEXT,visible_row_count "
       "INTEGER,visible_entry_count INTEGER,namespace_is_current INTEGER,error "
       "TEXT,expires_unix_ms INTEGER,_view_id TEXT HIDDEN,_view_version TEXT "
       "HIDDEN"},
      {"collection_view_rows",
       {"visible_rank",
        "row_kind",
        "bucket_id",
        "parent_bucket_id",
        "address_key",
        "group_rank",
        "member_rank",
        "query_rank",
        "label",
        "expanded",
        "metadata_json",
        "depth",
        "parent_visible_rank",
        "child_row_count",
        "has_next_sibling",
        "ancestor_next_siblings_json",
        "addr",
        "name",
        "size",
        "end_addr",
        "flags",
        "namespace",
        "prototype",
        "no_return",
        "signature_source",
        "segment_name",
        "display_fields",
        "projection_id",
        "namespace_version",
        "view_id",
        "view_version",
        "query_id",
        "spec_hash",
        "fact_coverage",
        "source_context",
        "_view_id",
        "_view_version",
        "_start_rank",
        "_limit"},
       35,
       "visible_rank INTEGER,row_kind TEXT,bucket_id TEXT,parent_bucket_id "
       "TEXT,address_key TEXT,group_rank INTEGER,member_rank "
       "INTEGER,query_rank INTEGER,label TEXT,expanded INTEGER,metadata_json "
       "TEXT,depth INTEGER,parent_visible_rank INTEGER,child_row_count "
       "INTEGER,has_next_sibling INTEGER,ancestor_next_siblings_json TEXT,addr "
       "INTEGER,name TEXT,size INTEGER,end_addr INTEGER,flags "
       "INTEGER,namespace TEXT,prototype TEXT,no_return "
       "INTEGER,signature_source TEXT,segment_name TEXT,display_fields "
       "TEXT,projection_id TEXT,namespace_version TEXT,view_id "
       "TEXT,view_version TEXT,query_id TEXT,spec_hash TEXT,fact_coverage "
       "TEXT,source_context TEXT,_view_id TEXT HIDDEN,_view_version TEXT "
       "HIDDEN,_start_rank INTEGER HIDDEN,_limit INTEGER HIDDEN"},
      {"collection_view_locations",
       {"row_kind", "bucket_id", "address_key", "location_state",
        "visible_rank", "expanded", "ancestor_label_path_json", "projection_id",
        "namespace_version", "view_id", "view_version", "_view_id",
        "_view_version", "_bucket_id", "_address_key"},
       11,
       "row_kind TEXT,bucket_id TEXT,address_key TEXT,location_state "
       "TEXT,visible_rank INTEGER,expanded INTEGER,ancestor_label_path_json "
       "TEXT,projection_id TEXT,namespace_version TEXT,view_id "
       "TEXT,view_version TEXT,_view_id TEXT HIDDEN,_view_version TEXT "
       "HIDDEN,_bucket_id TEXT HIDDEN,_address_key TEXT HIDDEN"},
      {"collection_row_selections",
       {"selection_id", "definition_json", "action", "state", "count_kind",
        "row_count", "group_count", "entry_count", "error", "expires_unix_ms",
        "enumeration_profile", "projection_id", "_selection_id"},
       12,
       "selection_id TEXT,definition_json TEXT,action TEXT,state "
       "TEXT,count_kind TEXT,row_count INTEGER,group_count INTEGER,entry_count "
       "INTEGER,error TEXT,expires_unix_ms INTEGER,enumeration_profile TEXT,"
       "projection_id TEXT,_selection_id TEXT HIDDEN"},
      {"collection_row_selection_membership",
       {"visible_rank", "row_kind", "bucket_id", "address_key", "member",
        "_selection_id", "_view_id", "_view_version", "_start_rank", "_limit"},
       5,
       "visible_rank INTEGER,row_kind TEXT,bucket_id TEXT,address_key "
       "TEXT,member INTEGER,_selection_id TEXT HIDDEN,_view_id TEXT "
       "HIDDEN,_view_version TEXT HIDDEN,_start_rank INTEGER HIDDEN,_limit "
       "INTEGER HIDDEN"},
      {"collection_row_selection_rows",
       {"member_rank", "visible_rank", "row_kind", "bucket_id", "address_key",
        "label", "metadata_json", "display_fields", "query_rank", "spec_hash",
        "projection_id", "namespace_version", "view_id", "view_version",
        "source_context", "_materialized_selection_id", "_start_rank",
        "_limit"},
       15,
       "member_rank INTEGER,visible_rank INTEGER,row_kind TEXT,bucket_id "
       "TEXT,address_key TEXT,label TEXT,metadata_json TEXT,display_fields "
       "TEXT,query_rank INTEGER,spec_hash TEXT,projection_id "
       "TEXT,namespace_version TEXT,view_id TEXT,view_version "
       "TEXT,source_context TEXT,_materialized_selection_id TEXT "
       "HIDDEN,_start_rank INTEGER HIDDEN,_limit INTEGER HIDDEN"},
      {"collection_metadata_indexes",
       {"index_id", "partition_id", "profile_json", "state",
        "namespace_version", "error", "_index_id", "_partition_id"},
       6,
       "index_id TEXT,partition_id TEXT,profile_json TEXT,state "
       "TEXT,namespace_version TEXT,error TEXT,_index_id TEXT "
       "HIDDEN,_partition_id TEXT HIDDEN"},
      {"collection_label_lookups",
       {"bucket_id", "group_key", "label", "metadata_json", "namespace_version",
        "index_id", "_partition_id", "_expected_version", "_index_id",
        "_group_key", "_label"},
       6,
       "bucket_id TEXT,group_key TEXT,label TEXT,metadata_json "
       "TEXT,namespace_version TEXT,index_id TEXT,_partition_id TEXT "
       "HIDDEN,_expected_version TEXT HIDDEN,_index_id TEXT HIDDEN,_group_key "
       "TEXT HIDDEN,_label TEXT HIDDEN"},
      {"collection_label_presence",
       {"index_id", "namespace_version", "group_key", "label", "present",
        "_partition_id", "_expected_version", "_index_id", "_group_key",
        "_label"},
       5,
       "index_id TEXT,namespace_version TEXT,group_key TEXT,label TEXT,present "
       "INTEGER,"
       "_partition_id TEXT HIDDEN,_expected_version TEXT HIDDEN,_index_id TEXT "
       "HIDDEN,"
       "_group_key TEXT HIDDEN,_label TEXT HIDDEN"},

  };
  return result;
}
} // namespace
std::vector<Row>
CollectionProjectionService::Impl::read(int kind, const Args &args,
                                        std::uint64_t columns) {
  configured();
  auto &schema = schemas().at(kind);
  auto input = [&](const char *name) {
    auto i = std::find(schema.columns.begin(), schema.columns.end(), name);
    if (i == schema.columns.end())
      fail("collection_store", "unknown schema input");
    return static_cast<int>(i - schema.columns.begin());
  };
  auto required_id = [&](const char *n) {
    return id(Json(required(args, input(n))));
  };
  auto required_number = [&](const char *n) { return integer(args, input(n)); };
  std::vector<Row> out;
  auto append = [&](std::vector<Json> values, Int rowid = 0) {
    out.push_back(
        {rowid ? rowid : static_cast<Int>(out.size() + 1), std::move(values)});
  };
  if (kind == 0) {
    auto name = optional(args, input("_job_id"));
    if (!name)
      name = optional(args, 0);
    auto key = optional(args, input("_idempotency_key"));
    if (bool(name) == bool(key))
      fail("invalid_argument", "exactly one job/idempotency equality required");
    if (name)
      id(Json(*name));
    else
      id(Json(*key));
    std::lock_guard lock(mutex);
    sweep_locked();
    for (auto &[id, j] : jobs)
      if (name ? j->id == *name : j->key == *key) {
        std::map<std::string, Json> row = {
            {"job_id", j->id},
            {"idempotency_key", j->key},
            {"request_json", j->request},
            {"budget_json", j->budget},
            {"action", ""},
            {"state", j->state},
            {"phase", j->phase},
            {"entries_scanned", j->entries.load()},
            {"groups_scanned", j->groups.load()},
            {"count_kind", j->state == "ready" ? "exact" : "unknown"},
            {"error_code",
             j->error.empty() ? "" : j->error.substr(0, j->error.find(':'))},
            {"error", j->error},
            {"expires_unix_ms", wall() + std::max<Int>(0, j->expires - now())}};
        if (j->state == "ready") {
          if (!j->result_projection.empty())
            row["result_projection_id"] = j->result_projection;
          if (!j->result_view.empty())
            row["result_view_id"] = j->result_view;
          if (j->result_version)
            row["result_view_version"] = std::to_string(j->result_version);
          if (!j->result_set.empty())
            row["result_set_id"] = j->result_set;
          if (!j->result_selection.empty())
            row["result_selection_id"] = j->result_selection;
          if (!j->result_index.empty())
            row["result_index_id"] = j->result_index;
        }
        append(cells(kind, row), j->rowid);
        break;
      }
    return out;
  }
  if (kind == 9 || kind == 10 || kind == 11) {
#ifndef GHIDRASQL_COLLECTION_PROJECTION_LAB
    if (kind == 11)
      fail("not_supported", "label presence lab disabled");
#endif
    Db file(store, true);
    Tx tx(file.db, false);
    auto *db = file.db;
    if (kind == 9) {
      auto index = optional(args, input("_index_id")),
           partition = optional(args, input("_partition_id"));
      if (bool(index) == bool(partition))
        fail("invalid_argument", "metadata index point OR partition required");
      Stmt s(db, index ? "SELECT index_id,partition_id,profile,state,version "
                         "FROM metadata_indexes WHERE index_id=?1"
                       : "SELECT index_id,partition_id,profile,state,version "
                         "FROM metadata_indexes WHERE partition_id=?1 AND "
                         "state='ready' ORDER BY index_id LIMIT 8");
      s.text(1, id(Json(index ? *index : *partition)));
      while (s.next())
        append(cells(kind, {{"index_id", s.text(0)},
                            {"partition_id", s.text(1)},
                            {"profile_json", s.text(2)},
                            {"state", s.text(3)},
                            {"namespace_version", std::to_string(s.integer(4))},
                            {"error", ""}}));
      return out;
    }
    auto partition = required_id("_partition_id"),
         index = required_id("_index_id"), group = required_id("_group_key");
    auto version = required_number("_expected_version");
    auto label = required(args, input("_label"));
    if (label.size() > 4096 || label.find('\0') != std::string::npos)
      fail("invalid_argument", "label bytes/NUL");
    if (namespace_version(db, partition) != version)
      fail("conflict", "namespace version changed");
    Stmt descriptor(db, "SELECT state,version FROM metadata_indexes WHERE "
                        "index_id=?1 AND partition_id=?2");
    descriptor.text(1, index);
    descriptor.text(2, partition);
    if (!descriptor.next() || descriptor.text(0) != "ready")
      fail("not_found", "ready metadata index");
    if (descriptor.integer(1) != version)
      fail("conflict", "metadata index coverage version");
    if (kind == 11) {
      Stmt presence(db, "SELECT EXISTS(SELECT 1 FROM metadata_labels WHERE "
                        "index_id=?1 AND group_key=?2 AND label=?3 LIMIT 1)");
      presence.text(1, index);
      presence.text(2, group);
      presence.text(3, label);
      if (!presence.next())
        fail("collection_store", "label presence result missing");
      append(cells(kind, {{"index_id", index},
                          {"namespace_version", std::to_string(version)},
                          {"group_key", group},
                          {"label", label},
                          {"present", presence.integer(0)}}));
      return out;
    }
    Stmt lookup(db, "SELECT l.bucket_id,l.group_key,l.label,b.metadata FROM "
                    "metadata_labels l JOIN buckets b ON b.partition_id=?1 AND "
                    "b.id=l.bucket_id WHERE l.index_id=?2 AND l.group_key=?3 "
                    "AND l.label=?4 ORDER BY l.bucket_id LIMIT 2");
    lookup.text(1, partition);
    lookup.text(2, index);
    lookup.text(3, group);
    lookup.text(4, label);
    while (lookup.next())
      append(cells(kind, {{"bucket_id", lookup.text(0)},
                          {"group_key", lookup.text(1)},
                          {"label", lookup.text(2)},
                          {"metadata_json", lookup.text(3)},
                          {"namespace_version", std::to_string(version)},
                          {"index_id", index}}));
    if (out.size() > 1)
      fail("conflict", "metadata label is ambiguous");
    return out;
  }
  std::shared_ptr<Projection> p;
  std::shared_ptr<Root> root;
  std::shared_ptr<Selection> selection;
  std::string view;
  {
    std::lock_guard lock(mutex);
    if (kind == 1 || kind == 2)
      p = projection_locked(required_id("_projection_id"));
    else if (kind == 3 || kind == 4 || kind == 5 || kind == 7) {
      view = required_id("_view_id");
      root = root_locked(view, required_number("_view_version"));
      p = root->projection;
    } else {
      auto key_input =
          kind == 8 ? "_materialized_selection_id" : "_selection_id";
      auto name = optional(args, input(key_input));
      if (!name && kind == 6)
        name = optional(args, 0);
      if (!name)
        fail("invalid_argument", "selection point equality required");
      selection = selection_locked(id(Json(*name)));
      p = selection->projection;
    }
    if (kind == 7)
      selection = selection_locked(required_id("_selection_id"));
  }
  std::string state = "ready", error;
  try {
    fresh(*p);
  } catch (const std::exception &e) {
    if (kind != 1 && kind != 3 && kind != 6)
      throw;
    state = "stale";
    error = e.what();
  }
  auto is_current = current(*p);
  Json current_value = state == "ready" && is_current
                           ? Json(*is_current ? 1 : 0)
                           : Json(nullptr);
  if (kind == 1) {
    append(cells(kind, {{"projection_id", p->id},
                        {"partition_id", p->partition},
                        {"root_bucket_id", p->root},
                        {"namespace_version", std::to_string(p->version)},
                        {"query_id", p->query->id},
                        {"index_id", p->query->index_id},
                        {"spec_hash", p->query->spec_hash},
                        {"source_context", context(p->query->token)},
                        {"fact_coverage", p->query->fact_coverage},
                        {"policy_json", p->policy},
                        {"state", state},
                        {"matching_entry_count", p->entries},
                        {"eligible_group_count", p->eligible_groups},
                        {"structural_group_count", p->groups},
                        {"namespace_is_current", current_value},
                        {"error", error},
                        {"expires_unix_ms",
                         wall() + std::max<Int>(0, p->expires - now())}}));
    return out;
  }
  if (kind == 3) {
    Db db(root->rank_file(), true);
    ProjectionRankTree tree(db.db, [] {});
    auto count = tree.counts(root->id);
    append(cells(kind, {{"view_id", view},
                        {"view_version", std::to_string(root->version)},
                        {"projection_id", p->id},
                        {"default_expanded", root->default_expanded ? 1 : 0},
                        {"state", state},
                        {"count_kind", "exact"},
                        {"visible_row_count", count.rows},
                        {"visible_entry_count", count.entries},
                        {"namespace_is_current", current_value},
                        {"error", error},
                        {"expires_unix_ms",
                         wall() + std::max<Int>(0, root->expires - now())}}));
    return out;
  }
  if (kind == 2) {
    auto bucket = optional(args, input("_bucket_id")),
         parent = optional(args, input("_parent_bucket_id"));
    auto start = optional(args, input("_start_rank")),
         limit = optional(args, input("_limit"));
    if (bucket && (parent || start || limit) ||
        !bucket && (!parent || !start || !limit))
      fail("invalid_argument", "group point OR parent/start/limit required");
    Int first = 0, n = 1;
    if (!bucket) {
      auto win = window(args, input("_start_rank"), input("_limit"));
      first = win.first;
      n = win.second;
    }
    Db db(p->allocation.file, true);
    Stmt scan(db.db, bucket
                         ? "SELECT "
                           "group_rank,bucket,parent,label,order_key,metadata,"
                           "eligible,direct_count,subtree_count,child_groups "
                           "FROM groups WHERE bucket=?1"
                         : "SELECT "
                           "group_rank,bucket,parent,label,order_key,metadata,"
                           "eligible,direct_count,subtree_count,child_groups "
                           "FROM groups WHERE parent=?1 AND eligible=1 AND "
                           "child_rank>=?2 ORDER BY child_rank LIMIT ?3");
    scan.text(1, id(Json(bucket ? *bucket : *parent)));
    if (!bucket) {
      scan.integer(2, first);
      scan.integer(3, n);
    }
    while (scan.next())
      append(cells(kind,
                   {{"group_rank", scan.value(0)},
                    {"bucket_id", scan.text(1)},
                    {"parent_bucket_id",
                     scan.text(2).empty() ? Json(nullptr) : Json(scan.text(2))},
                    {"label", scan.text(3)},
                    {"order_key", scan.text(4)},
                    {"metadata_json", scan.text(5)},
                    {"eligible", scan.integer(6)},
                    {"direct_match_count", scan.integer(7)},
                    {"subtree_match_count", scan.integer(8)},
                    {"eligible_child_group_count", scan.integer(9)},
                    {"projection_id", p->id},
                    {"namespace_version", std::to_string(p->version)}}));
  } else if (kind == 4 || kind == 7) {
    auto [start, limit] = window(args, input("_start_rank"), input("_limit"));
    Db db(p->allocation.file, true);
    auto view_columns =
        kind == 4
            ? columns
            : ((UINT64_C(1) << 1) | (UINT64_C(1) << 2) | (UINT64_C(1) << 4));
    auto requested = [&](const char *name) {
      auto &fields = schemas()[4].columns;
      auto bit = std::find(fields.begin(), fields.end(), name) - fields.begin();
      return (view_columns & (UINT64_C(1) << bit)) != 0;
    };
    bool facts_requested = false;
    for (auto name :
         {"addr", "name", "size", "end_addr", "flags", "namespace", "prototype",
          "no_return", "signature_source", "segment_name"})
      facts_requested = facts_requested || requested(name);
    if (facts_requested)
      entry_scope::attach_verified(db.db,p->query->index_file,p->query->index_metadata);
    if (p->query->formatted && requested("display_fields"))
      attach(db.db, p->query->file, "q");
    RankRead ranks(root, db.db);
    ProjectionRankTree tree(ranks.db, [] {});
    auto count = tree.counts(root->id);
    if (kind == 7)
      compatible(*selection->projection, *p);
    Int size = 0;
    MemberEvaluator evaluator([] {});
    for (Int rank = start; rank < count.rows && rank < start + limit; ++rank) {
      auto row = view_row(root, view, rank, db.db, ranks.db, view_columns);
      if (kind == 7) {
        auto &fields = schemas()[4].columns;
        auto get = [&](const char *name) -> Json {
          return row.at(std::find(fields.begin(), fields.end(), name) -
                        fields.begin());
        };
        auto rowkind = str(get("row_kind")), bucket = str(get("bucket_id"));
        Json key = get("address_key");
        append(cells(
            kind,
            {{"visible_rank", rank},
             {"row_kind", rowkind},
             {"bucket_id", bucket},
             {"address_key", key},
             {"member", evaluator.member(selection, rowkind,
                                         rowkind == "group" ? bucket : str(key))
                            ? 1
                            : 0}}));
      } else {
        for (auto &v : row)
          size += v.is_string() ? v.get_ref<const std::string &>().size() : 8;
        if (size > 33554432)
          fail("resource_exhausted", "window payload exceeds32MiB");
        append(std::move(row));
      }
    }
  } else if (kind == 5) {
    auto bucket = optional(args, input("_bucket_id")),
         key = optional(args, input("_address_key"));
    if (bool(bucket) == bool(key))
      fail("invalid_argument", "location requires exactly one group/key");
    if (bucket)
      id(Json(*bucket));
    else
      collection_detail::key(Json(*key));
    append(location(root, view, bucket ? "group" : "entry",
                    bucket ? *bucket : *key));
  } else if (kind == 6) {
    append(
        cells(
            kind,
            {{"selection_id", selection->id},
             {"definition_json", selection->definition},
             {"action", ""},
             {"state", state},
             {"count_kind", selection->rows < 0 ? "unknown" : "exact"},
             {"row_count",
              selection->rows < 0 ? Json(nullptr) : Json(selection->rows)},
             {"group_count",
              selection->groups < 0 ? Json(nullptr) : Json(selection->groups)},
             {"entry_count", selection->entries < 0 ? Json(nullptr)
                                                    : Json(selection->entries)},
             {"error", error},
             {"enumeration_profile", selection->enumeration},
             {"projection_id", p->id},
             {"expires_unix_ms",
              wall() + std::max<Int>(0, selection->expires - now())}}),
        selection->rowid);
    return out;
  } else if (kind == 8) {
    if (selection->op != "materialized")
      fail("not_supported", "row window requires explicit materialization");
    auto [start, limit] = window(args, input("_start_rank"), input("_limit"));
    Db db(selection->allocation.file, true);
    attach(db.db, p->allocation.file, "projection");
    if (p->query->formatted)
      attach(db.db, p->query->file, "q");
    Stmt scan(db.db,
              std::string("SELECT "
                          "m.member_rank,m.visible_rank,m.kind,m.bucket,m."
                          "identity,m.query_rank,g.label,g.metadata,") +
                  (p->query->formatted ? "r.display_fields" : "NULL") +
                  " FROM members m LEFT JOIN projection.groups g ON "
                  "g.bucket=m.bucket" +
                  (p->query->formatted
                       ? " LEFT JOIN q.rendered r ON r.address_key=m.identity "
                         "AND m.kind='entry'"
                       : "") +
                  " WHERE m.member_rank>=?1 ORDER BY m.member_rank LIMIT ?2");
    scan.integer(1, start);
    scan.integer(2, limit);
    Int size = 0;
    while (scan.next()) {
      bool group = scan.text(2) == "group";
      auto values = cells(
          kind,
          {{"member_rank", scan.integer(0)},
           {"visible_rank", scan.value(1)},
           {"row_kind", scan.text(2)},
           {"bucket_id", scan.text(3)},
           {"address_key", group ? Json(nullptr) : Json(scan.text(4))},
           {"label", group ? Json(scan.text(6)) : Json(nullptr)},
           {"metadata_json", group ? Json(scan.text(7)) : Json(nullptr)},
           {"display_fields", group ? Json(nullptr) : scan.value(8)},
           {"query_rank", scan.value(5)},
           {"spec_hash", p->query->spec_hash},
           {"projection_id", p->id},
           {"namespace_version", std::to_string(p->version)},
           {"view_id", selection->root ? Json(str(Json::parse(
                                             selection->definition)["view_id"]))
                                       : Json(nullptr)},
           {"view_version", selection->root
                                ? Json(std::to_string(selection->root->version))
                                : Json(nullptr)},
           {"source_context", context(p->query->token)}});
      for (auto &v : values)
        size += v.is_string() ? v.get_ref<const std::string &>().size() : 8;
      if (size > 33554432)
        fail("resource_exhausted", "selection payload exceeds32MiB");
      append(std::move(values));
    }
  }
  fresh(*p);
  return out;
}
sqlite3_module CollectionProjectionService::Impl::module() {
  sqlite3_module m{};
  m.iVersion = 2;
  m.xCreate =
      m.xConnect = [](sqlite3 *db, void *aux, int, const char *const *argv,
                      sqlite3_vtab **out, char **message) {
        try {
          auto *a = static_cast<Module *>(aux);
          auto sql = "CREATE TABLE x(" + schemas().at(a->kind).sql + ")";
          int rc = sqlite3_declare_vtab(db, sql.c_str());
          if (rc != SQLITE_OK)
            return rc;
          auto table = std::make_unique<Table>();
          table->module = a;
          table->db = db;
          table->schema = argv[1];
          table->name = argv[2];
          xsql::detail::write_surface_connected(db, argv[0], argv[1], argv[2]);
          *out = &table.release()->base;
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
      auto &schema = schemas().at(t->module->kind);
      int next = 1;
      std::string plan;
      std::set<int> used;
      for (int i = 0; i < info->nConstraint; ++i) {
        auto &c = info->aConstraint[i];
        if (c.usable && c.op == SQLITE_INDEX_CONSTRAINT_EQ &&
            (c.iColumn >= schema.visible ||
             ((t->module->kind == 0 || t->module->kind == 6) &&
              c.iColumn == 0)) &&
            used.insert(c.iColumn).second) {
          info->aConstraintUsage[i].argvIndex = next++;
          info->aConstraintUsage[i].omit = 1;
          plan += std::to_string(c.iColumn) + ",";
        }
      }
      plan = std::to_string(info->colUsed) + ";" + plan;
      info->idxStr = sqlite3_mprintf("%s", plan.c_str());
      if (!info->idxStr)
        return SQLITE_NOMEM;
      info->needToFreeIdxStr = 1;
      info->estimatedCost = next > 1 ? 1.0 : 1e12;
      info->estimatedRows = 4096;
      return SQLITE_OK;
    } catch (const std::bad_alloc &) {
      return SQLITE_NOMEM;
    } catch (const std::exception &e) {
      v->zErrMsg = sqlite3_mprintf("%s", e.what());
      return SQLITE_ERROR;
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
      auto divider = p.find(';');
      auto columns = std::stoull(p.substr(0, divider));
      std::size_t start = divider + 1;
      for (int i = 0; i < argc; ++i) {
        auto end = p.find(',', start);
        int col = std::stoi(p.substr(start, end - start));
        start = end + 1;
        if (sqlite3_value_type(argv[i]) == SQLITE_NULL)
          args[col] = nullptr;
        else {
          auto *s = sqlite3_value_text(argv[i]);
          args[col] = std::string(reinterpret_cast<const char *>(s),
                                  sqlite3_value_bytes(argv[i]));
        }
      }
      c->at = 0;
      c->rows = t->module->owner->read(t->module->kind, args, columns);
      return SQLITE_OK;
    } catch (const std::exception &e) {
      c->rows.clear();
      cursor->pVtab->zErrMsg = sqlite3_mprintf("%s", e.what());
      return SQLITE_ERROR;
    }
  };
  m.xNext = [](sqlite3_vtab_cursor *c) {
    ++reinterpret_cast<Cursor *>(c)->at;
    return SQLITE_OK;
  };
  m.xEof = [](sqlite3_vtab_cursor *c) {
    auto *v = reinterpret_cast<Cursor *>(c);
    return v->at >= v->rows.size() ? 1 : 0;
  };
  m.xRowid = [](sqlite3_vtab_cursor *c, sqlite3_int64 *out) {
    auto *v = reinterpret_cast<Cursor *>(c);
    if (v->at >= v->rows.size())
      return SQLITE_ERROR;
    *out = v->rows[v->at].rowid;
    return SQLITE_OK;
  };
  m.xColumn = [](sqlite3_vtab_cursor *cursor, sqlite3_context *ctx, int col) {
    try {
      if (sqlite3_vtab_nochange(ctx))
        return SQLITE_OK;
      auto *c = reinterpret_cast<Cursor *>(cursor);
      auto &values = c->rows.at(c->at).values;
      if (col < 0 || col >= static_cast<int>(values.size()) ||
          values[col].is_null())
        sqlite3_result_null(ctx);
      else if (values[col].is_boolean())
        sqlite3_result_int(ctx, values[col].get<bool>() ? 1 : 0);
      else if (values[col].is_number_integer())
        sqlite3_result_int64(ctx, values[col].get<Int>());
      else {
        auto &s = values[col].get_ref<const std::string &>();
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
  m.xUpdate = [](sqlite3_vtab *v, int argc, sqlite3_value **argv,
                 sqlite3_int64 *out) {
    auto *t = reinterpret_cast<Table *>(v);
    try {
      int kind = t->module->kind;
      if ((kind != 0 && kind != 6) || argc == 1)
        fail("read_only", "projection relation/delete");
      auto &schema = schemas()[kind];
      if (argc != static_cast<int>(schema.columns.size()) + 2)
        fail("invalid_argument", "control arity");
      int action = kind == 0 ? 4 : 2;
      auto value = [&](int col) {
        auto *s = sqlite3_value_text(argv[col + 2]);
        return s ? std::string(reinterpret_cast<const char *>(s),
                               sqlite3_value_bytes(argv[col + 2]))
                 : std::string{};
      };
      if (sqlite3_value_type(argv[0]) == SQLITE_NULL) {
        if (sqlite3_value_type(argv[1]) != SQLITE_NULL)
          fail("read_only", "control rowid");
        for (int i = action + 1; i < static_cast<int>(schema.columns.size());
             ++i)
          if (sqlite3_value_type(argv[i + 2]) != SQLITE_NULL)
            fail("read_only", "control output/hidden column");
        if (kind == 0) {
          if (value(action) != "start")
            fail("invalid_argument", "job action=start");
          t->module->owner->start(value(0), value(1), value(2), value(3));
        } else {
          if (value(action) != "create")
            fail("invalid_argument", "selection action=create");
          t->module->owner->create_selection(value(0), value(1));
        }
        *out = 0;
      } else {
        if (sqlite3_value_int64(argv[0]) != sqlite3_value_int64(argv[1]))
          fail("read_only", "control rowid");
        for (int i = 0; i < static_cast<int>(schema.columns.size()); ++i)
          if (i != action && !sqlite3_value_nochange(argv[i + 2]))
            fail("read_only", "only action is writable");
        if (kind == 0)
          t->module->owner->action(sqlite3_value_int64(argv[0]), value(action));
        else
          t->module->owner->selection_action(sqlite3_value_int64(argv[0]),
                                             value(action));
        *out = sqlite3_value_int64(argv[0]);
      }
      return SQLITE_OK;
    } catch (const std::exception &e) {
      v->zErrMsg = sqlite3_mprintf("%s", e.what());
      return SQLITE_ERROR;
    }
  };
  return m;
}
CollectionProjectionService::CollectionProjectionService(
    std::shared_ptr<Source> source, QuerySetService::Acquire acquire,
    std::function<QueryResourceAllocation(const std::string &)> allocate,
    QuerySetService &sets, std::filesystem::path store, Validate validate,
    Int ttl, std::function<void()> write_guard)
    : impl_(std::make_shared<Impl>(
          std::move(source), std::move(acquire), std::move(allocate), sets,
          std::move(store), std::move(validate), ttl, std::move(write_guard))) {
}
CollectionProjectionService::~CollectionProjectionService() {
  impl_->shutdown();
}
void CollectionProjectionService::register_tables(xsql::Database &db) {
  static const auto module = Impl::module();
  for (int kind = 0; kind < static_cast<int>(schemas().size()); ++kind) {
    auto &schema = schemas()[kind];
    auto *aux = new Impl::Module{impl_, kind};
    auto name = std::string(schema.name) + "_module";
    if (!db.register_sqlite_module(
            name.c_str(), &module, aux,
            [](void *p) { delete static_cast<Impl::Module *>(p); },
            kind == 0 || kind == 6, false,
            kind == 0 || kind == 6 ? std::vector<std::string>{"action"}
                                   : std::vector<std::string>{}) ||
        !db.create_table(schema.name, name.c_str()))
      fail("collection_store", "projection module registration/create");
  }
}

QuerySetService::Enumerate CollectionProjectionService::pin_groups(
    const std::string &selection, const std::string &projection,
    const std::string &partition, std::int64_t version,
    const std::string &source_context) {
  auto owner = impl_;
  std::shared_ptr<Selection> s;
  {
    std::lock_guard lock(owner->mutex);
    s = owner->selection_locked(selection);
  }
  auto p = s->projection;
  if (s->enumeration != "selection_order.v1")
    fail("not_supported", "ordered bucket selection required");
  if (p->id != projection || p->partition != partition || p->version != version)
    fail("conflict", "group selection namespace/projection differs");
  if (context(p->query->token) != source_context)
    fail("source_context_changed", "group selection source guard differs");
  // Pin immutable input at admission without holding a service mutex over
  // native I/O. The worker fences full E immediately before/after extraction.
  // This lookup grants no current native authority to the bucket-set handle.
  owner->validate(partition, version, "", nullptr);
  return [owner, s, p](const QuerySetService::Visit &visit,
                       const QuerySetService::Check &check,
                       const std::function<void(std::int64_t)> &scanned) {
    owner->fresh(*p);
    owner->validate(p->partition, p->version, p->resolution, p->query.get());
    MemberEvaluator members(check);
    Int count = 0;
    OrderedEnumerator enumeration(members, check, "group");
    enumeration.each(s, [&](const std::string &, const std::string &bucket) {
      check();
      visit(bucket);
      scanned(++count);
      return true;
    });
    owner->fresh(*p);
    owner->validate(p->partition, p->version, p->resolution, p->query.get());
  };
}
} // namespace ghidrasql
