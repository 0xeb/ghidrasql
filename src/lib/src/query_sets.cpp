// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#include "internal/query_sets.hpp"
#include "internal/function_entry_scope.hpp"
#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <deque>
#include <map>
#include <mutex>
#include <set>
#include <stdexcept>
#include <thread>
#include <unordered_map>
#include <xsql/json.hpp>
#include <xsql/vtable.hpp>
namespace ghidrasql {
namespace {
using Json = xsql::json;
using Clock = std::chrono::steady_clock;
std::int64_t now() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             Clock::now().time_since_epoch())
      .count();
}
[[noreturn]] void invalid(const std::string &why) {
  throw std::runtime_error("invalid_argument: " + why);
}
void shape(const Json &value, std::initializer_list<const char *> fields) {
  if (!value.is_object() || value.size() != fields.size())
    invalid("query set object fields");
  for (auto field : fields)
    if (!value.contains(field))
      invalid("query set missing field");
}
std::string text(const Json &value) {
  if (!value.is_string())
    invalid("query set text required");
  return value.get<std::string>();
}
std::int64_t rank_value(const Json &value) {
  auto input = text(value);
  std::int64_t result = -1;
  auto parsed =
      std::from_chars(input.data(), input.data() + input.size(), result);
  if (input.empty() || parsed.ec != std::errc{} ||
      parsed.ptr != input.data() + input.size() || result < 0 ||
      std::to_string(result) != input)
    invalid("canonical nonnegative rank required");
  return result;
}
bool key_valid(const std::string &key) {
  return key.size() == 16 && std::all_of(key.begin(), key.end(), [](char c) {
           return c >= '0' && c <= '9' || c >= 'a' && c <= 'f';
         });
}
Json parse(const std::string &input) {
  if (input.size() > 65536)
    invalid("set spec exceeds64KiB");
  std::vector<std::set<std::string>> stack;
  try {
    return Json::parse(
        input, [&](int depth, Json::parse_event_t event, Json &value) {
          if (depth > 24)
            invalid("set JSON depth");
          if (event == Json::parse_event_t::object_start)
            stack.emplace_back();
          else if (event == Json::parse_event_t::key &&
                   !stack.back().insert(value.get<std::string>()).second)
            invalid("duplicate set JSON key");
          else if (event == Json::parse_event_t::object_end)
            stack.pop_back();
          return true;
        });
  } catch (const Json::exception &e) {
    invalid(e.what());
  }
}
struct Db {
  sqlite3 *db = nullptr;
  Db(const std::filesystem::path &path, bool readonly) {
    auto utf8 = path.u8string();
    if (sqlite3_open_v2(reinterpret_cast<const char *>(utf8.c_str()), &db,
                        (readonly ? SQLITE_OPEN_READONLY
                                 : SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE) | SQLITE_OPEN_URI,
                        nullptr) != SQLITE_OK) {
      auto error = db ? std::string(sqlite3_errmsg(db)) : "open failed";
      if (db)
        sqlite3_close(db);
      db = nullptr;
      throw std::runtime_error("query_set: " + error);
    }
    try {
      exec("PRAGMA cache_size=-64;PRAGMA mmap_size=0;PRAGMA "
           "temp_store=FILE;PRAGMA threads=0");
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
    if (sqlite3_exec(db, sql.c_str(), nullptr, nullptr, nullptr) != SQLITE_OK)
      throw std::runtime_error(std::string(sqlite3_errcode(db) == SQLITE_FULL
                                               ? "resource_exhausted: "
                                               : "query_set: ") +
                               sqlite3_errmsg(db));
  }
};
struct Stmt {
  Db &db;
  sqlite3_stmt *stmt = nullptr;
  Stmt(Db &d, const char *sql) : db(d) {
    if (sqlite3_prepare_v2(db.db, sql, -1, &stmt, nullptr) != SQLITE_OK)
      throw std::runtime_error("query_set: " +
                               std::string(sqlite3_errmsg(db.db)));
  }
  ~Stmt() { sqlite3_finalize(stmt); }
  void text(int n, const std::string &value) {
    if (sqlite3_bind_text64(stmt, n, value.data(), value.size(),
                            SQLITE_TRANSIENT, SQLITE_UTF8) != SQLITE_OK)
      throw std::runtime_error("query_set: text bind");
  }
  void integer(int n, std::int64_t value) {
    if (sqlite3_bind_int64(stmt, n, value) != SQLITE_OK)
      throw std::runtime_error("query_set: integer bind");
  }
  bool next() {
    const auto rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW)
      return true;
    if (rc == SQLITE_DONE)
      return false;
    throw std::runtime_error("query_set: " +
                             std::string(sqlite3_errmsg(db.db)));
  }
  std::string text(int col) {
    auto p = sqlite3_column_text(stmt, col);
    return p ? std::string(reinterpret_cast<const char *>(p),
                           sqlite3_column_bytes(stmt, col))
             : std::string{};
  }
  std::int64_t integer(int col) { return sqlite3_column_int64(stmt, col); }
  void reset() {
    if (sqlite3_reset(stmt) != SQLITE_OK)
      throw std::runtime_error("query_set: reset");
    sqlite3_clear_bindings(stmt);
  }
};
struct Node {
  std::string op, index_id, coverage;
  SourceFreshnessToken token;
  AuthorityLease authority;
  std::shared_ptr<const QuerySnapshot> query;
  std::shared_ptr<const Node> left, right;
  std::vector<std::pair<std::int64_t, std::int64_t>> ranges;
  std::vector<std::string> keys;
  QueryResourceAllocation allocation;
  std::optional<std::int64_t> count;
};
struct Entry {
  std::int64_t rowid = 0, expires = 0;
  std::string id, index_id, definition, state = "ready", error;
  std::shared_ptr<const Node> node;
  std::optional<std::int64_t> count;
};
struct Intersection {
  std::int64_t rowid = 0, expires = 0, timeout = 0, steps = 0, bytes = 0;
  std::string id, result_id, set_id, target_id, state = "queued", error,
                                                budget_json;
  std::optional<std::int64_t> count;
  std::shared_ptr<const Node> source;
  std::shared_ptr<Node> result;
  QueryResourceAllocation allocation;
  std::atomic<bool> cancelled{false};
};
struct MemberRow {
  std::int64_t rank = 0, query_rank = 0;
  std::string key;
  bool member = false;
  model::FunctionRow function;
  std::optional<std::string> segment_name, display_fields;
  std::string query_id, spec_hash, fact_coverage, source_context;
};
template <class T> class Rows : public xsql::Generator<T> {
  std::vector<T> rows_;
  std::size_t next_ = 0;

public:
  explicit Rows(std::vector<T> rows) : rows_(std::move(rows)) {}
  bool next() override {
    if (next_ == rows_.size() || xsql::vtab_interrupted())
      return false;
    ++next_;
    return true;
  }
  const T &current() const override { return rows_[next_ - 1]; }
  std::int64_t rowid() const override {
    return static_cast<std::int64_t>(next_);
  }
};
struct Reader {
  std::unique_ptr<Db> db;
  std::unique_ptr<Stmt> locate;
  explicit Reader(const std::filesystem::path &file, bool materialized)
      : db(std::make_unique<Db>(file, true)),
        locate(std::make_unique<Stmt>(
            *db, materialized
                     ? "SELECT query_rank FROM members WHERE address_key=?1"
                     : "SELECT rank FROM positions WHERE address_key=?1")) {}
  std::optional<std::int64_t> rank(const std::string &key) {
    locate->text(1, key);
    std::optional<std::int64_t> result;
    if (locate->next())
      result = locate->integer(0);
    locate->reset();
    return result;
  }
};
struct Evaluate {
  std::unordered_map<const void *, std::unique_ptr<Reader>> readers;
  int (*progress_handler)(void *) = nullptr;
  void *progress_context = nullptr;
  Reader &reader(const void *identity, const std::filesystem::path &path,
                 bool materialized) {
    auto &value = readers[identity];
    if (!value) {
      value = std::make_unique<Reader>(path, materialized);
      if (progress_handler)
        sqlite3_progress_handler(value->db->db, 1, progress_handler,
                                 progress_context);
    }
    return *value;
  }
  std::unordered_map<const Node *, bool> memo;
  bool contains(const Node &node, const std::string &key) {
    memo.clear();
    return has(node, key);
  }
  bool has(const Node &node, const std::string &key) {
    auto found = memo.find(&node);
    if (found != memo.end())
      return found->second;
    const bool result = compute(node, key);
    memo.emplace(&node, result);
    return result;
  }
  bool compute(const Node &node, const std::string &key) {
    if (node.op == "union")
      return has(*node.left, key) || has(*node.right, key);
    if (node.op == "intersect")
      return has(*node.left, key) && has(*node.right, key);
    if (node.op == "difference")
      return has(*node.left, key) && !has(*node.right, key);
    if (node.op == "materialized" || node.op == "indexed_keys")
      return reader(&node, node.allocation.file, true).rank(key).has_value();
    // A ready query with every unique base key proves full snapshot membership.
    // Target keys have already been read from the same index generation.
    if (node.op == "all" && node.query->count == node.query->index_count)
      return true;
    if (node.op == "keys" &&
        !std::binary_search(node.keys.begin(), node.keys.end(), key))
      return false;
    auto rank = reader(node.query.get(), node.query->file, false).rank(key);
    if (!rank)
      return false;
    if (node.op == "all" || node.op == "keys")
      return true;
    auto it = std::upper_bound(node.ranges.begin(), node.ranges.end(), *rank,
                               [](std::int64_t value, const auto &range) {
                                 return value < range.first;
                               });
    return it != node.ranges.begin() && *rank < std::prev(it)->second;
  }
};
template <class F> bool guarded(F fn) {
  try {
    fn();
    return true;
  } catch (const std::exception &e) {
    xsql::set_vtab_error(e.what());
    return false;
  }
}
std::string arg(int argc, xsql::FunctionArg *argv, int n) {
  return n < argc && !argv[n].is_null() ? argv[n].as_text() : std::string{};
}
} // namespace
struct QuerySetService::Impl {
  std::shared_ptr<Source> source;
  Acquire acquire;
  std::function<QueryResourceAllocation(const std::string &)> allocate;
  std::mutex mutex;
  std::condition_variable changed;
  bool stopping = false;
  std::thread worker;
  std::map<std::string, Entry> sets;
  std::map<std::string, std::shared_ptr<Intersection>> intersections;
  std::deque<std::shared_ptr<Intersection>> queue;
  std::int64_t next_rowid = 1, lease_ms = 30 * 60 * 1000;
  Impl(std::shared_ptr<Source> s, Acquire a,
       std::function<QueryResourceAllocation(const std::string &)> p)
      : source(std::move(s)), acquire(std::move(a)), allocate(std::move(p)) {
    if (const char *env = std::getenv("GHIDRASQL_FUNCTION_INDEX_TTL_SECONDS");
        env && *env) {
      std::string input(env);
      std::int64_t seconds = 0;
      auto r =
          std::from_chars(input.data(), input.data() + input.size(), seconds);
      if (r.ec != std::errc{} || r.ptr != input.data() + input.size() ||
          seconds < 1 || seconds > 86400)
        invalid("query set lease");
      lease_ms = seconds * 1000;
    }
  }
  ~Impl() {
    {
      std::lock_guard lock(mutex);
      stopping = true;
      for (auto &[id, job] : intersections)
        job->cancelled = true;
    }
    changed.notify_all();
    if (worker.joinable())
      worker.join();
  }
  SourceFreshnessToken token() {
    SourceFreshnessToken result;
    if (!source->read_freshness_token(result))
      throw std::runtime_error("query_set: freshness unavailable: " +
                               source->last_error());
    if (result.program_id.empty() || result.program_id == "0")
      throw std::runtime_error("not_loaded: no active query set source");
    return result;
  }
  void fresh(const Node &node) {
    node.authority.check();
    if (token() != node.token)
      throw std::runtime_error(
          "source_context_changed: query set snapshot stale");
    node.authority.check();
  }
  void expire_locked() {
    const auto time = now();
    for (auto &[id, entry] : sets)
      if (entry.node && time >= entry.expires) {
        entry.state = "released";
        entry.node.reset();
        entry.count.reset();
      }
    for (auto &[id, job] : intersections)
      if (time >= job->expires && job->state != "released") {
        const bool running = job->state == "building";
        job->cancelled = true;
        job->state = "released";
        if (job->result && sets.contains(job->result_id) &&
            sets[job->result_id].state != "ready") {
          sets[job->result_id].state = "released";
          sets[job->result_id].node.reset();
        }
        if (!running) {
          job->source.reset();
          job->result.reset();
          job->allocation = {};
        }
      }
  }
  void refresh() {
    SourceFreshnessToken current;
    const bool available = source->read_freshness_token(current) &&
                           !current.program_id.empty() &&
                           current.program_id != "0";
    std::lock_guard lock(mutex);
    expire_locked();
    for (auto &[id, entry] : sets)
      if (entry.node && (!available || !entry.node->authority.valid() || entry.node->token != current)) {
        entry.state = "stale";
        entry.error = "source_context_changed: query set snapshot stale";
        entry.node.reset();
        entry.count.reset();
      }
    for (auto &[id, job] : intersections)
      if (job->result && (!available || !job->result->authority.valid() || job->result->token != current)) {
        job->cancelled = true;
        job->state = "stale";
        job->error = "source_context_changed: query set snapshot stale";
      }
  }
  void trim_locked() {
    while (sets.size() > 128) {
      auto it = std::find_if(sets.begin(), sets.end(), [](const auto &pair) {
        return !pair.second.node;
      });
      if (it == sets.end())
        break;
      sets.erase(it);
    }
    while (intersections.size() > 128) {
      auto it = std::find_if(
          intersections.begin(), intersections.end(),
          [](const auto &pair) { return pair.second->state == "released"; });
      if (it == intersections.end())
        break;
      intersections.erase(it);
    }
  }
  Entry &set_locked(const std::string &id) {
    auto it = sets.find(id);
    if (it == sets.end() || it->second.state != "ready" || !it->second.node)
      throw std::runtime_error("query_set: unknown or nonready set handle");
    it->second.expires = now() + lease_ms;
    return it->second;
  }
  static void same(const Node &a, const Node &b) {
    a.authority.check();
    b.authority.check();
    if (a.index_id != b.index_id || a.token != b.token ||
        a.coverage != b.coverage)
      invalid("query sets require exact index/key/fact profile");
  }
  static int complexity(const std::shared_ptr<const Node> &node,
                        std::unordered_map<const Node *, int> &heights) {
    auto found = heights.find(node.get());
    if (found != heights.end()) {
      if (found->second == 0)
        invalid("query set dependency cycle");
      return found->second;
    }
    if (heights.size() >= 64)
      invalid("query set DAG node limit");
    heights.emplace(node.get(), 0);
    int height = 1;
    if (node->left)
      height = std::max(height, 1 + complexity(node->left, heights));
    if (node->right)
      height = std::max(height, 1 + complexity(node->right, heights));
    if (height > 16)
      invalid("query set DAG depth");
    heights[node.get()] = height;
    return height;
  }
  void create(const std::string &id, const std::string &index_id,
              const std::string &definition) {
    refresh();
    auto spec = parse(definition);
    if (!spec.is_object() || !spec.contains("version") ||
        !spec.contains("op") || text(spec["version"]) != "query_set.v1")
      invalid("query set schema version");
    auto node = std::make_shared<Node>();
    node->op = text(spec["op"]);
    if (node->op == "all" || node->op == "ranges" || node->op == "keys") {
      if (node->op == "all")
        shape(spec, {"version", "op", "query_id"});
      else if (node->op == "ranges")
        shape(spec, {"version", "op", "query_id", "ranges"});
      else
        shape(spec, {"version", "op", "query_id", "keys"});
      node->query = acquire(text(spec["query_id"]));
      node->index_id = node->query->index_id;
      node->token = node->query->token;
      node->authority = node->query->authority;
      node->coverage = node->query->fact_coverage;
      if (node->op == "all")
        node->count = node->query->count;
      if (node->op == "ranges") {
        auto &ranges = spec["ranges"];
        if (!ranges.is_array() || ranges.size() > 4096)
          invalid("query set range count");
        for (const auto &range : ranges) {
          if (!range.is_array() || range.size() != 2)
            invalid("half-open rank range");
          auto first = rank_value(range[0]), last = rank_value(range[1]);
          if (first > last || last > node->query->count)
            invalid("query set rank range outside query");
          if (first != last)
            node->ranges.emplace_back(first, last);
        }
        std::sort(node->ranges.begin(), node->ranges.end());
        std::vector<std::pair<std::int64_t, std::int64_t>> merged;
        for (const auto &range : node->ranges) {
          if (!merged.empty() && range.first <= merged.back().second)
            merged.back().second = std::max(merged.back().second, range.second);
          else
            merged.push_back(range);
        }
        node->ranges = std::move(merged);
        node->count = 0;
        ranges = Json::array();
        for (const auto &[first, last] : node->ranges) {
          *node->count += last - first;
          ranges.push_back(
              Json::array({std::to_string(first), std::to_string(last)}));
        }
      }
      if (node->op == "keys") {
        auto &keys = spec["keys"];
        if (!keys.is_array() || keys.size() > 4096)
          invalid("query set key count");
        for (const auto &value : keys) {
          auto key = text(value);
          if (!key_valid(key))
            invalid("query set address key");
          node->keys.push_back(key);
        }
        std::sort(node->keys.begin(), node->keys.end());
        node->keys.erase(std::unique(node->keys.begin(), node->keys.end()),
                         node->keys.end());
        Reader reader(node->query->file, false);
        std::vector<std::string> present;
        for (const auto &key : node->keys) {
          if (xsql::vtab_interrupted())
            throw std::runtime_error("query_set: cancelled");
          if (reader.rank(key))
            present.push_back(key);
        }
        node->keys = std::move(present);
        node->count = static_cast<std::int64_t>(node->keys.size());
        keys = node->keys;
      }
    } else if (node->op == "union" || node->op == "intersect" ||
               node->op == "difference") {
      shape(spec, {"version", "op", "left_set_id", "right_set_id"});
      std::lock_guard lock(mutex);
      node->left = set_locked(text(spec["left_set_id"])).node;
      node->right = set_locked(text(spec["right_set_id"])).node;
      same(*node->left, *node->right);
      node->index_id = node->left->index_id;
      node->coverage = node->left->coverage;
      node->token = node->left->token;
      node->authority = node->left->authority;
    } else
      invalid("query set operator");
    if (node->index_id != index_id)
      invalid("query set index_id mismatch");
    std::unordered_map<const Node *, int> visited;
    complexity(node, visited);
    fresh(*node);
    node->allocation = allocate(id);
    std::lock_guard lock(mutex);
    if (sets.contains(id))
      invalid("query set ID already used");
    sets.emplace(id, Entry{next_rowid++, now() + lease_ms, id, index_id,
                           spec.dump(), "ready", "", node, node->count});
    trim_locked();
    if (!worker.joinable())
      worker = std::thread([this] { work(); });
    changed.notify_all();
  }
  void action(const std::string &id, const std::string &action) {
    if (action != "release" && action != "cancel")
      invalid("query set action");
    std::lock_guard lock(mutex);
    auto it = sets.find(id);
    if (it == sets.end())
      invalid("unknown query set");
    it->second.state = action == "release" ? "released" : "cancelled";
    it->second.node.reset();
    it->second.count.reset();
    for (auto &[key, job] : intersections)
      if (job->result_id == id && job->state != "ready")
        job->cancelled = true;
  }
  std::vector<Entry> statuses() {
    refresh();
    std::lock_guard lock(mutex);
    std::vector<Entry> result;
    for (const auto &[id, entry] : sets)
      result.push_back(entry);
    return result;
  }
  void touch(const std::string &id) {
    std::lock_guard lock(mutex);
    auto it = sets.find(id);
    if (it != sets.end() && it->second.node)
      it->second.expires = now() + lease_ms;
  }
  std::vector<MemberRow> membership(const std::string &set_id,
                                    const std::string &query_id,
                                    std::int64_t start, std::int64_t limit) {
    if (start < 0 || limit < 1 || limit > 4096)
      invalid("query set membership window");
    refresh();
    std::shared_ptr<const Node> node;
    {
      std::lock_guard lock(mutex);
      node = set_locked(set_id).node;
    }
    auto target = acquire(query_id);
    Node view;
    view.index_id = target->index_id;
    view.coverage = target->fact_coverage;
    view.token = target->token;
    view.authority = target->authority;
    same(*node, view);
    fresh(*node);
    Db db(target->file, true);
    Stmt scan(db, "SELECT rank,address_key FROM positions WHERE rank>=?1 ORDER "
                  "BY rank LIMIT ?2");
    scan.integer(1, start);
    scan.integer(2, limit);
    Evaluate evaluate;
    std::vector<MemberRow> rows;
    while (scan.next()) {
      if (xsql::vtab_interrupted())
        throw std::runtime_error("query_set: cancelled");
      auto key = scan.text(1);
      rows.push_back({scan.integer(0), 0, key, evaluate.contains(*node, key)});
    }
    fresh(*node);
    return rows;
  }
  std::vector<MemberRow> selected(const std::string &set_id, std::int64_t start,
                                  std::int64_t limit, std::uint64_t columns) {
    if (start < 0 || limit < 1 || limit > 4096)
      invalid("query set selected window");
    refresh();
    std::shared_ptr<const Node> node;
    {
      std::lock_guard lock(mutex);
      node = set_locked(set_id).node;
    }
    if (node->op != "materialized")
      throw std::runtime_error(
          "not_supported: selected rows require explicit materialization");
    fresh(*node);
    Db db(node->allocation.file, true);
    const auto attach = [&](const std::filesystem::path &file,
                            const char *sql) {
      Stmt command(db, sql);
      command.text(1, entry_scope::readonly_uri(file));
      command.next();
    };
    std::string sql = "SELECT m.member_rank,m.query_rank,m.address_key";
    const std::pair<const char *, int> fields[] = {
        {"addr", 3},         {"name", 4},       {"size", 5},
        {"end_addr", 6},     {"flags", 7},      {"namespace", 8},
        {"prototype", 9},    {"no_return", 10}, {"signature_source", 11},
        {"segment_name", 12}};
    bool needs_facts = false;
    for (const auto &[field, bit] : fields) {
      const bool requested = (columns & (UINT64_C(1) << bit)) != 0;
      sql += requested ? ",f." + std::string(field) : ",NULL";
      needs_facts = needs_facts || requested;
    }
    const bool needs_display =
        node->query->formatted && (columns & (UINT64_C(1) << 13));
    sql += needs_display ? ",r.display_fields" : ",NULL";
    sql += " FROM members m";
    if (needs_facts) {
      attach(node->query->index_file, "ATTACH DATABASE ?1 AS facts");
      entry_scope::verify(db.db,node->query->index_metadata,"facts");
      sql += " CROSS JOIN facts.functions f";
      db.exec("PRAGMA facts.cache_size=-64;PRAGMA facts.mmap_size=0");
    }
    if (needs_display) {
      attach(node->query->file, "ATTACH DATABASE ?1 AS view");
      sql += " CROSS JOIN view.rendered r";
      db.exec("PRAGMA view.cache_size=-64;PRAGMA view.mmap_size=0");
    }
    db.exec("PRAGMA query_only=ON");
    sql += " WHERE m.member_rank>=?1";
    if (needs_facts)
      sql += " AND f.address_key=m.address_key";
    if (needs_display)
      sql += " AND r.address_key=m.address_key";
    sql += " ORDER BY m.member_rank LIMIT ?2";
    Stmt scan(db, sql.c_str());
    scan.integer(1, start);
    scan.integer(2, limit);
    std::vector<MemberRow> rows;
    std::size_t bytes = 0;
    while (scan.next()) {
      if (xsql::vtab_interrupted())
        throw std::runtime_error("query_set: cancelled");
      MemberRow row;
      row.rank = scan.integer(0);
      row.query_rank = scan.integer(1);
      row.key = scan.text(2);
      row.member = true;
      row.function.address = scan.integer(3);
      row.function.name = scan.text(4);
      row.function.size = scan.integer(5);
      row.function.end_ea = scan.integer(6);
      row.function.flags = scan.integer(7);
      row.function.namespace_name = scan.text(8);
      row.function.signature = scan.text(9);
      if (sqlite3_column_type(scan.stmt, 10) != SQLITE_NULL)
        row.function.no_return = scan.integer(10) != 0;
      if (sqlite3_column_type(scan.stmt, 11) != SQLITE_NULL)
        row.function.signature_source = scan.text(11);
      if (sqlite3_column_type(scan.stmt, 12) != SQLITE_NULL)
        row.segment_name = scan.text(12);
      if (needs_display)
        row.display_fields = scan.text(13);
      if (columns & (UINT64_C(1) << 14))
        row.query_id = node->query->id;
      if (columns & (UINT64_C(1) << 15))
        row.spec_hash = node->query->spec_hash;
      if (columns & (UINT64_C(1) << 16))
        row.fact_coverage = node->query->fact_coverage;
      if (columns & (UINT64_C(1) << 17))
        row.source_context = Json{{"binding_id", node->token.binding_id},
                                  {"modification_number",
                                   std::to_string(static_cast<std::uint64_t>(
                                       node->token.modification_number))}}
                                 .dump();
      bytes +=
          sizeof(MemberRow) + row.key.size() + row.function.name.size() +
          row.function.namespace_name.size() + row.function.signature.size() +
          (row.function.signature_source ? row.function.signature_source->size()
                                         : 0) +
          (row.segment_name ? row.segment_name->size() : 0) +
          (row.display_fields ? row.display_fields->size() : 0) +
          row.query_id.size() + row.spec_hash.size() +
          row.fact_coverage.size() + row.source_context.size();
      if (bytes > 32 * 1024 * 1024)
        throw std::runtime_error("resource_exhausted: selected payload window "
                                 "exceeds32MiB; request fewer rows or fields");
      rows.push_back(std::move(row));
    }
    fresh(*node);
    return rows;
  }
  void intersect(const std::string &id, const std::string &result_id,
                 const std::string &set_id, const std::string &query_id,
                 const std::string &input) {
    refresh();
    auto budget = parse(input);
    shape(budget, {"timeout_ms", "max_vm_steps", "max_database_bytes"});
    auto bounded = [&](const char *name, std::int64_t lo, std::int64_t hi) {
      const auto &value = budget[name];
      if (!value.is_number_integer() ||
          value.is_number_unsigned() &&
              value.get<std::uint64_t>() > std::uint64_t(INT64_MAX))
        invalid("intersection budget integer");
      auto n = value.get<std::int64_t>();
      if (n < lo || n > hi)
        invalid("intersection budget bounds");
      return n;
    };
    auto job = std::make_shared<Intersection>();
    job->id = id;
    job->result_id = result_id;
    job->set_id = set_id;
    job->target_id = query_id;
    job->budget_json = budget.dump();
    job->timeout = bounded("timeout_ms", 1, 3600000);
    job->steps = bounded("max_vm_steps", 1000, 1000000000000LL);
    job->bytes = bounded("max_database_bytes", 1048576, 1099511627776LL);
    {
      std::lock_guard lock(mutex);
      job->source = set_locked(set_id).node;
    }
    job->result = std::make_shared<Node>();
    job->result->op = "materialized";
    job->result->query = acquire(query_id);
    job->result->index_id = job->result->query->index_id;
    job->result->coverage = job->result->query->fact_coverage;
    job->result->token = job->result->query->token;
    job->result->authority = job->result->query->authority;
    same(*job->source, *job->result);
    job->allocation = allocate(id);
    job->result->allocation = allocate(result_id);
    fresh(*job->result);
    std::lock_guard lock(mutex);
    if (intersections.contains(id) || sets.contains(result_id))
      invalid("intersection/result ID already used");
    job->rowid = next_rowid++;
    job->expires = now() + lease_ms;
    sets.emplace(result_id, Entry{next_rowid++,
                                  now() + lease_ms,
                                  result_id,
                                  job->result->index_id,
                                  "",
                                  "queued",
                                  "",
                                  job->result,
                                  {}});
    intersections.emplace(id, job);
    queue.push_back(job);
    if (!worker.joinable())
      worker = std::thread([this] { work(); });
    changed.notify_all();
    trim_locked();
  }
  void intersection_action(const std::string &id, const std::string &command) {
    if (command != "release" && command != "cancel")
      invalid("intersection action");
    std::lock_guard lock(mutex);
    auto it = intersections.find(id);
    if (it == intersections.end())
      invalid("unknown intersection");
    auto &job = *it->second;
    const bool running = job.state == "building";
    job.cancelled = true;
    job.state = command == "release" ? "released" : "cancelled";
    job.count.reset();
    if (!running) {
      job.source.reset();
      job.result.reset();
      job.allocation = {};
    }
    if (sets.contains(job.result_id) && sets[job.result_id].state != "ready") {
      sets[job.result_id].state = job.state;
      sets[job.result_id].node.reset();
    }
    changed.notify_all();
  }
  void work() {
    for (;;) {
      std::shared_ptr<Intersection> job;
      {
        std::unique_lock lock(mutex);
        changed.wait_for(lock, std::chrono::seconds(1),
                         [&] { return stopping || !queue.empty(); });
        if (stopping)
          return;
        expire_locked();
        if (queue.empty())
          continue;
        job = queue.front();
        queue.pop_front();
        if (job->cancelled)
          continue;
        job->state = "building";
        sets[job->result_id].state = "building";
      }
      std::string error;
      std::int64_t count = 0;
      bool budget_exhausted = false;
      try {
        auto result = job->result;
        auto input = job->source;
        struct Budget {
          Intersection *job;
          std::int64_t deadline, steps = 0;
          bool exhausted = false;
          bool *outer_exhausted = nullptr;
          bool stop() {
            if (job->cancelled)
              return true;
            if (now() >= deadline || steps >= job->steps) {
              exhausted = true;
              if (outer_exhausted)
                *outer_exhausted = true;
              return true;
            }
            return false;
          }
        } budget{job.get(), now() + job->timeout, 0, false, &budget_exhausted};
        fresh(*result);
        Db db(result->allocation.file, false),
            target(result->query->file, true);
        auto progress = [](void *ptr) {
          auto &b = *static_cast<Budget *>(ptr);
          b.steps += 1000;
          return b.stop() ? 1 : 0;
        };
        sqlite3_progress_handler(db.db, 1000, progress, &budget);
        sqlite3_progress_handler(target.db, 1000, progress, &budget);
        db.exec("PRAGMA page_size=4096;PRAGMA max_page_count=" +
                std::to_string(job->bytes / 4096));
        db.exec("CREATE TABLE members(member_rank INTEGER PRIMARY "
                "KEY,query_rank INTEGER NOT NULL,address_key TEXT NOT NULL)");
        Stmt scan(target,
                  "SELECT rank,address_key FROM positions ORDER BY rank"),
            insert(db, "INSERT INTO members VALUES(?1,?2,?3)");
        Evaluate evaluate;
        evaluate.progress_handler = [](void *ptr) {
          auto &b = *static_cast<Budget *>(ptr);
          ++b.steps;
          return b.stop() ? 1 : 0;
        };
        evaluate.progress_context = &budget;
        std::int64_t scanned = 0;
        db.exec("BEGIN");
        while (scan.next()) {
          if (budget.stop())
            throw std::runtime_error(
                budget.exhausted
                    ? "resource_exhausted: intersection deadline or VM steps"
                    : "query_set: cancelled");
          auto key = scan.text(1);
          if (evaluate.contains(*input, key)) {
            insert.integer(1, count++);
            insert.integer(2, scan.integer(0));
            insert.text(3, key);
            insert.next();
            insert.reset();
          }
          ++scanned;
          if (scanned % 4096 == 0)
            fresh(*result);
          if (scanned % 32768 == 0)
            db.exec("COMMIT;BEGIN");
        }
        db.exec("COMMIT;CREATE UNIQUE INDEX members_address ON "
                "members(address_key)");
        fresh(*result);
      } catch (const std::exception &e) {
        error = budget_exhausted
                    ? "resource_exhausted: intersection deadline or VM steps"
                    : e.what();
      }
      {
        std::lock_guard lock(mutex);
        auto found = sets.find(job->result_id);
        if (found != sets.end() && job->state != "released" &&
            job->state != "cancelled" && job->state != "stale") {
          auto &entry = found->second;
          job->state =
              error.empty() ? "ready"
              : error.find("source_context_changed") != std::string::npos
                  ? "stale"
              : job->cancelled ? "cancelled"
                               : "error";
          job->error = error.substr(0, 2048);
          job->expires = now() + lease_ms;
          entry.state = job->state;
          entry.error = job->error;
          entry.expires = now() + lease_ms;
          if (error.empty()) {
            job->count = count;
            job->result->count = count;
            entry.count = count;
          } else
            entry.node.reset();
        }
        job->source.reset();
        job->result.reset();
        job->allocation = {};
      }
    }
  }
};
QuerySetService::QuerySetService(
    std::shared_ptr<Source> source, Acquire acquire,
    std::function<QueryResourceAllocation(const std::string &)> allocate)
    : impl_(std::make_shared<Impl>(std::move(source), std::move(acquire),
                                   std::move(allocate))) {}
QuerySetService::~QuerySetService() = default;
QuerySetService::Enumerate QuerySetService::pin_keys(
    const std::string &id, std::shared_ptr<const QuerySnapshot> snapshot) {
  auto owner = impl_;
  owner->refresh();
  std::shared_ptr<const Node> node;
  {
    std::lock_guard lock(owner->mutex);
    node = owner->set_locked(id).node;
    if (node->index_id != snapshot->index_id || node->token != snapshot->token ||
        node->coverage != snapshot->fact_coverage)
      invalid("collection set requires exact index/source/profile");
  }
  return [owner, node, snapshot](const Visit &visit, const Check &check, const std::function<void(std::int64_t)> &progress_count) {
    owner->fresh(*node);
    const bool direct = node->op == "materialized" || node->op == "indexed_keys";
    Db db(direct ? node->allocation.file : snapshot->index_file, true);
    if (!direct) entry_scope::verify(db.db,snapshot->index_metadata);
    Stmt scan(db, direct ? "SELECT address_key FROM members ORDER BY member_rank"
                         : "SELECT address_key FROM functions ORDER BY address_key");
    Evaluate evaluate;
    struct Progress { const Check *check; std::exception_ptr failure; } progress{&check, {}};
    auto callback = [](void *opaque) {
      auto &p = *static_cast<Progress *>(opaque);
      try { (*p.check)(); return 0; }
      catch (...) { p.failure = std::current_exception(); return 1; }
    };
    sqlite3_progress_handler(db.db, 1000, callback, &progress);
    evaluate.progress_handler = callback;
    evaluate.progress_context = &progress;
    std::int64_t scanned = 0;
    try {
      while (scan.next()) {
        check();
        auto key = scan.text(0);
        if (direct || evaluate.contains(*node, key)) visit(key);
        if (++scanned % 4096 == 0) {owner->fresh(*node);progress_count(scanned);}
      }
    } catch (...) {
      if (progress.failure) std::rethrow_exception(progress.failure);
      throw;
    }
    progress_count(scanned);
    owner->fresh(*node);
  };
}
void QuerySetService::import_keys(const std::string &id,
    std::shared_ptr<const QuerySnapshot> snapshot,
    QueryResourceAllocation allocation, std::int64_t count) {
  auto owner = impl_;
  snapshot->authority.check();
  if (owner->token() != snapshot->token) throw std::runtime_error("source_context_changed: query snapshot stale");
  auto node = std::make_shared<Node>();
  node->op = "indexed_keys"; node->index_id = snapshot->index_id;
  node->coverage = snapshot->fact_coverage; node->token = snapshot->token; node->authority = snapshot->authority;
  node->query = std::move(snapshot); node->allocation = std::move(allocation);
  node->count = count;
  std::lock_guard lock(owner->mutex);
  owner->expire_locked();
  if (owner->sets.contains(id)) invalid("collection set ID already used");
  owner->sets.emplace(id, Entry{owner->next_rowid++, now() + owner->lease_ms,
      id, node->index_id, "{\"version\":\"collection_snapshot.v1\"}", "ready", "", node, count});
  owner->trim_locked();
  if (!owner->worker.joinable()) owner->worker = std::thread([ptr=owner.get()] { ptr->work(); });
  owner->changed.notify_all();
}
void QuerySetService::register_tables(xsql::Database &db) {
  auto service = impl_;
  auto sets =
      xsql::cached_table<Entry>("query_sets")
          .no_shared_cache()
          .estimate_rows([] { return std::size_t(64); })
          .cache_builder([service](std::vector<Entry> &rows) {
            guarded([&] { rows = service->statuses(); });
          })
          .column_text("set_id", [](const Entry &r) { return r.id; })
          .column_text("index_id", [](const Entry &r) { return r.index_id; })
          .column_text("definition_json",
                       [](const Entry &r) { return r.definition; })
          .column_text_rw(
              "action", [](const Entry &) { return std::string{}; },
              [service](Entry &r, const char *command) {
                return guarded(
                    [&] { service->action(r.id, command ? command : ""); });
              })
          .column_text("state",
                       [service](const Entry &r) {
                         service->touch(r.id);
                         return r.state;
                       })
          .column_text(
              "count_kind",
              [](const Entry &r) { return r.count ? "exact" : "unknown"; })
          .column("member_count", xsql::ColumnType::Integer,
                  [](xsql::FunctionContext &ctx, const Entry &r) {
                    if (r.count)
                      ctx.result_int64(*r.count);
                    else
                      ctx.result_null();
                  })
          .column_text("error", [](const Entry &r) { return r.error; })
          .column_int64(
              "expires_unix_ms",
              [](const Entry &r) {
                return std::chrono::duration_cast<std::chrono::milliseconds>(
                           std::chrono::system_clock::now().time_since_epoch())
                           .count() +
                       std::max<std::int64_t>(0, r.expires - now());
              })
          .rowid([](const Entry &r) { return r.rowid; })
          .row_lookup([service](Entry &out, std::int64_t rowid) {
            for (auto &row : service->statuses())
              if (row.rowid == rowid) {
                out = std::move(row);
                return true;
              }
            return false;
          })
          .insertable([service](int argc, xsql::FunctionArg *argv) {
            return guarded([&] {
              for (int i = 4; i < argc; ++i)
                if (!argv[i].is_null())
                  invalid("query_sets output columns are read-only");
              if (arg(argc, argv, 3) != "create")
                invalid("query_sets INSERT action=create");
              service->create(arg(argc, argv, 0), arg(argc, argv, 1),
                              arg(argc, argv, 2));
            });
          })
          .build();
  if (!db.register_and_create_cached_table(sets))
    throw std::runtime_error("query_sets registration");
  auto membership =
      xsql::generator_table<MemberRow>("query_set_membership")
          .estimate_rows([] { return std::size_t(128); })
          .full_scan_error(
              "query_set_membership requires set/query/start/limit")
          .column_int64("rank", [](const MemberRow &r) { return r.rank; })
          .column_text("address_key", [](const MemberRow &r) { return r.key; })
          .column_int("member",
                      [](const MemberRow &r) { return r.member ? 1 : 0; })
          .hidden_column_text("_set_id")
          .hidden_column_text("_query_id")
          .hidden_column_int64("_start_rank")
          .hidden_column_int64("_limit")
          .constraint_filter(
              {xsql::required_eq("_set_id", "set required"),
               xsql::required_eq("_query_id", "query required"),
               xsql::required_eq("_start_rank", "rank required"),
               xsql::required_eq("_limit", "limit required")},
              [service](const auto &args)
                  -> std::unique_ptr<xsql::Generator<MemberRow>> {
                std::unique_ptr<xsql::Generator<MemberRow>> result;
                guarded([&] {
                  std::string set, query;
                  std::optional<std::int64_t> start, limit;
                  for (const auto &arg : args) {
                    if (arg.column_index == 3)
                      set = arg.value.as_text();
                    else if (arg.column_index == 4)
                      query = arg.value.as_text();
                    else if (arg.column_index == 5)
                      start = xsql::exact_int64(arg.value);
                    else if (arg.column_index == 6)
                      limit = xsql::exact_int64(arg.value);
                  }
                  if (!start || !limit)
                    invalid("membership rank/limit int64");
                  result = std::make_unique<Rows<MemberRow>>(
                      service->membership(set, query, *start, *limit));
                });
                return result;
              })
          .order_by_consumed("rank")
          .build();
  if (!db.register_and_create_generator_table(membership))
    throw std::runtime_error("query_set_membership registration");
  auto selected =
      xsql::generator_table<MemberRow>("query_set_rows")
          .estimate_rows([] { return std::size_t(128); })
          .full_scan_error(
              "query_set_rows requires materialized set/start/limit")
          .column_int64("member_rank",
                        [](const MemberRow &r) { return r.rank; })
          .column_int64("query_rank",
                        [](const MemberRow &r) { return r.query_rank; })
          .column_text("address_key", [](const MemberRow &r) { return r.key; })
          .column_int64("addr",
                        [](const MemberRow &r) { return r.function.address; })
          .column_text("name",
                       [](const MemberRow &r) { return r.function.name; })
          .column_int64("size",
                        [](const MemberRow &r) { return r.function.size; })
          .column_int64("end_addr",
                        [](const MemberRow &r) { return r.function.end_ea; })
          .column_int64("flags",
                        [](const MemberRow &r) { return r.function.flags; })
          .column_text(
              "namespace",
              [](const MemberRow &r) { return r.function.namespace_name; })
          .column_text("prototype",
                       [](const MemberRow &r) { return r.function.signature; })
          .column("no_return", xsql::ColumnType::Integer,
                  [](xsql::FunctionContext &ctx, const MemberRow &r) {
                    if (r.function.no_return)
                      ctx.result_int(*r.function.no_return);
                    else
                      ctx.result_null();
                  })
          .column("signature_source", xsql::ColumnType::Text,
                  [](xsql::FunctionContext &ctx, const MemberRow &r) {
                    if (r.function.signature_source)
                      ctx.result_text(*r.function.signature_source);
                    else
                      ctx.result_null();
                  })
          .column("segment_name", xsql::ColumnType::Text,
                  [](xsql::FunctionContext &ctx, const MemberRow &r) {
                    if (r.segment_name)
                      ctx.result_text(*r.segment_name);
                    else
                      ctx.result_null();
                  })
          .column("display_fields", xsql::ColumnType::Text,
                  [](xsql::FunctionContext &ctx, const MemberRow &r) {
                    if (r.display_fields)
                      ctx.result_text(*r.display_fields);
                    else
                      ctx.result_null();
                  })
          .column_text("query_id",
                       [](const MemberRow &r) { return r.query_id; })
          .column("spec_hash", xsql::ColumnType::Text,
                  [](xsql::FunctionContext &ctx, const MemberRow &r) {
                    if (r.spec_hash.empty())
                      ctx.result_null();
                    else
                      ctx.result_text(r.spec_hash);
                  })
          .column_text("fact_coverage",
                       [](const MemberRow &r) { return r.fact_coverage; })
          .column_text("source_context",
                       [](const MemberRow &r) { return r.source_context; })
          .hidden_column_text("_set_id")
          .hidden_column_int64("_start_rank")
          .hidden_column_int64("_limit")
          .constraint_filter_projection(
              {xsql::required_eq("_set_id", "set required"),
               xsql::required_eq("_start_rank", "rank required"),
               xsql::required_eq("_limit", "limit required")},
              [service](const auto &args, std::uint64_t columns)
                  -> std::unique_ptr<xsql::Generator<MemberRow>> {
                std::unique_ptr<xsql::Generator<MemberRow>> result;
                guarded([&] {
                  std::string set;
                  std::optional<std::int64_t> start, limit;
                  for (const auto &arg : args) {
                    if (arg.column_index == 18)
                      set = arg.value.as_text();
                    else if (arg.column_index == 19)
                      start = xsql::exact_int64(arg.value);
                    else if (arg.column_index == 20)
                      limit = xsql::exact_int64(arg.value);
                  }
                  if (!start || !limit)
                    invalid("selected rank/limit int64");
                  result = std::make_unique<Rows<MemberRow>>(
                      service->selected(set, *start, *limit, columns));
                });
                return result;
              })
          .order_by_consumed("member_rank")
          .build();
  if (!db.register_and_create_generator_table(selected))
    throw std::runtime_error("query_set_rows registration");
  // Copyable control DTOs never expose mutable worker state to SQLite.
  struct Status {
    std::int64_t rowid, expires;
    std::string id, result, set, target, budget, state, error;
    std::optional<std::int64_t> count;
  };
  auto statuses = [service] {
    service->refresh();
    std::lock_guard lock(service->mutex);
    std::vector<Status> rows;
    for (const auto &[id, j] : service->intersections)
      rows.push_back({j->rowid, j->expires, id, j->result_id, j->set_id,
                      j->target_id, j->budget_json, j->state, j->error,
                      j->count});
    return rows;
  };
  auto jobs =
      xsql::cached_table<Status>("query_set_intersections")
          .no_shared_cache()
          .estimate_rows([] { return std::size_t(64); })
          .cache_builder([statuses](std::vector<Status> &rows) {
            guarded([&] { rows = statuses(); });
          })
          .column_text("intersection_id", [](const Status &r) { return r.id; })
          .column_text("result_set_id",
                       [](const Status &r) { return r.result; })
          .column_text("set_id", [](const Status &r) { return r.set; })
          .column_text("target_query_id",
                       [](const Status &r) { return r.target; })
          .column_text("budget_json", [](const Status &r) { return r.budget; })
          .column_text_rw(
              "action", [](const Status &) { return std::string{}; },
              [service](Status &r, const char *command) {
                return guarded([&] {
                  service->intersection_action(r.id, command ? command : "");
                });
              })
          .column_text(
              "state",
              [service](const Status &r) {
                std::lock_guard lock(service->mutex);
                auto it = service->intersections.find(r.id);
                if (it != service->intersections.end()) {
                  it->second->expires = now() + service->lease_ms;
                  auto result = service->sets.find(it->second->result_id);
                  if (result != service->sets.end() && result->second.node)
                    result->second.expires = now() + service->lease_ms;
                }
                return r.state;
              })
          .column_text(
              "count_kind",
              [](const Status &r) { return r.count ? "exact" : "unknown"; })
          .column("member_count", xsql::ColumnType::Integer,
                  [](xsql::FunctionContext &ctx, const Status &r) {
                    if (r.count)
                      ctx.result_int64(*r.count);
                    else
                      ctx.result_null();
                  })
          .column_text("error", [](const Status &r) { return r.error; })
          .column_int64(
              "expires_unix_ms",
              [](const Status &r) {
                return std::chrono::duration_cast<std::chrono::milliseconds>(
                           std::chrono::system_clock::now().time_since_epoch())
                           .count() +
                       std::max<std::int64_t>(0, r.expires - now());
              })
          .rowid([](const Status &r) { return r.rowid; })
          .row_lookup([statuses](Status &out, std::int64_t rowid) {
            for (auto &row : statuses())
              if (row.rowid == rowid) {
                out = std::move(row);
                return true;
              }
            return false;
          })
          .insertable([service](int argc, xsql::FunctionArg *argv) {
            return guarded([&] {
              for (int i = 6; i < argc; ++i)
                if (!argv[i].is_null())
                  invalid(
                      "query_set_intersections output columns are read-only");
              if (arg(argc, argv, 5) != "prepare")
                invalid("query_set_intersections INSERT action=prepare");
              service->intersect(arg(argc, argv, 0), arg(argc, argv, 1),
                                 arg(argc, argv, 2), arg(argc, argv, 3),
                                 arg(argc, argv, 4));
            });
          })
          .build();
  if (!db.register_and_create_cached_table(jobs))
    throw std::runtime_error("query_set_intersections registration");
}
} // namespace ghidrasql
