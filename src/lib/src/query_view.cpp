// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#include "internal/query_view.hpp"
#include "internal/sha256.hpp"
#include <algorithm>
#include <array>
#include <bit>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <iomanip>
#include <limits>
#include <map>
#include <set>
#include <sqlite3.h>
#include <sstream>
#include <stdexcept>
#include <vector>
namespace ghidrasql {
namespace {
using Json = xsql::json;
[[noreturn]] void invalid(const std::string &why) {
  throw std::runtime_error("invalid_argument: " + why);
}
[[noreturn]] void exhausted(const std::string &why) {
  throw std::runtime_error("resource_exhausted: " + why);
}
void keys(const Json &j, std::initializer_list<const char *> names) {
  if (!j.is_object() || j.size() != names.size())
    invalid("object fields do not match schema");
  for (auto name : names)
    if (!j.contains(name))
      invalid(std::string("missing field ") + name);
}
std::string str(const Json &j) {
  if (!j.is_string())
    invalid("expected text");
  return j.get<std::string>();
}
std::int64_t number(const Json &j, std::int64_t lo, std::int64_t hi) {
  if (!j.is_number_integer() ||
      j.is_number_unsigned() &&
          j.get<std::uint64_t>() > std::uint64_t(INT64_MAX))
    invalid("expected bounded integer");
  const auto n = j.get<std::int64_t>();
  if (n < lo || n > hi)
    invalid("integer outside budget or format bounds");
  return n;
}
void version(const Json &j, const char *expected) {
  if (str(j) != expected)
    invalid("unknown schema version");
}
bool identifier(const std::string &text) {
  const auto letter = [](char c) {
    return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '_';
  };
  if (text.empty() || text.size() > 64 || !letter(text[0]))
    return false;
  return std::all_of(text.begin(), text.end(),
                     [&](char c) { return letter(c) || c >= '0' && c <= '9'; });
}
using byte_digest::sha256;
enum class Type { Null, Text, Integer, Boolean };
struct Expr {
  std::string sql;
  Type type;
};
struct Field {
  std::string id, null_text;
  Expr expr;
};
struct Binding {
  Json value;
};
const std::map<std::string, Type> facts = {{"addr", Type::Integer},
                                           {"end_addr", Type::Integer},
                                           {"flags", Type::Integer},
                                           {"size", Type::Integer},
                                           {"name", Type::Text},
                                           {"namespace", Type::Text},
                                           {"prototype", Type::Text},
                                           {"no_return", Type::Boolean},
                                           {"signature_source", Type::Text},
                                           {"segment_name", Type::Text}};
struct Compiler {
  int nodes = 0;
  std::set<std::string> referenced_facts;
  std::vector<Binding> bindings;
  std::string bind(Json value) {
    bindings.push_back({std::move(value)});
    return "?" + std::to_string(bindings.size());
  }
  Expr compile(Json &node, int depth = 1) {
    if (++nodes > 128 || depth > 8)
      invalid("expression complexity exceeds limit");
    if (!node.is_object() || !node.contains("op"))
      invalid("expression requires op");
    const auto op = str(node["op"]);
    Expr result;
    auto child = [&](const char *name) {
      return compile(node[name], depth + 1);
    };
    auto integer = [&](const Expr &expression) {
      if (expression.type != Type::Integer && expression.type != Type::Null)
        invalid("integer expression required");
    };
    if (op == "fact") {
      keys(node, {"op", "name"});
      const auto name = str(node["name"]);
      referenced_facts.insert(name);
      auto found = facts.find(name);
      if (found == facts.end())
        invalid("unknown fact");
      result = {"f.\"" + name + "\"", found->second};
    } else if (op == "literal") {
      keys(node, {"op", "type", "value"});
      auto type = str(node["type"]);
      if (type == "null") {
        if (!node["value"].is_null())
          invalid("null literal");
        result = {"NULL", Type::Null};
      } else if (type == "text") {
        result = {bind(str(node["value"])), Type::Text};
      } else if (type == "int64") {
        const auto text = str(node["value"]);
        std::int64_t n = 0;
        auto parsed =
            std::from_chars(text.data(), text.data() + text.size(), n);
        if (text.empty() || parsed.ec != std::errc{} ||
            parsed.ptr != text.data() + text.size())
          invalid("int64 literal");
        node["value"] = std::to_string(n);
        result = {bind(n), Type::Integer};
      } else
        invalid("literal type");
    } else if (op == "text") {
      keys(node, {"op", "arg"});
      result = child("arg");
      if (result.type != Type::Text && result.type != Type::Null)
        invalid("text requires text expression");
    } else if (op == "hex_u64") {
      keys(node, {"op", "arg", "width", "case", "prefix"});
      auto arg = child("arg");
      integer(arg);
      const auto width = number(node["width"], 0, 64);
      auto casing = str(node["case"]), prefix = str(node["prefix"]);
      if (casing != "upper" && casing != "lower")
        invalid("hex case");
      if (prefix.size() > 256)
        invalid("hex prefix length");
      // SQLite printf converts NULL to zero; preserve the typed unknown.
      result = {"(CASE WHEN " + arg.sql + " IS NULL THEN NULL ELSE " +
                    bind(prefix) + "||printf('%0" + std::to_string(width) +
                    "ll" + (casing == "upper" ? "X" : "x") + "'," + arg.sql +
                    ") END)",
                Type::Text};
    } else if (op == "decimal_i64" || op == "decimal_u64") {
      keys(node, {"op", "arg"});
      auto arg = child("arg");
      integer(arg);
      result = {"(CASE WHEN " + arg.sql + " IS NULL THEN NULL ELSE printf('" +
                    (op == "decimal_u64" ? std::string("%llu")
                                         : std::string("%lld")) +
                    "'," + arg.sql + ") END)",
                Type::Text};
    } else if (op == "concat" || op == "coalesce") {
      keys(node, {"op", "args"});
      auto &args = node["args"];
      if (!args.is_array() || args.empty() || args.size() > 16)
        invalid("expression arity");
      std::string sql;
      Type type = Type::Null;
      for (auto &arg : args) {
        auto item = compile(arg, depth + 1);
        if (op == "concat" && item.type != Type::Text &&
            item.type != Type::Null)
          invalid("concat requires text");
        if (type == Type::Null)
          type = item.type;
        else if (item.type != Type::Null && type != item.type)
          invalid("coalesce type mismatch");
        if (!sql.empty())
          sql += op == "concat" ? "||" : ",";
        sql += item.sql;
      }
      result = {op == "concat"     ? "(" + sql + ")"
                : args.size() == 1 ? sql
                                   : "coalesce(" + sql + ")",
                type};
    } else if (op == "eq") {
      keys(node, {"op", "left", "right"});
      auto left = child("left"), right = child("right");
      if (left.type != right.type && left.type != Type::Null &&
          right.type != Type::Null)
        invalid("eq operand type mismatch");
      result = {"(" + left.sql + "=" + right.sql + " COLLATE BINARY)",
                Type::Boolean};
    } else if (op == "if") {
      keys(node, {"op", "condition", "then", "else"});
      auto condition = child("condition"), yes = child("then"),
           no = child("else");
      if (condition.type != Type::Boolean && condition.type != Type::Null)
        invalid("if requires boolean");
      if (yes.type != no.type && yes.type != Type::Null &&
          no.type != Type::Null)
        invalid("if branch type mismatch");
      result = {"(CASE WHEN " + condition.sql + " IS NULL THEN NULL WHEN " +
                    condition.sql + " THEN " + yes.sql + " ELSE " + no.sql +
                    " END)",
                yes.type == Type::Null ? no.type : yes.type};
    } else
      invalid("unknown expression operator");
    result.sql = "qv_check(" + result.sql + ")";
    if (result.sql.size() > 262144)
      invalid("compiled expression exceeds byte limit");
    return result;
  }
};
std::string column_text(sqlite3_stmt *stmt, int col) {
  const auto *p = sqlite3_column_text(stmt, col);
  return p ? std::string(reinterpret_cast<const char *>(p),
                         sqlite3_column_bytes(stmt, col))
           : std::string{};
}
void sql_error(sqlite3 *db) {
  const std::string error(sqlite3_errmsg(db));
  throw std::runtime_error(error.rfind("resource_exhausted:", 0) == 0
                               ? error
                               : "query_view: " + error);
}
void exec(sqlite3 *db, const std::string &sql) {
  if (sqlite3_exec(db, sql.c_str(), nullptr, nullptr, nullptr) != SQLITE_OK)
    sql_error(db);
}
struct Stmt {
  sqlite3 *db;
  sqlite3_stmt *stmt = nullptr;
  Stmt(sqlite3 *d, const std::string &sql) : db(d) {
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK)
      sql_error(db);
  }
  ~Stmt() { sqlite3_finalize(stmt); }
  bool next() {
    auto rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW)
      return true;
    if (rc == SQLITE_DONE)
      return false;
    sql_error(db);
    return false;
  }
  void text(int n, const std::string &value) {
    if (sqlite3_bind_text64(stmt, n, value.data(), value.size(),
                            SQLITE_TRANSIENT, SQLITE_UTF8) != SQLITE_OK)
      sql_error(db);
  }
  void integer(int n, std::int64_t value) {
    if (sqlite3_bind_int64(stmt, n, value) != SQLITE_OK)
      sql_error(db);
  }
  void insert() {
    if (next())
      invalid("unexpected insert row");
    if (sqlite3_reset(stmt) != SQLITE_OK)
      sql_error(db);
    sqlite3_clear_bindings(stmt);
  }
};
} // namespace
struct QueryViewDefinition::Impl {
  std::vector<Field> fields;
  std::vector<Binding> bindings;
  std::vector<std::size_t> filter_fields;
  std::string needle, order_sql, direction, nulls;
  bool ascii = false;
  std::int64_t timeout_ms, max_vm_steps, max_database_bytes, max_field_bytes;
};
QueryViewDefinition parse_query_view(const std::string &input) {
  if (input.size() > 65536)
    invalid("spec exceeds 64KiB");
  std::vector<std::set<std::string>> objects;
  Json spec;
  try {
    spec = Json::parse(
        input, [&](int depth, Json::parse_event_t event, Json &value) {
          if (depth > 32)
            invalid("JSON nesting exceeds limit");
          if (event == Json::parse_event_t::object_start)
            objects.emplace_back();
          else if (event == Json::parse_event_t::key &&
                   !objects.back().insert(value.get<std::string>()).second)
            invalid("duplicate JSON key");
          else if (event == Json::parse_event_t::object_end)
            objects.pop_back();
          return true;
        });
  } catch (const Json::exception &e) {
    invalid(e.what());
  }
  keys(spec, {"version", "projection", "filter", "order", "budget"});
  version(spec["version"], "function_query.v2");
  auto &projection = spec["projection"];
  keys(projection, {"version", "fields"});
  version(projection["version"], "display_expr.v1");
  auto &fields = projection["fields"];
  if (!fields.is_array() || fields.empty() || fields.size() > 16)
    invalid("projection field count");
  auto data = std::make_shared<QueryViewDefinition::Impl>();
  Compiler compiler;
  std::map<std::string, std::size_t> field_ids;
  for (const auto &field : fields) {
    keys(field, {"id", "expr", "null_text"});
    if (!identifier(str(field["id"])))
      invalid("field identifier");
  }
  std::sort(fields.begin(), fields.end(), [](const Json &a, const Json &b) {
    return a["id"].get<std::string>() < b["id"].get<std::string>();
  });
  for (auto &field : fields) {
    auto id = str(field["id"]);
    if (!field_ids.emplace(id, data->fields.size()).second)
      invalid("duplicate projected field");
    auto null_text = str(field["null_text"]);
    if (null_text.size() > 256)
      invalid("null_text limit");
    auto expression = compiler.compile(field["expr"]);
    if (expression.type != Type::Text && expression.type != Type::Null)
      invalid("projected cells must be text expressions");
    data->fields.push_back({id, null_text, expression});
  }
  auto &filter = spec["filter"];
  keys(filter, {"version", "op", "fields", "case", "text"});
  version(filter["version"], "literal_filter.v1");
  if (str(filter["op"]) != "contains")
    throw std::runtime_error("not_supported: filter algorithm");
  auto casing = str(filter["case"]);
  if (casing != "sensitive" && casing != "ascii_insensitive")
    throw std::runtime_error("not_supported: filter case algorithm");
  data->ascii = casing == "ascii_insensitive";
  data->needle = str(filter["text"]);
  if (data->needle.size() > 4096)
    invalid("literal length");
  auto &mask = filter["fields"];
  if (!mask.is_array() || mask.size() > 16)
    invalid("filter fields");
  for (const auto &id : mask)
    if (!field_ids.contains(str(id)))
      invalid("unknown filter field");
  std::sort(mask.begin(), mask.end(), [](const Json &a, const Json &b) {
    return a.get<std::string>() < b.get<std::string>();
  });
  mask.erase(std::unique(mask.begin(), mask.end()), mask.end());
  for (const auto &id : mask)
    data->filter_fields.push_back(field_ids.at(str(id)));
  if (data->ascii)
    for (char &c : data->needle) {
      if (static_cast<unsigned char>(c) > 127)
        throw std::runtime_error(
            "not_supported: non-ASCII literal in ASCII profile");
      if (c >= 'A' && c <= 'Z')
        c += 32;
    }
  auto &order = spec["order"];
  keys(order, {"version", "primary"});
  version(order["version"], "query_order.v1");
  auto &primary = order["primary"];
  keys(primary, {"kind", "id", "direction", "nulls"});
  auto kind = str(primary["kind"]), id = str(primary["id"]);
  if (kind == "fact") {
    if (!facts.contains(id))
      invalid("unknown order fact");
    data->order_sql = "f.\"" + id + "\"";
    compiler.referenced_facts.insert(id);
    if (id == "addr" || id == "end_addr")
      data->order_sql = "printf('%016llx'," + data->order_sql + ")";
  } else if (kind == "display") {
    if (!field_ids.contains(id))
      invalid("unknown display order field");
    data->order_sql = data->fields[field_ids.at(id)].expr.sql;
  } else
    invalid("order kind");
  data->direction = str(primary["direction"]);
  data->nulls = str(primary["nulls"]);
  if (data->direction != "asc" && data->direction != "desc" ||
      data->nulls != "first" && data->nulls != "last")
    invalid("order direction or null policy");
  auto &budget = spec["budget"];
  keys(budget,
       {"timeout_ms", "max_vm_steps", "max_database_bytes", "max_field_bytes"});
  data->timeout_ms = number(budget["timeout_ms"], 1, 3600000);
  data->max_vm_steps = number(budget["max_vm_steps"], 1000, 1000000000000LL);
  data->max_database_bytes =
      number(budget["max_database_bytes"], 1048576, 1099511627776LL);
  data->max_field_bytes = number(budget["max_field_bytes"], 1, 65536);
  for (const auto &f : data->fields)
    if (f.null_text.size() > static_cast<std::size_t>(data->max_field_bytes))
      invalid("null_text exceeds field budget");
  data->bindings = std::move(compiler.bindings);
  QueryViewDefinition result;
  result.canonical_json = spec.dump();
  spec.erase("budget");
  result.semantic_json = spec.dump();
  result.hash = sha256("ghidrasql.function_query.v2\nfunctions.facts.v2\n" +
                       result.semantic_json);
  result.referenced_facts.assign(compiler.referenced_facts.begin(),
                                 compiler.referenced_facts.end());
  result.impl = std::move(data);
  return result;
}
std::int64_t
prepare_query_view(sqlite3 *db, const QueryViewDefinition &definition,
                   const std::function<bool()> &cancelled,
                   const std::function<void(std::int64_t)> &progress) {
  const auto &d = *definition.impl;
  struct Budget {
    const QueryViewDefinition::Impl &d;
    const std::function<bool()> &cancelled;
    std::chrono::steady_clock::time_point deadline;
    std::int64_t steps = 0;
    bool exceeded = false;
    bool stop() {
      if (cancelled())
        return true;
      if (std::chrono::steady_clock::now() >= deadline ||
          steps >= d.max_vm_steps) {
        exceeded = true;
        return true;
      }
      return false;
    }
  } budget{d, cancelled,
           std::chrono::steady_clock::now() +
               std::chrono::milliseconds(d.timeout_ms)};
  sqlite3_progress_handler(
      db, 1000,
      [](void *p) {
        auto &b = *static_cast<Budget *>(p);
        b.steps += 1000;
        return b.stop() ? 1 : 0;
      },
      &budget);
  auto cleanup = [&] {
    sqlite3_progress_handler(db, 0, nullptr, nullptr);
    sqlite3_create_function_v2(db, "qv_check", 1, SQLITE_UTF8, nullptr, nullptr,
                               nullptr, nullptr, nullptr);
  };
  struct Scope {
    std::function<void()> done;
    ~Scope() { done(); }
  } scope{cleanup};
  if (sqlite3_create_function_v2(
          db, "qv_check", 1, SQLITE_UTF8 | SQLITE_DETERMINISTIC,
          const_cast<QueryViewDefinition::Impl *>(&d),
          [](sqlite3_context *ctx, int, sqlite3_value **args) {
            auto *d = static_cast<QueryViewDefinition::Impl *>(
                sqlite3_user_data(ctx));
            if (sqlite3_value_type(args[0]) == SQLITE_TEXT &&
                sqlite3_value_bytes(args[0]) > d->max_field_bytes)
              sqlite3_result_error(
                  ctx, "resource_exhausted: expression field bytes", -1);
            else
              sqlite3_result_value(ctx, args[0]);
          },
          nullptr, nullptr, nullptr) != SQLITE_OK)
    sql_error(db);
  // Limit SQLite's intermediate string allocation as well as every AST value.
  sqlite3_limit(db, SQLITE_LIMIT_LENGTH,
                static_cast<int>(
                    std::max<std::int64_t>(1048576, d.max_field_bytes * 32)));
  try {
    exec(db, "PRAGMA page_size=4096;PRAGMA max_page_count=" +
                 std::to_string(d.max_database_bytes / 4096));
    exec(db,
         "CREATE TABLE rendered(address_key TEXT PRIMARY KEY,display_fields "
         "TEXT NOT NULL,sort_key,sort_null INTEGER NOT NULL) WITHOUT ROWID;");
    std::string sql = "SELECT f.address_key";
    for (const auto &field : d.fields)
      sql += "," + field.expr.sql;
    sql += "," + d.order_sql +
           " FROM snapshot.functions AS f ORDER BY f.address_key";
    sqlite3_set_authorizer(
        db,
        [](void *, int action, const char *first, const char *second,
           const char *schema, const char *) {
          if (action == SQLITE_SELECT)
            return SQLITE_OK;
          if (action == SQLITE_READ && first && schema &&
              std::string(first) == "functions" &&
              std::string(schema) == "snapshot")
            return SQLITE_OK;
          if (action == SQLITE_FUNCTION && second &&
              (std::string(second) == "qv_check" ||
               std::string(second) == "printf" ||
               std::string(second) == "coalesce"))
            return SQLITE_OK;
          return SQLITE_DENY;
        },
        nullptr);
    std::unique_ptr<Stmt> prepared;
    try {
      prepared = std::make_unique<Stmt>(db, sql);
    } catch (...) {
      sqlite3_set_authorizer(db, nullptr, nullptr);
      throw;
    }
    sqlite3_set_authorizer(db, nullptr, nullptr);
    auto &scan = *prepared;
    Stmt insert(db, "INSERT INTO rendered VALUES(?1,?2,?3,?4)");
    for (std::size_t i = 0; i < d.bindings.size(); ++i) {
      const auto &value = d.bindings[i].value;
      if (value.is_string())
        scan.text(static_cast<int>(i + 1), value.get<std::string>());
      else
        scan.integer(static_cast<int>(i + 1), value.get<std::int64_t>());
    }
    // Validate and compile every expression first, including its snapshot
    // columns. An empty OR with a nonempty literal is then a constant false
    // predicate: none of the per-row expressions needs to be evaluated.
    const bool constant_false = !d.needle.empty() && d.filter_fields.empty();
    if (budget.stop()) {
      if (budget.exceeded)
        exhausted("query deadline or VM step budget");
      throw std::runtime_error("query_view: cancelled");
    }
    std::int64_t scanned = 0;
    exec(db, "BEGIN");
    while (!constant_false && scan.next()) {
      if (budget.stop()) {
        if (budget.exceeded)
          exhausted("query deadline or VM step budget");
        throw std::runtime_error("query_view: cancelled");
      }
      Json display = Json::object();
      std::vector<std::string> cells;
      cells.reserve(d.fields.size());
      for (std::size_t i = 0; i < d.fields.size(); ++i) {
        const int col = static_cast<int>(i + 1);
        auto cell = sqlite3_column_type(scan.stmt, col) == SQLITE_NULL
                        ? d.fields[i].null_text
                        : column_text(scan.stmt, col);
        if (cell.size() > static_cast<std::size_t>(d.max_field_bytes))
          exhausted("rendered field byte limit");
        display[d.fields[i].id] = cell;
        cells.push_back(std::move(cell));
      }
      bool match = d.needle.empty();
      for (auto i : d.filter_fields) {
        auto &cell = cells[i];
        if (d.ascii)
          for (char &c : cell) {
            if (static_cast<unsigned char>(c) > 127)
              throw std::runtime_error("not_supported: non-ASCII participating "
                                       "cell in ASCII profile");
            if (c >= 'A' && c <= 'Z')
              c += 32;
          }
        if (cell.find(d.needle) != std::string::npos)
          match = true;
      }
      if (match) {
        insert.text(1, column_text(scan.stmt, 0));
        insert.text(2, display.dump());
        const int col = static_cast<int>(d.fields.size() + 1);
        if (sqlite3_bind_value(insert.stmt, 3,
                               sqlite3_column_value(scan.stmt, col)) !=
            SQLITE_OK)
          sql_error(db);
        insert.integer(4, sqlite3_column_type(scan.stmt, col) == SQLITE_NULL);
        insert.insert();
      }
      progress(++scanned);
      if (scanned % 32768 == 0)
        exec(db, "COMMIT;BEGIN");
    }
    exec(db, "COMMIT");
    exec(db, "CREATE TABLE positions(rank INTEGER PRIMARY KEY,address_key TEXT "
             "NOT NULL)");
    Stmt order(db, "SELECT address_key FROM rendered ORDER BY sort_null " +
                       std::string(d.nulls == "first" ? "DESC" : "ASC") +
                       ",sort_key COLLATE BINARY " +
                       (d.direction == "asc" ? "ASC" : "DESC") +
                       ",address_key ASC");
    Stmt position(db, "INSERT INTO positions VALUES(?1,?2)");
    std::int64_t count = 0;
    exec(db, "BEGIN");
    while (order.next()) {
      if (budget.stop()) {
        if (budget.exceeded)
          exhausted("query deadline or VM step budget");
        throw std::runtime_error("query_view: cancelled");
      }
      position.integer(1, count++);
      position.text(2, column_text(order.stmt, 0));
      position.insert();
      if (count % 32768 == 0)
        exec(db, "COMMIT;BEGIN");
    }
    exec(db, "COMMIT;CREATE UNIQUE INDEX positions_address ON "
             "positions(address_key)");
    if (budget.stop()) {
      if (budget.exceeded)
        exhausted("query deadline or VM step budget");
      throw std::runtime_error("query_view: cancelled");
    }
    return count;
  } catch (const std::exception &) {
    if (budget.exceeded)
      exhausted("query deadline or VM step budget");
    if (sqlite3_extended_errcode(db) == SQLITE_FULL)
      exhausted("query database byte budget");
    throw;
  }
}
} // namespace ghidrasql
