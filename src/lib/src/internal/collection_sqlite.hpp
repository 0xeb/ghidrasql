// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#pragma once
#include <algorithm>
#include <charconv>
#include <exception>
#include <filesystem>
#include <functional>
#include <set>
#include <sqlite3.h>
#include <stdexcept>
#include <string>
#include <vector>
#include <xsql/json.hpp>
namespace ghidrasql::collection_detail {
using Json = xsql::json;
using Int = std::int64_t;
[[noreturn]] inline void fail(const std::string &code, const std::string &s) {
  throw std::runtime_error(code + ": " + s);
}
inline void sql_error(sqlite3 *db) {
  int rc = sqlite3_errcode(db);
  fail(rc == SQLITE_FULL                          ? "resource_exhausted"
       : rc == SQLITE_BUSY || rc == SQLITE_LOCKED ? "conflict"
                                                  : "collection_store",
       sqlite3_errmsg(db));
}
inline void exec(sqlite3 *db, const std::string &sql) {
  if (sqlite3_exec(db, sql.c_str(), nullptr, nullptr, nullptr) != SQLITE_OK)
    sql_error(db);
}
inline std::string path_text(const std::filesystem::path &p) {
  auto s = p.u8string();
  return {reinterpret_cast<const char *>(s.data()), s.size()};
}
struct Db {
  sqlite3 *db = nullptr;
  explicit Db(const std::filesystem::path &path, bool readonly = false,
              bool create = true) {
    if (sqlite3_open_v2(path_text(path).c_str(), &db,
                        (readonly ? SQLITE_OPEN_READONLY
                                  : SQLITE_OPEN_READWRITE |
                                        (create ? SQLITE_OPEN_CREATE : 0)) |
                            SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_URI,
                        nullptr) != SQLITE_OK) {
      std::string e = db ? sqlite3_errmsg(db) : "open";
      if (db)
        sqlite3_close(db);
      db = nullptr;
      fail("collection_store", e);
    }
    sqlite3_busy_timeout(db, 250);
    try {
      exec(db, "PRAGMA cache_size=-128;PRAGMA mmap_size=0;PRAGMA "
               "temp_store=MEMORY;PRAGMA threads=0;PRAGMA trusted_schema=OFF");
    } catch (...) {
      sqlite3_close(db);
      throw;
    }
  }
  ~Db() {
    if (db)
      sqlite3_close(db);
  }
  Db(const Db &) = delete;
};
struct Stmt {
  sqlite3 *db;
  sqlite3_stmt *s = nullptr;
  Stmt(sqlite3 *d, const std::string &sql) : db(d) {
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &s, nullptr) != SQLITE_OK)
      sql_error(db);
  }
  ~Stmt() { sqlite3_finalize(s); }
  void text(int n, const std::string &v) {
    if (sqlite3_bind_text64(s, n, v.data(), v.size(), SQLITE_TRANSIENT,
                            SQLITE_UTF8) != SQLITE_OK)
      sql_error(db);
  }
  void integer(int n, Int v) {
    if (sqlite3_bind_int64(s, n, v) != SQLITE_OK)
      sql_error(db);
  }
  void value(int n, const Json &v) {
    if (v.is_null())
      sqlite3_bind_null(s, n);
    else if (v.is_number_integer())
      integer(n, v.get<Int>());
    else
      text(n, v.get<std::string>());
  }
  bool next() {
    int rc = sqlite3_step(s);
    if (rc == SQLITE_ROW)
      return true;
    if (rc == SQLITE_DONE)
      return false;
    sql_error(db);
    return false;
  }
  void reset() {
    sqlite3_reset(s);
    sqlite3_clear_bindings(s);
  }
  std::string text(int c) {
    auto *v = sqlite3_column_text(s, c);
    return v ? std::string(reinterpret_cast<const char *>(v),
                           sqlite3_column_bytes(s, c))
             : std::string{};
  }
  Int integer(int c) { return sqlite3_column_int64(s, c); }
  Json value(int c) {
    int t = sqlite3_column_type(s, c);
    if (t == SQLITE_NULL)
      return nullptr;
    if (t == SQLITE_INTEGER)
      return integer(c);
    return text(c);
  }
};
struct Tx {
  sqlite3 *db;
  bool committed = false;
  Tx(sqlite3 *d, bool write = true) : db(d) {
    exec(db, write ? "BEGIN IMMEDIATE" : "BEGIN");
  }
  ~Tx() {
    if (!committed) {
      sqlite3_progress_handler(db, 0, nullptr, nullptr);
      sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, nullptr);
    }
  }
  void commit() {
    exec(db, "COMMIT");
    committed = true;
  }
};
inline void attach(sqlite3 *db, const std::filesystem::path &p,
                   const char *name) {
  Stmt s(db, std::string("ATTACH DATABASE ?1 AS ") + name);
  s.text(1, path_text(p));
  s.next();
  exec(db, std::string("PRAGMA ") + name + ".cache_size=-64;PRAGMA " + name +
               ".mmap_size=0");
}
// SQLite VM work participates in the same cooperative cancellation/work budget
// as producer loops. Preserve the original failure instead of masking it as
// SQLite's generic interrupted error.
class Progress {
  sqlite3 *db_;
  std::function<void(Int)> check_;
  std::exception_ptr &error_;

public:
  Progress(sqlite3 *db, std::function<void(Int)> check,
           std::exception_ptr &error)
      : db_(db), check_(std::move(check)), error_(error) {
    sqlite3_progress_handler(
        db_, 1000,
        [](void *raw) {
          auto &self = *static_cast<Progress *>(raw);
          try {
            self.check_(1000);
            return 0;
          } catch (...) {
            self.error_ = std::current_exception();
            return 1;
          }
        },
        this);
  }
  ~Progress() { clear(); }
  void clear() {
    if (db_) {
      sqlite3_progress_handler(db_, 0, nullptr, nullptr);
      db_ = nullptr;
    }
  }
};
inline std::string str(const Json &v) {
  if (!v.is_string())
    fail("invalid_argument", "text required");
  return v.get<std::string>();
}
inline Int number(const Json &v) {
  auto s = str(v);
  Int n = -1;
  auto r = std::from_chars(s.data(), s.data() + s.size(), n);
  if (r.ec != std::errc{} || r.ptr != s.data() + s.size() || n < 0 ||
      std::to_string(n) != s)
    fail("invalid_argument", "canonical nonnegative decimal required");
  return n;
}
inline std::string id(const Json &v) {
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
inline void shape(const Json &j, std::initializer_list<const char *> names) {
  if (!j.is_object() || j.size() != names.size())
    fail("invalid_argument", "object fields");
  for (auto n : names)
    if (!j.contains(n))
      fail("invalid_argument", std::string("missing ") + n);
}
inline Json parse(const std::string &s) {
  if (s.size() > 65536)
    fail("invalid_argument", "JSON byte limit");
  std::vector<std::set<std::string>> keys;
  std::size_t nodes = 0;
  try {
    return Json::parse(s, [&](int depth, Json::parse_event_t e, Json &v) {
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
  } catch (const Json::exception &e) {
    fail("invalid_argument", e.what());
  }
}
inline bool boolean(const Json &v) {
  if (!v.is_boolean())
    fail("invalid_argument", "boolean required");
  return v.get<bool>();
}
inline void key(const Json &v) {
  auto s = str(v);
  if (s.size() != 16 || !std::all_of(s.begin(), s.end(), [](char c) {
        return c >= '0' && c <= '9' || c >= 'a' && c <= 'f';
      }))
    fail("invalid_argument", "address key requires16 lowercase hex bytes");
}
} // namespace ghidrasql::collection_detail
