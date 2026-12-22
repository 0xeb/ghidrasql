// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#include "internal/projection_rank.hpp"
#include <algorithm>
#include <limits>
#include <sqlite3.h>
#include <stdexcept>
#include <utility>
#include <vector>
namespace ghidrasql {
namespace {
[[noreturn]] void bad(sqlite3 *db) {
  throw std::runtime_error(std::string(sqlite3_errcode(db) == SQLITE_FULL
                                           ? "resource_exhausted: "
                                           : "collection_store: ") +
                           sqlite3_errmsg(db));
}
struct S {
  sqlite3 *db;
  sqlite3_stmt *s = nullptr;
  S(sqlite3 *d, const char *q) : db(d) {
    if (sqlite3_prepare_v2(db, q, -1, &s, nullptr) != SQLITE_OK)
      bad(db);
  }
  ~S() { sqlite3_finalize(s); }
  void bind(int n, std::int64_t v) {
    if (sqlite3_bind_int64(s, n, v) != SQLITE_OK)
      bad(db);
  }
  bool next() {
    int r = sqlite3_step(s);
    if (r == SQLITE_ROW)
      return true;
    if (r == SQLITE_DONE)
      return false;
    bad(db);
  }
  std::int64_t value(int i) { return sqlite3_column_int64(s, i); }
};
std::int64_t sum(std::int64_t a, std::int64_t b) {
  if (a < 0 || b < 0 || a > INT64_MAX - b)
    throw std::runtime_error(
        "resource_exhausted: projection rank count overflow");
  return a + b;
}
} // namespace
struct ProjectionRankTree::Node {
  Id left = 0, right = 0;
  std::int64_t minimum = 0, lazy = 0, rows = 0, entries = 0;
  int flag = -1;
};
ProjectionRankTree::ProjectionRankTree(sqlite3 *db, std::function<void()> check)
    : db_(db), check_(std::move(check)) {}
void ProjectionRankTree::create_schema() {
  const char *sql =
      "CREATE TABLE rank_nodes(id INTEGER PRIMARY KEY,left_id INTEGER NOT "
      "NULL,right_id INTEGER NOT NULL,min_cover INTEGER NOT NULL,lazy INTEGER "
      "NOT NULL,row_weight INTEGER NOT NULL,entry_weight INTEGER NOT "
      "NULL,expanded INTEGER NOT NULL,refs INTEGER NOT NULL DEFAULT 0);CREATE "
      "TABLE rank_gc(id INTEGER PRIMARY KEY)";

  if (sqlite3_exec(db_, sql, nullptr, nullptr, nullptr) != SQLITE_OK)
    bad(db_);
}
ProjectionRankTree::Node ProjectionRankTree::read(Id id) {
  check_();
  S s(db_,
      "SELECT left_id,right_id,min_cover,lazy,row_weight,entry_weight,expanded "
      "FROM rank_nodes WHERE id=?1");
  s.bind(1, id);
  if (!s.next())
    throw std::runtime_error("collection_store: missing rank node");
  for (int c = 0; c < 7; ++c)
    if (sqlite3_column_type(s.s, c) != SQLITE_INTEGER)
      throw std::runtime_error("collection_store: invalid rank node type");
  if (s.value(0) < 0 || s.value(1) < 0 || s.value(4) < 0 ||
      s.value(5) < 0 || s.value(5) > s.value(4) || s.value(6) < -1 ||
      s.value(6) > 1)
    throw std::runtime_error("collection_store: invalid rank node");
  return {s.value(0),
          s.value(1),
          s.value(2),
          s.value(3),
          s.value(4),
          s.value(5),
          static_cast<int>(s.value(6))};
}
void ProjectionRankTree::retain(Id id) {
  if (!id)
    return;
  S s(db_, "UPDATE rank_nodes SET refs=refs+1 WHERE id=?1");
  s.bind(1, id);
  s.next();
  if (sqlite3_changes(db_) != 1)
    throw std::runtime_error("collection_store: retain missing rank root");
}
void ProjectionRankTree::release(Id id) {
  if (!id)
    return;
  S s(db_, "UPDATE rank_nodes SET refs=refs-1 WHERE id=?1 AND refs>0 RETURNING "
           "refs");
  s.bind(1, id);
  if (!s.next())
    throw std::runtime_error("collection_store: rank reference underflow");
  if (!s.value(0)) {
    S put(db_, "INSERT OR IGNORE INTO rank_gc VALUES(?1)");
    put.bind(1, id);
    put.next();
  }
}
ProjectionRankTree::Id ProjectionRankTree::write(const Node &n) {
  check_();
  S s(db_, "INSERT INTO "
           "rank_nodes(left_id,right_id,min_cover,lazy,row_weight,entry_weight,"
           "expanded) VALUES(?1,?2,?3,?4,?5,?6,?7)");
  s.bind(1, n.left);
  s.bind(2, n.right);
  s.bind(3, n.minimum);
  s.bind(4, n.lazy);
  s.bind(5, n.rows);
  s.bind(6, n.entries);
  s.bind(7, n.flag);
  s.next();
  auto id = sqlite3_last_insert_rowid(db_);
  retain(n.left);
  retain(n.right);
  return id;
}
void ProjectionRankTree::merge(Node &n, const Node &a, const Node &b) {
  const auto min = std::min(a.minimum, b.minimum);
  n.minimum = min + n.lazy;
  n.rows = n.entries = 0;
  if (a.minimum == min) {
    n.rows = a.rows;
    n.entries = a.entries;
  }
  if (b.minimum == min) {
    n.rows = sum(n.rows, b.rows);
    n.entries = sum(n.entries, b.entries);
  }
}
ProjectionRankTree::Id
ProjectionRankTree::build_range(std::int64_t lo, std::int64_t hi, bool closed) {
  check_();
  Node n;
  if (lo == hi) {
    S s(db_, "SELECT row_weight,entry_weight,closed_cover,is_group FROM blocks "
             "WHERE block_id=?1");
    s.bind(1, lo);
    if (!s.next())
      throw std::runtime_error("invalid_argument: blocks must be dense");
    n.rows = s.value(0);
    n.entries = s.value(1);
    n.minimum = closed ? s.value(2) : 0;
    n.flag = s.value(3) ? !closed : -1;
    if (n.rows < 0 || n.entries < 0 || n.entries > n.rows || n.minimum < 0)
      throw std::runtime_error("invalid_argument: rank block weights");
  } else {
    auto mid = lo + (hi - lo) / 2;
    n.left = build_range(lo, mid, closed);
    n.right = build_range(mid + 1, hi, closed);
    merge(n, read(n.left), read(n.right));
  }
  return write(n);
}
ProjectionRankTree::Id ProjectionRankTree::build(std::int64_t blocks,
                                                 bool closed) {
  if (blocks < 0)
    throw std::runtime_error("invalid_argument: block count");
  if (!blocks)
    return 0;
  auto root = build_range(0, blocks - 1, closed);
  retain(root);
  return root;
}
ProjectionRankTree::Id ProjectionRankTree::copy_root(sqlite3 *source, Id root,
                                                    std::int64_t blocks) {
  auto invalid = [] {
    throw std::runtime_error("collection_store: invalid rank copy source");
  };
  if (!source || source == db_ || blocks < 0 || root < 0 ||
      (blocks == 0) != (root == 0) || sqlite3_get_autocommit(source) ||
      sqlite3_get_autocommit(db_))
    throw std::runtime_error("invalid_argument: rank copy transactions/root");
  for (auto sql : {"SELECT 1 FROM blocks LIMIT 1",
                   "SELECT 1 FROM rank_nodes LIMIT 1",
                   "SELECT 1 FROM rank_gc LIMIT 1"}) {
    S empty(db_, sql);
    if (empty.next())
      throw std::runtime_error("invalid_argument: rank copy destination not empty");
  }
  // This table deliberately lives on disk with the destination. A TEMP table
  // would follow the connection's temp_store=MEMORY and scale with the tree.
  if (sqlite3_exec(db_,
                   "CREATE TABLE rank_copy_map(old_id INTEGER PRIMARY KEY,"
                   "new_id INTEGER UNIQUE,lo INTEGER NOT NULL,hi INTEGER NOT NULL)",
                   nullptr, nullptr, nullptr) != SQLITE_OK)
    bad(db_);
  {
    S scan(source, "SELECT block_id,row_weight,entry_weight,closed_cover,is_group "
                   "FROM blocks ORDER BY block_id");
    std::int64_t copied = 0;
    while (scan.next()) {
      check_();
      for (int c = 0; c < 5; ++c)
        if (sqlite3_column_type(scan.s, c) != SQLITE_INTEGER)
          invalid();
      auto rows = scan.value(1), entries = scan.value(2), group = scan.value(4);
      if (copied >= blocks || scan.value(0) != copied || rows < 0 || entries < 0 ||
          entries > rows || scan.value(3) < 0 || (group != 0 && group != 1) ||
          (group && entries != 0) || (!group && entries != rows))
        invalid();
      S put(db_, "INSERT INTO blocks(block_id,row_weight,entry_weight,closed_cover,"
                 "is_group) VALUES(?1,?2,?3,?4,?5)");
      for (int c = 0; c < 5; ++c)
        put.bind(c + 1, scan.value(c));
      put.next();
      ++copied;
    }
    if (copied != blocks)
      invalid();
  }
  ProjectionRankTree original(source, check_);
  struct Frame {
    Id id;
    std::int64_t lo, hi;
    Node node;
    int stage = 0;
  };
  std::vector<Frame> stack;
  stack.reserve(64);
  auto push = [&](Id id, std::int64_t lo, std::int64_t hi) {
    check_();
    if (id <= 0 || stack.size() >= 64)
      invalid();
    // Register before following edges: duplicates/cycles cannot grow the stack
    // or cause a source node from a different block interval to be reused.
    S seen(db_, "SELECT 1 FROM rank_copy_map WHERE old_id=?1");
    seen.bind(1, id);
    if (seen.next())
      invalid();
    auto node = original.read(id);
    if (node.rows < 0 || node.entries < 0 || node.entries > node.rows ||
        (lo == hi ? node.left != 0 || node.right != 0
                  : node.left <= 0 || node.right <= 0 || node.flag != -1))
      invalid();
    S put(db_, "INSERT INTO rank_copy_map(old_id,lo,hi) VALUES(?1,?2,?3)");
    put.bind(1, id);
    put.bind(2, lo);
    put.bind(3, hi);
    put.next();
    stack.push_back({id, lo, hi, node});
  };
  auto mapped = [&](Id id) {
    S lookup(db_, "SELECT new_id FROM rank_copy_map WHERE old_id=?1");
    lookup.bind(1, id);
    if (!lookup.next() || sqlite3_column_type(lookup.s, 0) != SQLITE_INTEGER ||
        lookup.value(0) <= 0)
      invalid();
    return lookup.value(0);
  };
  if (blocks)
    push(root, 0, blocks - 1);
  Id result = 0;
  while (!stack.empty()) {
    check_();
    auto &f = stack.back();
    auto mid = f.lo + (f.hi - f.lo) / 2;
    if (f.lo != f.hi && f.stage == 0) {
      f.stage = 1;
      push(f.node.left, f.lo, mid);
      continue;
    }
    if (f.lo != f.hi && f.stage == 1) {
      f.stage = 2;
      push(f.node.right, mid + 1, f.hi);
      continue;
    }
    auto node = f.node;
    if (f.lo != f.hi) {
      node.left = mapped(node.left);
      node.right = mapped(node.right);
      Node expected = node;
      auto left = read(node.left), right = read(node.right);
      auto minimum = std::min(left.minimum, right.minimum);
      if ((node.lazy > 0 && minimum > INT64_MAX - node.lazy) ||
          (node.lazy < 0 && minimum < INT64_MIN - node.lazy))
        invalid();
      merge(expected, left, right);
      if (expected.minimum != node.minimum || expected.rows != node.rows ||
          expected.entries != node.entries)
        invalid();
    } else {
      S block(db_, "SELECT row_weight,entry_weight,is_group FROM blocks "
                   "WHERE block_id=?1");
      block.bind(1, f.lo);
      if (!block.next() || block.value(0) != node.rows ||
          block.value(1) != node.entries ||
          (block.value(2) ? node.flag != 0 && node.flag != 1 : node.flag != -1))
        invalid();
    }
    auto copied = write(node);
    S done(db_, "UPDATE rank_copy_map SET new_id=?1 WHERE old_id=?2");
    done.bind(1, copied);
    done.bind(2, f.id);
    done.next();
    result = copied;
    stack.pop_back();
  }
  retain(result);
  if (sqlite3_exec(db_, "DROP TABLE rank_copy_map", nullptr, nullptr, nullptr) !=
      SQLITE_OK)
    bad(db_);
  return result;
}
ProjectionRankTree::Id ProjectionRankTree::change_range(Id id, std::int64_t lo,
                                                        std::int64_t hi,
                                                        std::int64_t first,
                                                        std::int64_t last,
                                                        int delta) {
  if (last < lo || first > hi || first > last)
    return id;
  Node n = read(id);
  if (first <= lo && hi <= last) {
    n.minimum += delta;
    n.lazy += delta;
    return write(n);
  }
  auto mid = lo + (hi - lo) / 2;
  n.left = change_range(n.left, lo, mid, first, last, delta);
  n.right = change_range(n.right, mid + 1, hi, first, last, delta);
  merge(n, read(n.left), read(n.right));
  return write(n);
}
ProjectionRankTree::Id ProjectionRankTree::change_flag(Id id, std::int64_t lo,
                                                       std::int64_t hi,
                                                       std::int64_t at,
                                                       bool value) {
  Node n = read(id);
  if (lo == hi) {
    if (n.flag < 0)
      throw std::runtime_error(
          "invalid_argument: expansion target is not a group");
    n.flag = value;
    return write(n);
  }
  auto mid = lo + (hi - lo) / 2;
  if (at <= mid)
    n.left = change_flag(n.left, lo, mid, at, value);
  else
    n.right = change_flag(n.right, mid + 1, hi, at, value);
  return write(n);
}
bool ProjectionRankTree::expanded(Id root, std::int64_t blocks,
                                  std::int64_t header) {
  if (!root || header < 0 || header >= blocks)
    throw std::runtime_error("invalid_argument: group block");
  std::int64_t lo = 0, hi = blocks - 1;
  for (;;) {
    auto n = read(root);
    if (lo == hi) {
      if (n.flag < 0)
        throw std::runtime_error("invalid_argument: entry block expansion");
      return n.flag != 0;
    }
    auto mid = lo + (hi - lo) / 2;
    if (header <= mid) {
      root = n.left;
      hi = mid;
    } else {
      root = n.right;
      lo = mid + 1;
    }
  }
}
ProjectionRankTree::Id
ProjectionRankTree::set_expanded(Id root, std::int64_t blocks,
                                 std::int64_t header, std::int64_t first,
                                 std::int64_t last, bool value) {
  if (first < 0 || first > blocks || last >= blocks || last < header ||
      first != header + 1)
    throw std::runtime_error("invalid_argument: proper descendant block range");
  if (expanded(root, blocks, header) == value) {
    retain(root);
    return root;
  }
  auto changed = change_range(root, 0, blocks - 1, first, last, value ? -1 : 1);
  retain(changed);
  auto result = change_flag(changed, 0, blocks - 1, header, value);
  retain(result);
  release(changed);
  if (read(result).minimum < 0)
    throw std::runtime_error("collection_store: negative visibility coverage");
  return result;
}
ProjectionRankTree::Counts ProjectionRankTree::counts(Id root) {
  if (!root)
    return {};
  auto n = read(root);
  if (n.minimum < 0)
    throw std::runtime_error("collection_store: rank coverage");
  return n.minimum == 0 ? Counts{n.rows, n.entries} : Counts{};
}
ProjectionRankTree::Position
ProjectionRankTree::select(Id root, std::int64_t blocks, std::int64_t rank) {
  if (rank < 0 || rank >= counts(root).rows)
    throw std::runtime_error("invalid_argument: visible rank");
  std::int64_t lo = 0, hi = blocks - 1, carry = 0;
  while (lo < hi) {
    auto n = read(root);
    carry += n.lazy;
    auto left = read(n.left);
    auto rows = left.minimum + carry == 0 ? left.rows : 0;
    auto mid = lo + (hi - lo) / 2;
    if (rank < rows) {
      root = n.left;
      hi = mid;
    } else {
      rank -= rows;
      root = n.right;
      lo = mid + 1;
    }
  }
  return {lo, rank};
}
std::optional<std::int64_t>
ProjectionRankTree::locate(Id root, std::int64_t blocks, Position p) {
  if (!root || p.block < 0 || p.block >= blocks || p.offset < 0)
    return {};
  std::int64_t lo = 0, hi = blocks - 1, carry = 0, rank = 0;
  for (;;) {
    auto n = read(root);
    if (lo == hi) {
      if (n.minimum + carry != 0 || p.offset >= n.rows)
        return {};
      return sum(rank, p.offset);
    }
    carry += n.lazy;
    auto mid = lo + (hi - lo) / 2;
    if (p.block <= mid) {
      root = n.left;
      hi = mid;
    } else {
      auto l = read(n.left);
      if (l.minimum + carry == 0)
        rank = sum(rank, l.rows);
      root = n.right;
      lo = mid + 1;
    }
  }
}
std::int64_t ProjectionRankTree::entries_before(Id root, std::int64_t blocks,
                                                std::int64_t rank) {
  if (rank < 0 || rank > counts(root).rows)
    throw std::runtime_error("invalid_argument: visible entry prefix");
  if (!root || rank == 0)
    return 0;
  std::int64_t lo = 0, hi = blocks - 1, carry = 0, result = 0;
  while (lo < hi) {
    auto n = read(root);
    carry += n.lazy;
    auto left = read(n.left);
    auto rows = left.minimum + carry == 0 ? left.rows : 0;
    auto mid = lo + (hi - lo) / 2;
    if (rank <= rows) {
      root = n.left;
      hi = mid;
    } else {
      if (left.minimum + carry == 0)
        result = sum(result, left.entries);
      rank -= rows;
      root = n.right;
      lo = mid + 1;
    }
  }
  auto leaf = read(root);
  if (leaf.entries)
    result = sum(result, rank);
  return result;
}
void ProjectionRankTree::collect(std::int64_t max_nodes) {
  for (std::int64_t i = 0; i < max_nodes; ++i) {
    check_();
    S s(db_, "SELECT id FROM rank_gc ORDER BY id LIMIT 1");
    if (!s.next())
      return;
    auto id = s.value(0);
    auto n = read(id);
    S erase(db_, "DELETE FROM rank_nodes WHERE id=?1 AND refs=0");
    erase.bind(1, id);
    erase.next();
    if (sqlite3_changes(db_)) {
      release(n.left);
      release(n.right);
    }
    S done(db_, "DELETE FROM rank_gc WHERE id=?1");
    done.bind(1, id);
    done.next();
  }
}
} // namespace ghidrasql
