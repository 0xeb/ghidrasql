// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#pragma once
#include <cstdint>
#include <functional>
#include <optional>
struct sqlite3;
namespace ghidrasql {
// Weighted header/entry-run order statistics. All storage belongs to the
// caller's private SQLite file/transaction. Versions share immutable nodes;
// only references and the bounded garbage queue mutate. No entity-sized
// in-memory collection.
class ProjectionRankTree {
public:
  using Id = std::int64_t;
  struct Counts {
    std::int64_t rows = 0, entries = 0;
  };
  struct Position {
    std::int64_t block = 0, offset = 0;
  };
  ProjectionRankTree(sqlite3 *, std::function<void()> check);
  void create_schema();
  // blocks(block_id,row_weight,entry_weight,closed_cover,is_group),
  // dense0..B-1. Returned roots own one reference. The caller owns transaction
  // atomicity.
  Id build(std::int64_t block_count, bool closed);
  // Copy one reachable tree and numeric block weights into empty, pre-created
  // destination tables. Both connections must already be in caller-owned
  // transactions (source snapshot, destination writer). On failure the caller
  // must roll back the destination. Node IDs and references are rebuilt locally;
  // no payload tables, unreachable history or source GC records are copied.
  // O(B) copied rows and bounded SQL probes, O(log B) memory. The on-disk
  // remapping index adds SQLite B-tree lookup/write costs.
  Id copy_root(sqlite3 *source, Id root, std::int64_t block_count);
  void retain(Id);
  void release(Id);
  void collect(std::int64_t max_nodes);
  Id set_expanded(Id, std::int64_t blocks, std::int64_t header,
                  std::int64_t descendants_first, std::int64_t descendants_last,
                  bool expanded);
  bool expanded(Id, std::int64_t blocks, std::int64_t header);
  Counts counts(Id);
  Position select(Id, std::int64_t blocks, std::int64_t rank);
  std::optional<std::int64_t> locate(Id, std::int64_t blocks, Position);
  std::int64_t entries_before(Id, std::int64_t blocks, std::int64_t rank);

private:
  struct Node;
  sqlite3 *db_;
  std::function<void()> check_;
  Node read(Id);
  Id write(const Node &);
  Id build_range(std::int64_t, std::int64_t, bool);
  Id change_range(Id, std::int64_t, std::int64_t, std::int64_t, std::int64_t,
                  int);
  Id change_flag(Id, std::int64_t, std::int64_t, std::int64_t, bool);
  static void merge(Node &, const Node &, const Node &);
};
} // namespace ghidrasql
