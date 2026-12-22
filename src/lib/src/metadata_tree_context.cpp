// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#include "internal/metadata_tree.hpp"
#include "internal/projection_rank.hpp"
#include <chrono>
#include <xsql/interruption.hpp>

namespace ghidrasql {
namespace {
using namespace collection_detail;
struct Member {
  Int rank, depth, end;
  std::string bucket, parent;
};
Member member(Stmt &s, Int count, const std::string &root) {
  for (int c : {0, 3, 4})
    if (!s.value(c).is_number_integer())
      fail("collection_store", "metadata context integer record");
  Member m{s.integer(0), s.integer(3), s.integer(4), s.text(1), s.text(2)};
  if (m.rank < 0 || m.rank >= count || m.end < m.rank || m.end >= count ||
      m.depth < 1 || m.depth > 256 || m.bucket == root ||
      id(Json(m.bucket)) == m.parent ||
      (id(Json(m.parent)) == root) != (m.depth == 1))
    fail("collection_store", "metadata context member invariant");
  return m;
}
} // namespace

std::vector<std::vector<collection_detail::Json>>
metadata_tree_context_read(const std::shared_ptr<MetadataTreeResource> &view,
                           std::int64_t start, std::int64_t limit) {
  using namespace collection_detail;
  if (start < 0 || limit < 1 || limit > 256)
    fail("invalid_argument", "context window start>=0,limit1..256");
  if (!view || view->kind != "metadata_tree_view" || !view->query ||
      !view->index || view->query->index != view->index ||
      view->workspace != view->query->workspace ||
      view->partition != view->query->partition ||
      view->version != view->query->version ||
      view->root != view->query->root || view->count < 0 ||
      view->count > view->query->count || view->query->count >= 1000000 ||
      view->workspace != view->index->workspace ||
      view->partition != view->index->partition ||
      view->version != view->index->version || view->root != view->index->root)
    fail("collection_store", "metadata context resource invariant");
  const auto query = view->query;
  const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::seconds(30);
  Int work = 0;
  auto check = [&](Int steps) {
    // This callback belongs to the synchronous query thread. libxsql installs
    // the same checker for buffered/bound and streaming request execution.
    if (xsql::vtab_interrupted())
      fail("cancelled", "metadata context request interrupted");
    if (steps < 0 || steps > 10000000 - work ||
        std::chrono::steady_clock::now() >= deadline)
      fail("resource_exhausted", "metadata context work/deadline limit");
    work += steps;
    if (view->blocked || query->blocked)
      fail("recovery_required", "metadata tree cache outcome unavailable");
  };
  check(1);
  Db db(query->allocation.file, true, false);
  std::exception_ptr error;
  Progress meter(db.db, check, error);
  try {
    // One snapshot covers all points, including concurrent rank publication.
    // Existing roots are immutable and kept alive by the pinned view/query.
    Tx read(db.db, false);
    ProjectionRankTree tree(db.db, [&] { check(1); });
    if (tree.counts(view->rank_root).rows != view->count)
      fail("collection_store", "metadata context visible count invariant");
    constexpr auto fields = "eligible_rank,bucket,parent,depth,end_rank";
    Stmt rank(db.db, std::string("SELECT ") + fields +
                         " FROM members WHERE eligible_rank=?1"),
        parent(db.db, std::string("SELECT ") + fields +
                          " FROM members WHERE bucket=?1"),
        following(db.db, std::string("SELECT ") + fields +
                             " FROM members WHERE eligible_rank=?1");
    auto has_next = [&](const Member &m) {
      check(1);
      if (m.end + 1 == query->count)
        return false;
      following.integer(1, m.end + 1);
      if (!following.next())
        fail("collection_store", "metadata context next rank missing");
      auto next = member(following, query->count, view->root);
      following.reset();
      if (next.rank != m.end + 1 || next.depth > m.depth ||
          (next.parent == m.parent && next.depth != m.depth))
        fail("collection_store", "metadata context sibling invariant");
      return next.parent == m.parent;
    };
    std::vector<std::vector<Json>> rows;
    Int payload = 0;
    for (Int visible = start; visible < view->count && visible - start < limit;
         ++visible) {
      check(1);
      auto at = tree.select(view->rank_root, query->count, visible);
      rank.integer(1, at.block);
      if (at.offset || !rank.next())
        fail("collection_store", "metadata context rank missing");
      auto m = member(rank, query->count, view->root);
      rank.reset();
      if (m.rank != at.block)
        fail("collection_store", "metadata context rank invariant");
      const bool next = has_next(m);
      Json parent_visible = nullptr;
      std::vector<bool> flags;
      auto child = m;
      while (child.parent != view->root) {
        check(1);
        if (flags.size() >= 255)
          fail("collection_store", "metadata context ancestor depth");
        parent.text(1, child.parent);
        if (!parent.next())
          fail("collection_store", "metadata context parent missing");
        auto p = member(parent, query->count, view->root);
        parent.reset();
        if (p.bucket != child.parent || p.depth != child.depth - 1 ||
            p.rank >= child.rank || p.end < child.end ||
            !tree.expanded(view->rank_root, query->count, p.rank))
          fail("collection_store", "metadata context parent invariant");
        auto located = tree.locate(view->rank_root, query->count, {p.rank, 0});
        if (!located || *located >= visible)
          fail("collection_store", "metadata context visible parent missing");
        if (flags.empty())
          parent_visible = *located;
        flags.push_back(has_next(p));
        child = std::move(p);
      }
      if (flags.size() != static_cast<std::size_t>(m.depth - 1))
        fail("collection_store", "metadata context ancestor count invariant");
      std::reverse(flags.begin(), flags.end());
      std::vector<Json> row = {visible,         m.rank,
                               m.bucket,        parent_visible,
                               next ? 1 : 0,    Json(flags).dump(),
                               view->id,        query->id,
                               view->index->id, std::to_string(view->version)};
      for (const auto &cell : row)
        payload +=
            cell.is_string()
                ? static_cast<Int>(cell.get_ref<const std::string &>().size())
                : sizeof(Int);
      if (payload > 32 * 1024 * 1024)
        fail("resource_exhausted", "metadata context byte limit");
      rows.push_back(std::move(row));
    }
    check(1);
    return rows;
  } catch (...) {
    if (error)
      std::rethrow_exception(error);
    throw;
  }
}
} // namespace ghidrasql
