// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#include "internal/projection_data.hpp"
#include "internal/collection_metadata.hpp"
#include "internal/projection_rank.hpp"
#include "internal/function_entry_scope.hpp"
#include <array>
namespace ghidrasql {
using namespace collection_detail;
void build_projection_data(ProjectionData &p,
                           const std::filesystem::path &store,
                           const Json &request, Int max_bytes,
                           const std::function<void()> &check,
                           const std::function<void(Int)> &vm_check,
                           std::exception_ptr &error,
                           const std::function<void(Int, Int)> &progress) {
  Db file(p.allocation.file);
  auto *db = file.db;
  Progress budget(db, vm_check, error);
  exec(db,
       "PRAGMA journal_mode=OFF;PRAGMA synchronous=OFF;PRAGMA max_page_count=" +
           std::to_string(max_bytes / 4096));
  attach(db, store, "organization");
  attach(db, p.query->file, "q");
  entry_scope::attach_verified(db,p.query->index_file,p.query->index_metadata);
  Tx tx(db, false);
  Stmt ns(db, "SELECT version,root FROM organization.namespaces WHERE id=?1");
  ns.text(1, p.partition);
  if (!ns.next())
    fail("not_found", "partition");
  if (ns.integer(0) != p.version)
    fail("conflict", "namespace snapshot version");
  p.root = ns.text(1);
  exec(
      db,
      "CREATE TABLE groups(bucket TEXT PRIMARY KEY,parent TEXT NOT NULL,label "
      "TEXT NOT NULL,order_key TEXT NOT NULL,metadata TEXT NOT NULL,depth "
      "INTEGER,group_rank INTEGER UNIQUE,child_rank INTEGER,block "
      "INTEGER,desc_last INTEGER,direct_count INTEGER NOT NULL DEFAULT "
      "0,subtree_count INTEGER NOT NULL DEFAULT 0,eligible INTEGER NOT NULL "
      "DEFAULT 0,child_groups INTEGER NOT NULL DEFAULT 0,last_child TEXT) "
      "WITHOUT ROWID;"
      "CREATE TABLE entries(address_key TEXT PRIMARY KEY,query_rank INTEGER "
      "NOT NULL UNIQUE,bucket TEXT NOT NULL,member_rank INTEGER) WITHOUT ROWID;"
      "CREATE INDEX entry_members ON entries(bucket,member_rank);"
      "CREATE TABLE blocks(block_id INTEGER PRIMARY KEY,row_weight INTEGER NOT "
      "NULL,entry_weight INTEGER NOT NULL,closed_cover INTEGER NOT "
      "NULL,is_group INTEGER NOT NULL,bucket TEXT NOT NULL);"
      "CREATE TABLE captured_intents(address_key TEXT PRIMARY KEY,bucket TEXT "
      "NOT NULL) WITHOUT ROWID;CREATE INDEX group_depths ON "
      "groups(depth,bucket);CREATE INDEX group_pages ON "
      "groups(parent,eligible,child_rank);CREATE UNIQUE INDEX block_buckets ON "
      "blocks(bucket,is_group)");
  std::string primary =
      str(request["group_order"]["primary"]) == "label" ? "label" : "order_key";
  std::string direction =
      str(request["group_order"]["direction"]) == "desc" ? " DESC" : " ASC";
  exec(db, "CREATE INDEX group_children ON groups(parent," + primary +
               " COLLATE BINARY" + direction + ",bucket ASC)");
  Stmt gs(db, "SELECT id,group_key,order_key,metadata FROM "
              "organization.buckets WHERE partition_id=?1 AND state='live'"),
      gp(db, "INSERT INTO groups(bucket,parent,label,order_key,metadata) "
             "VALUES(?1,?2,?3,?4,?5)");
  gs.text(1, p.partition);
  while (gs.next()) {
    check();
    auto metadata = Json::parse(gs.text(3));
    auto label = collection_metadata_label(metadata, request["label"]["path"]);
    gp.text(1, gs.text(0));
    gp.text(2, gs.text(0) == p.root ? "" : gs.text(1));
    gp.text(3, label);
    gp.text(4, gs.text(2));
    gp.text(5, gs.text(3));
    gp.next();
    gp.reset();
    ++p.groups;
    progress(0, p.groups);
  }
  if (!p.groups)
    fail("collection_store", "missing root bucket");
  // Capture assignment once in the same read transaction as the metadata. A
  // whole-namespace unresolved intent refuses even otherwise valid Q subsets.
  Stmt intents(db, "SELECT address_key,bucket FROM organization.intents WHERE "
                   "partition_id=?1"),
      ip(db, "INSERT INTO captured_intents VALUES(?1,?2)"),
      exists(db, "SELECT 1 FROM facts.functions WHERE address_key=?1");
  intents.text(1, p.partition);
  while (intents.next()) {
    check();
    exists.text(1, intents.text(0));
    if (!exists.next())
      fail("resolution_required", "unresolved namespace intent");
    exists.reset();
    ip.text(1, intents.text(0));
    ip.text(2, intents.text(1));
    ip.next();
    ip.reset();
  }
  // Validate each hierarchy edge with bounded disk traversal. No F-sized client
  // map and no recursive SQL sorter with unmetered temporary files.
  Stmt all(db, "SELECT bucket,parent FROM groups"),
      parent(db, "SELECT parent FROM groups WHERE bucket=?1"),
      depth(db, "UPDATE groups SET depth=?2 WHERE bucket=?1");
  while (all.next()) {
    check();
    auto bucket = all.text(0), at = bucket;
    std::array<std::string, 257> path;
    Int n = 0;
    while (at != p.root) {
      check();
      if (n >= 256)
        fail("invalid_argument", "hierarchy cycle/depth exceeds256");
      for (Int k = 0; k < n; ++k)
        if (path[k] == at)
          fail("invalid_argument", "hierarchy cycle");
      path[n++] = at;
      parent.text(1, at);
      if (!parent.next())
        fail("invalid_argument", "hierarchy orphan");
      at = parent.text(0);
      parent.reset();
    }
    depth.text(1, bucket);
    depth.integer(2, n);
    depth.next();
    depth.reset();
  }
  Stmt qs(db, "SELECT rank,address_key FROM q.positions ORDER BY rank"),
      owner(db, "SELECT bucket FROM captured_intents WHERE address_key=?1"),
      entry(db, "INSERT INTO entries VALUES(?1,?2,?3,?4)"),
      direct(db, "UPDATE groups SET direct_count=direct_count+1 WHERE "
                 "bucket=?1 RETURNING direct_count");
  while (qs.next()) {
    check();
    auto key = qs.text(1);
    owner.text(1, key);
    auto bucket = owner.next() ? owner.text(0) : p.root;
    owner.reset();
    direct.text(1, bucket);
    if (!direct.next())
      fail("resolution_required", "intent bucket absent");
    auto member = direct.integer(0) - 1;
    direct.reset();
    entry.text(1, key);
    entry.integer(2, qs.integer(0));
    entry.text(3, bucket);
    entry.integer(4, member);
    entry.next();
    entry.reset();
    ++p.entries;
    progress(p.entries, p.groups - 1);
  }
  if (p.entries != p.query->count)
    fail("collection_store", "query count changed");
  exec(db, "UPDATE groups SET subtree_count=direct_count");
  // Postorder aggregation by depth is bounded by the declared depth cap. Disk
  // indexes serve every parent/child lookup; leaves are never rescanned per
  // group.
  Stmt atdepth(db,
               "SELECT bucket,parent,subtree_count FROM groups WHERE depth=?1"),
      add(db,
          "UPDATE groups SET subtree_count=subtree_count+?2 WHERE bucket=?1");
  for (Int d = 256; d > 0; --d) {
    atdepth.integer(1, d);
    while (atdepth.next()) {
      check();
      add.text(1, atdepth.text(1));
      add.integer(2, atdepth.integer(2));
      add.next();
      add.reset();
    }
    atdepth.reset();
  }
  exec(db, std::string("UPDATE groups SET eligible=") +
               (boolean(request["include_empty_groups"]) ? "1"
                                                         : "subtree_count>0"));
  Stmt childcount(db,
                  "SELECT bucket FROM groups WHERE eligible=1 AND bucket<>?1"),
      inc(db, "UPDATE groups SET child_groups=child_groups+1 WHERE "
              "bucket=(SELECT parent FROM groups WHERE bucket=?1)");
  childcount.text(1, p.root);
  while (childcount.next()) {
    check();
    inc.text(1, childcount.text(0));
    inc.next();
    inc.reset();
    ++p.eligible_groups;
  }
  // Iterative preorder uses only the bounded ancestor stack. Ordered child
  // keyset iteration avoids OFFSET, per-folder scans and an in-memory F map.
  struct Frame {
    std::string bucket, after_label, after_bucket;
    bool begun = false;
    Int child_rank = 0;
  };
  std::array<Frame, 257> stack;
  stack[0].bucket = p.root;
  int level = 0;
  Int group_rank = 0;
  const auto comparator = direction == " DESC" ? "<" : ">";
  Stmt first(db, "SELECT bucket," + primary +
                     ",eligible,depth FROM groups WHERE parent=?1 ORDER BY " +
                     primary + " COLLATE BINARY" + direction +
                     ",bucket ASC LIMIT 1"),
      next_same(db, "SELECT bucket," + primary +
                        ",eligible,depth FROM groups WHERE parent=?1 AND " +
                        primary +
                        "=?2 AND bucket>?3 ORDER BY bucket ASC LIMIT 1"),
      next_primary(db, "SELECT bucket," + primary +
                           ",eligible,depth FROM groups WHERE parent=?1 AND " +
                           primary + " " + comparator + " ?2 ORDER BY " +
                           primary + " COLLATE BINARY" + direction +
                           ",bucket ASC LIMIT 1"),
      block(db, "INSERT INTO blocks VALUES(?1,?2,?3,?4,?5,?6)"),
      mark(db, "UPDATE groups SET group_rank=?2,child_rank=?3,block=?4 WHERE "
               "bucket=?1"),
      finish(db, "UPDATE groups SET desc_last=?2 WHERE bucket=?1"),
      leaf(db,
           "SELECT direct_count,depth,eligible FROM groups WHERE bucket=?1"),
      lastchild(db, "UPDATE groups SET last_child=?2 WHERE bucket=?1");
  auto putblock = [&](const std::string &bucket, Int rows, bool group,
                      Int cover) {
    block.integer(1, p.blocks++);
    block.integer(2, rows);
    block.integer(3, group ? 0 : rows);
    block.integer(4, cover);
    block.integer(5, group);
    block.text(6, bucket);
    block.next();
    block.reset();
  };
  while (level >= 0) {
    check();
    auto &frame = stack[level];
    Stmt *scan = &first;
    bool found = false;
    if (frame.begun) {
      next_same.text(1, frame.bucket);
      next_same.text(2, frame.after_label);
      next_same.text(3, frame.after_bucket);
      found = next_same.next();
      scan = &next_same;
      if (!found) {
        next_same.reset();
        next_primary.text(1, frame.bucket);
        next_primary.text(2, frame.after_label);
        found = next_primary.next();
        scan = &next_primary;
      }
    } else {
      first.text(1, frame.bucket);
      found = first.next();
    }
    if (found) {
      auto bucket = scan->text(0);
      frame.after_label = scan->text(1);
      frame.after_bucket = bucket;
      frame.begun = true;
      auto eligible = scan->integer(2);
      auto d = scan->integer(3);
      scan->reset();
      mark.text(1, bucket);
      mark.integer(2, group_rank++);
      if (eligible)
        mark.integer(3, frame.child_rank++);
      else
        sqlite3_bind_null(mark.s, 3);
      mark.integer(4, p.blocks);
      mark.next();
      mark.reset();
      if (eligible) {
        lastchild.text(1, frame.bucket);
        lastchild.text(2, bucket);
        lastchild.next();
        lastchild.reset();
      }
      putblock(bucket, eligible, true, d - 1);
      ++level;
      if (level > 256)
        fail("invalid_argument", "hierarchy depth");
      stack[level] = Frame{};
      stack[level].bucket = bucket;
    } else {
      scan->reset();
      leaf.text(1, frame.bucket);
      if (!leaf.next())
        fail("collection_store", "group lost");
      auto rows = leaf.integer(0), d = leaf.integer(1);
      leaf.reset();
      if (rows)
        putblock(frame.bucket, rows, false, d);
      finish.text(1, frame.bucket);
      finish.integer(2, p.blocks - 1);
      finish.next();
      finish.reset();
      --level;
    }
  }
  p.groups -= 1;
  ProjectionRankTree tree(db, check);
  tree.create_schema();
  p.open_root = tree.build(p.blocks, false);
  p.closed_root = tree.build(p.blocks, true);
  tx.commit();
  exec(db, "PRAGMA journal_mode=DELETE;PRAGMA synchronous=FULL");
}
} // namespace ghidrasql
