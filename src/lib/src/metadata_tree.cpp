// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#include "internal/metadata_tree.hpp"
#include "internal/collection_hash.hpp"
#include "internal/projection_rank.hpp"
#include <memory>

namespace ghidrasql {
namespace {
using namespace collection_detail;
using Resource = MetadataTreeResource;
std::shared_ptr<Resource> index_of(const std::shared_ptr<Resource> &r) {
  return r->kind == "metadata_tree_index" ? r : r->index;
}
std::shared_ptr<Resource> query_of(const std::shared_ptr<Resource> &r) {
  return r->kind == "metadata_tree_query" ? r : r->query;
}
void available(const std::shared_ptr<Resource> &r) {
  if (r->blocked || (r->query && r->query->blocked))
    fail("recovery_required", "metadata tree cache outcome unavailable");
}
std::string namespace_root(sqlite3 *db, const std::string &p, Int v) {
  Stmt s(db, "SELECT version,root FROM namespaces WHERE id=?1");
  s.text(1, p);
  if (!s.next())
    fail("not_found", "partition");
  if (s.integer(0) != v)
    fail("conflict", "namespace version changed");
  return s.text(1);
}
void order_key(const std::string &s) {
  constexpr std::string_view alphabet =
      "-.0123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz";
  if (s.empty() || s.size() > 128 ||
      s.find_first_not_of(alphabet) != std::string::npos)
    fail("invalid_argument", "metadata tree order key");
}
void capture(MetadataTreeWork &w, Db &db) {
  auto r = w.output;
  exec(db.db, "CREATE TABLE nodes(id TEXT PRIMARY KEY,parent TEXT NOT NULL,"
              "order_key TEXT NOT NULL,metadata TEXT NOT NULL,label TEXT,depth "
              "INTEGER);"
              "CREATE INDEX node_parents ON nodes(parent,id);"
              "CREATE TABLE frontier(seq INTEGER PRIMARY KEY,id TEXT NOT "
              "NULL,depth INTEGER NOT NULL)");
  {
    Db org(w.store, true);
    std::exception_ptr error;
    Progress meter(org.db, w.check, error);
    try {
      Tx read(org.db, false);
      r->root = namespace_root(org.db, w.partition, w.version);
      Stmt scan(
          org.db,
          "SELECT id,group_key,order_key,metadata FROM buckets "
          "WHERE partition_id=?1 AND state='live' ORDER BY id COLLATE BINARY");
      scan.text(1, w.partition);
      Stmt put(db.db, "INSERT INTO nodes VALUES(?1,?2,?3,?4,NULL,NULL)");
      while (scan.next()) {
        w.check(1);
        if (++r->count > 1000000)
          fail("resource_exhausted", "row_limit");
        for (int c = 0; c < 4; ++c)
          put.text(c + 1, scan.text(c));
        put.next();
        put.reset();
        w.scanned();
      }
    } catch (...) {
      if (error)
        std::rethrow_exception(error);
      throw;
    }
  }
  // The organization read transaction is closed before any hierarchy work.
  Stmt scan(db.db,
            "SELECT id,parent,order_key,metadata FROM nodes ORDER BY id"),
      label(db.db, "UPDATE nodes SET label=?2 WHERE id=?1");
  bool root_seen = false;
  while (scan.next()) {
    w.check(1);
    auto bucket = id(Json(scan.text(0)));
    id(Json(scan.text(1)));
    order_key(scan.text(2));
    auto raw = scan.text(3);
    if (raw.size() > 4096)
      fail("invalid_argument", "metadata size");
    auto metadata = parse(raw);
    if (!metadata.is_object())
      fail("invalid_argument", "metadata object");
    if (bucket == r->root) {
      root_seen = true;
      continue;
    }
    if (!metadata.contains("name") || !metadata["name"].is_string())
      fail("invalid_argument", "metadata tree text label required");
    auto text = str(metadata["name"]);
    label.text(1, bucket);
    label.text(2, text);
    label.next();
    label.reset();
  }
  if (!root_seen)
    fail("invalid_argument", "metadata tree root missing");
  Stmt root(db.db, "UPDATE nodes SET depth=0 WHERE id=?1");
  root.text(1, r->root);
  root.next();
  Stmt push(db.db, "INSERT INTO frontier VALUES(?1,?2,?3)"),
      next(db.db, "SELECT seq,id,depth FROM frontier WHERE seq>?1 ORDER BY seq "
                  "LIMIT 1"),
      children(db.db,
               "SELECT id FROM nodes WHERE parent=?1 AND id<>?2 ORDER BY id"),
      depth(db.db, "UPDATE nodes SET depth=?2 WHERE id=?1 AND depth IS NULL");
  Int serial = 0, visited = 0, cursor = 0;
  auto enqueue = [&](const std::string &b, Int d) {
    push.integer(1, ++serial);
    push.text(2, b);
    push.integer(3, d);
    push.next();
    push.reset();
  };
  enqueue(r->root, 0);
  for (;;) {
    next.integer(1, cursor);
    if (!next.next())
      break;
    cursor = next.integer(0);
    auto parent = next.text(1);
    auto d = next.integer(2);
    next.reset();
    ++visited;
    children.text(1, parent);
    children.text(2, r->root);
    while (children.next()) {
      w.check(1);
      if (d >= 256)
        fail("invalid_argument", "hierarchy_depth");
      auto b = children.text(0);
      depth.text(1, b);
      depth.integer(2, d + 1);
      depth.next();
      depth.reset();
      if (sqlite3_changes(db.db) != 1)
        fail("invalid_argument", "hierarchy_cycle");
      enqueue(b, d + 1);
    }
    children.reset();
  }
  if (visited != r->count)
    fail("invalid_argument", "hierarchy_parent_or_cycle");
  --r->count;
  Hash h;
  h.domain("metadata_tree_index.v1");
  h.lp(w.workspace);
  h.lp(w.partition);
  h.lp(std::to_string(w.version));
  h.lp(r->root);
  h.lp(r->definition);
  h.u64(r->count);
  Stmt records(db.db, "SELECT id,parent,order_key,metadata FROM nodes ORDER BY "
                      "id COLLATE BINARY");
  while (records.next()) {
    w.check(1);
    for (int c = 0; c < 4; ++c)
      h.lp(records.text(c));
  }
  r->hash = h.hex();
  exec(db.db, "DROP TABLE frontier");
}
void prepare_query(MetadataTreeWork &w, Db &db) {
  auto r = w.output;
  auto input = w.input;
  available(input);
  r->index = input;
  r->root = input->root;
  auto &definition = w.request["definition"];
  auto &order = definition["order"];
  auto primary = str(order["primary"]) == "label" ? "label" : "order_key";
  auto direction = str(order["direction"]) == "asc" ? "ASC" : "DESC";
  exec(db.db,
       "CREATE TABLE members(bucket TEXT PRIMARY KEY,parent TEXT NOT NULL,"
       "label TEXT NOT NULL,order_key TEXT NOT NULL,metadata TEXT NOT NULL,"
       "depth INTEGER NOT NULL,matched INTEGER NOT NULL,eligible_rank INTEGER "
       "UNIQUE,"
       "end_rank INTEGER,child_count INTEGER NOT NULL DEFAULT 0);"
       "CREATE TABLE blocks(block_id INTEGER PRIMARY KEY,row_weight INTEGER "
       "NOT NULL,"
       "entry_weight INTEGER NOT NULL,closed_cover INTEGER NOT NULL,is_group "
       "INTEGER NOT NULL);"
       "CREATE TABLE outcomes(job TEXT PRIMARY KEY,result TEXT NOT NULL UNIQUE,"
       "root INTEGER NOT NULL,count INTEGER NOT NULL)");
  // Match the exact mixed-direction order, including ascending UUID ties.
  // Reversing an all-ascending index would require an F-sized tie sort.
  exec(db.db, "CREATE INDEX member_siblings ON members(parent," +
                  std::string(primary) + " COLLATE BINARY " + direction +
                  ",bucket COLLATE BINARY ASC)");
  Db index(input->allocation.file, true, false);
  std::exception_ptr source_error;
  Progress source_meter(index.db, w.check, source_error);
  auto &match = definition["match"];
  auto text = str(match["text"]);
  bool prefix = str(match["mode"]) == "prefix";
  Stmt scan(index.db, "SELECT id,label FROM nodes WHERE depth>0 ORDER BY id"),
      point(index.db, "SELECT id,parent,label,order_key,metadata,depth FROM "
                      "nodes WHERE id=?1"),
      seen(db.db, "SELECT 1 FROM members WHERE bucket=?1"),
      insert(db.db,
             "INSERT INTO members VALUES(?1,?2,?3,?4,?5,?6,0,NULL,NULL,0)"),
      mark(db.db, "UPDATE members SET matched=1 WHERE bucket=?1");
  try {
    while (scan.next()) {
      w.check(1);
      w.scanned();
      auto value = scan.text(1);
      bool matched = prefix ? value.starts_with(text)
                            : value.find(text) != std::string::npos;
      if (!matched)
        continue;
      ++r->matched;
      auto b = scan.text(0);
      for (int depth = 0; b != r->root; ++depth) {
        w.check(1);
        if (depth >= 256)
          fail("collection_store", "captured hierarchy depth");
        seen.text(1, b);
        bool exists = seen.next();
        seen.reset();
        if (exists)
          break;
        point.text(1, b);
        if (!point.next())
          fail("collection_store", "captured ancestor missing");
        for (int c = 0; c < 6; ++c)
          insert.value(c + 1, point.value(c));
        b = point.text(1);
        point.reset();
        insert.next();
        insert.reset();
        ++r->count;
      }
      mark.text(1, scan.text(0));
      mark.next();
      mark.reset();
    }
  } catch (...) {
    if (source_error)
      std::rethrow_exception(source_error);
    throw;
  }
  std::string child_sql =
      "SELECT bucket FROM members WHERE parent=?1 ORDER BY " +
      std::string(primary) + " COLLATE BINARY " + direction +
      ",bucket COLLATE BINARY ASC";
  struct Frame {
    std::string bucket;
    Int rank;
    std::unique_ptr<Stmt> children;
  };
  std::vector<Frame> stack;
  auto descend = [&](std::string b, Int rank) {
    auto children = std::make_unique<Stmt>(db.db, child_sql);
    children->text(1, b);
    stack.push_back({std::move(b), rank, std::move(children)});
  };
  Stmt assign(
      db.db, "UPDATE members SET eligible_rank=?2,child_count=(SELECT count(*) "
             "FROM members c WHERE c.parent=members.bucket) WHERE bucket=?1"),
      close(db.db, "UPDATE members SET end_rank=?2 WHERE bucket=?1"),
      block(db.db, "INSERT INTO blocks SELECT eligible_rank,1,0,depth-1,1 FROM "
                   "members WHERE bucket=?1");
  Int rank = 0;
  descend(r->root, -1);
  while (!stack.empty()) {
    w.check(1);
    auto &frame = stack.back();
    if (!frame.children->next()) {
      if (frame.rank >= 0) {
        close.text(1, frame.bucket);
        close.integer(2, rank - 1);
        close.next();
        close.reset();
      }
      stack.pop_back();
      continue;
    }
    auto b = frame.children->text(0);
    assign.text(1, b);
    assign.integer(2, rank);
    assign.next();
    assign.reset();
    block.text(1, b);
    block.next();
    block.reset();
    descend(std::move(b), rank++);
    if (stack.size() > 257)
      fail("collection_store", "captured hierarchy depth");
  }
  if (rank != r->count)
    fail("collection_store", "eligible hierarchy incomplete");
  Hash h;
  h.domain("metadata_tree_query.v1");
  h.lp(input->hash);
  h.lp(r->definition);
  h.u64(r->matched);
  h.u64(r->count);
  Stmt records(db.db, "SELECT eligible_rank,bucket,parent,depth,matched FROM "
                      "members ORDER BY eligible_rank");
  while (records.next()) {
    w.check(1);
    h.u64(records.integer(0));
    h.lp(records.text(1));
    h.lp(records.text(2));
    h.u64(records.integer(3));
    h.add(std::string(1, records.integer(4) ? '\1' : '\0'));
  }
  r->hash = h.hex();
  ProjectionRankTree tree(db.db, [&] { w.check(1); });
  tree.create_schema();
  r->open_root = tree.build(r->count, false);
  r->closed_root = tree.build(r->count, true);
}
void prepare_view(MetadataTreeWork &w) {
  auto r = w.output;
  auto query = query_of(w.input);
  available(query);
  if (w.seed)
    available(w.seed);
  r->query = query;
  r->index = query->index;
  r->root = query->root;
  if (w.input->kind == "metadata_tree_view")
    r->input_view = w.input->id;
  Db db(query->allocation.file, false, false);
  w.configure(db, true);
  std::exception_ptr error;
  Progress meter(db.db, w.check, error);
  Tx tx(db.db);
  try {
    ProjectionRankTree tree(db.db, [&] { w.check(1); });
    auto &s = w.request;
    bool create = str(s["op"]) == "create_view";
    auto root = !create && s["default_expanded"].is_null() ? w.input->rank_root
                : boolean(s["default_expanded"])           ? query->open_root
                                                           : query->closed_root;
    tree.retain(root);
    auto change = [&](const std::string &b, bool expanded) {
      Stmt point(db.db,
                 "SELECT eligible_rank,end_rank FROM members WHERE bucket=?1");
      point.text(1, b);
      if (b == r->root || !point.next())
        fail("invalid_argument", "expansion target ineligible");
      auto at = point.integer(0), end = point.integer(1);
      auto changed =
          tree.set_expanded(root, query->count, at, at + 1, end, expanded);
      tree.release(root);
      root = changed;
    };
    if (create && w.seed) {
      auto seed_query = w.seed->query;
      Db seed(seed_query->allocation.file, true, false);
      ProjectionRankTree seed_tree(seed.db, [&] { w.check(1); });
      Stmt ids(db.db, "SELECT bucket FROM members ORDER BY eligible_rank"),
          previous(seed.db,
                   "SELECT eligible_rank FROM members WHERE bucket=?1");
      while (ids.next()) {
        w.check(1);
        auto b = ids.text(0);
        previous.text(1, b);
        if (previous.next())
          change(b, seed_tree.expanded(w.seed->rank_root, seed_query->count,
                                       previous.integer(0)));
        previous.reset();
      }
    }
    if (!create)
      for (auto &c : s["changes"])
        change(str(c["bucket_id"]), boolean(c["expanded"]));
    r->rank_root = root;
    r->count = tree.counts(root).rows;
    Stmt marker(db.db, "INSERT INTO outcomes VALUES(?1,?2,?3,?4)");
    marker.text(1, w.job);
    marker.text(2, r->id);
    marker.integer(3, root);
    marker.integer(4, r->count);
    marker.next();
    w.check(1);
    meter.clear();
    // The original marker and new root share the same real rollback journal.
    r->uncertain = true;
    query->blocked = true;
    try {
      tx.commit();
      r->committed = true;
      r->uncertain = false;
      query->blocked = false;
    } catch (...) {
      auto original = std::current_exception();
      // Release this connection before supported journal recovery below.
      std::rethrow_exception(original);
    }
  } catch (...) {
    if (!r->uncertain && error)
      std::rethrow_exception(error);
    throw;
  }
}
} // namespace

std::string metadata_tree_validate(const Json &s) {
  if (!s.is_object() || !s.contains("version") || !s.contains("op") ||
      str(s["version"]) != "metadata_tree_request.v1")
    fail("not_supported", "metadata tree request version");
  auto op = str(s["op"]);
  if (op == "prepare_index") {
    shape(s, {"version", "op", "definition"});
    auto expected = parse(
        R"({"version":"metadata_tree_index.v1","profile":"live_nonroot.v1","hierarchy":{"version":"group_parent_bucket.v1","max_depth":"256"},"labels":{"version":"metadata_text_path.v1","path":["name"],"missing":"error","collation":"binary"}})");
    if (s["definition"] != expected)
      fail("not_supported", "metadata tree index definition");
    return "metadata_tree_index";
  }
  if (op == "prepare_query") {
    shape(s, {"version", "op", "index_id", "definition"});
    id(s["index_id"]);
    auto &d = s["definition"];
    shape(d, {"version", "match", "closure", "order"});
    auto &m = d["match"];
    shape(m, {"version", "text", "mode", "collation"});
    auto &o = d["order"];
    shape(o, {"version", "primary", "direction", "tie", "collation"});
    auto text = str(m["text"]);
    if (text.size() > 4096 || text.find('\0') != std::string::npos)
      fail("invalid_argument", "match text");
    if (str(d["version"]) != "metadata_bucket_query.v1" ||
        str(d["closure"]) != "matches_and_ancestors" ||
        str(m["version"]) != "label_literal.v1" ||
        str(m["collation"]) != "binary" ||
        (str(m["mode"]) != "contains" && str(m["mode"]) != "prefix") ||
        str(o["version"]) != "metadata_group_order.v1" ||
        str(o["tie"]) != "bucket_id_asc" || str(o["collation"]) != "binary" ||
        (str(o["primary"]) != "label" && str(o["primary"]) != "order_key") ||
        (str(o["direction"]) != "asc" && str(o["direction"]) != "desc"))
      fail("not_supported", "metadata query profile");
    return "metadata_tree_query";
  }
  if (op == "create_view") {
    shape(s, {"version", "op", "query_id", "seed_view_id", "seed_policy",
              "default_expanded"});
    id(s["query_id"]);
    if (!s["seed_view_id"].is_null())
      id(s["seed_view_id"]);
    boolean(s["default_expanded"]);
    if (str(s["seed_policy"]) != "uuid_intersection.v1")
      fail("not_supported", "seed profile");
    return "metadata_tree_view";
  }
  if (op == "expand_view") {
    shape(s, {"version", "op", "view_id", "default_expanded", "changes"});
    id(s["view_id"]);
    if (!s["default_expanded"].is_null())
      boolean(s["default_expanded"]);
    if (!s["changes"].is_array() || s["changes"].size() > 4096)
      fail("invalid_argument", "expansion changes limit");
    std::set<std::string> ids;
    for (auto &c : s["changes"]) {
      shape(c, {"bucket_id", "expanded"});
      boolean(c["expanded"]);
      if (!ids.insert(id(c["bucket_id"])).second)
        fail("invalid_argument", "duplicate expansion target");
    }
    return "metadata_tree_view";
  }
  if (op == "release") {
    shape(s, {"version", "op", "resource_kind", "resource_id"});
    id(s["resource_id"]);
    auto k = str(s["resource_kind"]);
    if (k != "metadata_tree_index" && k != "metadata_tree_query" &&
        k != "metadata_tree_view")
      fail("not_supported", "metadata tree resource kind");
    return {};
  }
  fail("not_supported", "metadata tree op");
}
MetadataTreeRecovery metadata_tree_recover(MetadataTreeWork &w) {
  auto r = w.output;
  auto query = r->query;
  if (!r->uncertain || !query)
    return MetadataTreeRecovery::unavailable;
  try {
    Db db(query->allocation.file, false, false);
    Tx recovery(db.db);
    Stmt marker(db.db, "SELECT result,root,count FROM outcomes WHERE job=?1");
    marker.text(1, w.job);
    bool committed = marker.next();
    if (committed) {
      if (marker.text(0) != r->id)
        return MetadataTreeRecovery::unavailable;
      r->rank_root = marker.integer(1);
      r->count = marker.integer(2);
      if (r->count < 0 || r->count > query->count || r->rank_root < 0)
        return MetadataTreeRecovery::unavailable;
      ProjectionRankTree tree(db.db, [] {});
      if (tree.counts(r->rank_root).rows != r->count)
        return MetadataTreeRecovery::unavailable;
    }
    marker.reset();
    recovery.commit();
    r->committed = committed;
    r->uncertain = false;
    query->blocked = false;
    return committed ? MetadataTreeRecovery::committed
                     : MetadataTreeRecovery::rolled_back;
  } catch (...) {
    return MetadataTreeRecovery::unavailable;
  }
}
void metadata_tree_prepare(MetadataTreeWork &w) {
  auto r = w.output;
  r->workspace = w.workspace;
  r->partition = w.partition;
  r->version = w.version;
  r->definition = w.request.contains("definition")
                      ? w.request["definition"].dump()
                      : w.request.dump();
  if (r->kind == "metadata_tree_view") {
    try {
      prepare_view(w);
    } catch (...) {
      auto original = std::current_exception();
      if (r->uncertain) {
        auto outcome = metadata_tree_recover(w);
        if (outcome == MetadataTreeRecovery::committed)
          return;
        if (outcome == MetadataTreeRecovery::unavailable)
          fail("publication_unknown", "metadata tree cache recovery required");
      }
      std::rethrow_exception(original);
    }
    return;
  }
  Db db(r->allocation.file);
  w.configure(db, false);
  std::exception_ptr error;
  Progress meter(db.db, w.check, error);
  try {
    Tx tx(db.db);
    if (r->kind == "metadata_tree_index")
      capture(w, db);
    else
      prepare_query(w, db);
    w.check(1);
    tx.commit();
  } catch (...) {
    if (error)
      std::rethrow_exception(error);
    throw;
  }
  if (r->kind == "metadata_tree_index") {
    Db org(w.store, true);
    namespace_root(org.db, w.partition, w.version);
  }
}

std::vector<std::vector<Json>>
metadata_tree_read(int relation, const std::shared_ptr<Resource> &r,
                   const std::string &bucket, Int start, Int limit,
                   const Json &current, Int expires) {
  available(r);
  auto index = index_of(r);
  auto v = std::to_string(r->version);
  if (relation == 7)
    return {{r->id, r->workspace, r->partition, v, r->root, r->definition,
             r->hash, "ready", "exact", r->count, current, nullptr, expires}};
  if (relation == 8)
    return {{r->id, index->id, r->partition, v, r->definition, r->hash, "ready",
             "exact", r->matched, r->count, current, nullptr, expires}};
  if (relation == 9)
    return {{r->id, index->id, r->query->id, r->partition, v,
             r->input_view.empty() ? Json(nullptr) : Json(r->input_view),
             r->definition, "ready", "exact", r->count, r->query->count,
             current, nullptr, expires}};
  if (relation == 11) {
    Db db(index->allocation.file, true, false);
    Stmt point(db.db, "SELECT id,parent,label,order_key,metadata,depth FROM "
                      "nodes WHERE id=?1");
    point.text(1, bucket);
    if (!point.next())
      return {};
    bool root = bucket == index->root;
    return {{bucket, root ? Json(nullptr) : point.value(1), root ? 1 : 0,
             root ? Json(nullptr) : point.value(2), point.value(3),
             point.value(4), point.value(5), index->id, v}};
  }
  auto query = r->query;
  available(query);
  Db db(query->allocation.file, true, false);
  ProjectionRankTree tree(db.db, [] {});
  if (relation == 10) {
    if (limit < 1 || limit > 4096)
      fail("invalid_argument", "window limit1..4096");
    std::vector<std::vector<Json>> rows;
    Int payload = 0;
    Stmt point(db.db, "SELECT "
                      "eligible_rank,bucket,parent,label,order_key,metadata,"
                      "depth,child_count "
                      "FROM members WHERE eligible_rank=?1");
    for (Int rank = start; rank < r->count && rank - start < limit; ++rank) {
      auto at = tree.select(r->rank_root, query->count, rank);
      point.integer(1, at.block);
      if (!point.next() || at.offset)
        fail("collection_store", "metadata tree rank record");
      std::vector<Json> row = {
          rank,
          point.value(0),
          point.value(1),
          point.value(2),
          point.value(3),
          point.value(4),
          point.value(5),
          point.value(6),
          tree.expanded(r->rank_root, query->count, at.block) ? 1 : 0,
          point.value(7),
          r->id,
          query->id,
          index->id,
          v};
      point.reset();
      for (auto &cell : row)
        payload +=
            cell.is_string()
                ? static_cast<Int>(cell.get_ref<const std::string &>().size())
                : sizeof(Int);
      if (payload > 32 * 1024 * 1024)
        fail("resource_exhausted", "byte_limit");
      rows.push_back(std::move(row));
    }
    return rows;
  }
  Db records(index->allocation.file, true, false);
  Stmt node(records.db, "SELECT parent FROM nodes WHERE id=?1");
  node.text(1, bucket);
  bool exists = node.next();
  auto parent = exists ? node.text(0) : std::string{};
  node.reset();
  std::vector<std::string> ancestors;
  auto cursor = parent;
  if (exists && bucket != r->root) {
    while (cursor != r->root) {
      if (ancestors.size() >= 256)
        fail("collection_store", "captured ancestor depth");
      ancestors.push_back(cursor);
      node.text(1, cursor);
      if (!node.next())
        fail("collection_store", "captured ancestor missing");
      cursor = node.text(0);
      node.reset();
    }
    std::reverse(ancestors.begin(), ancestors.end());
  }
  std::string state;
  Json visible = nullptr, eligible = nullptr, hidden = nullptr;
  if (!exists)
    state = "absent";
  else if (bucket == r->root)
    state = "implicit_root";
  else {
    Stmt member(db.db, "SELECT eligible_rank FROM members WHERE bucket=?1");
    member.text(1, bucket);
    if (!member.next())
      state = "outside_query";
    else {
      auto rank = member.integer(0);
      member.reset();
      eligible = rank;
      auto located = tree.locate(r->rank_root, query->count, {rank, 0});
      if (located) {
        state = "visible";
        visible = *located;
      } else {
        state = "hidden";
        for (auto &ancestor : ancestors) {
          member.text(1, ancestor);
          if (!member.next())
            fail("collection_store", "eligible ancestor missing");
          auto at = member.integer(0);
          member.reset();
          if (!tree.expanded(r->rank_root, query->count, at)) {
            hidden = ancestor;
            break;
          }
        }
        if (hidden.is_null())
          fail("collection_store", "hidden ancestor missing");
      }
    }
  }
  return {{bucket, state, visible, eligible,
           exists && bucket != r->root ? Json(parent) : Json(nullptr),
           Json(ancestors).dump(), hidden, r->id, query->id, index->id, v}};
}
} // namespace ghidrasql
