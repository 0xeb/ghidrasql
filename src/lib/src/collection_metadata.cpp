// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#include "internal/collection_metadata.hpp"
#include "internal/collection_sqlite.hpp"
namespace ghidrasql {
using namespace collection_detail;
void collection_metadata_schema(sqlite3 *db) {
  exec(db, "CREATE TABLE IF NOT EXISTS metadata_indexes(index_id TEXT PRIMARY "
           "KEY,partition_id TEXT NOT NULL,profile TEXT NOT NULL,state TEXT "
           "NOT NULL,version INTEGER NOT NULL);"
           "CREATE INDEX IF NOT EXISTS metadata_index_partitions ON "
           "metadata_indexes(partition_id,state,index_id);"
           "CREATE TABLE IF NOT EXISTS metadata_labels(index_id TEXT NOT "
           "NULL,bucket_id TEXT NOT NULL,group_key TEXT NOT NULL,label TEXT "
           "NOT NULL,PRIMARY KEY(index_id,bucket_id)) WITHOUT ROWID;"
           "CREATE INDEX IF NOT EXISTS metadata_label_lookup ON "
           "metadata_labels(index_id,group_key,label,bucket_id)");
}
void collection_metadata_profile(const Json &profile) {
  shape(profile, {"version", "path", "missing", "collation"});
  if (str(profile["version"]) != "metadata_text_index.v1" ||
      str(profile["missing"]) != "error" ||
      str(profile["collation"]) != "binary")
    fail("not_supported", "metadata text profile");
  auto &path = profile["path"];
  if (!path.is_array() || path.empty() || path.size() > 8)
    fail("invalid_argument", "metadata path length1..8");
  for (auto &v : path) {
    auto s = str(v);
    if (s.empty() || s.size() > 128 || s.find('\0') != std::string::npos)
      fail("invalid_argument", "metadata path component");
  }
}
std::string collection_metadata_label(const Json &metadata, const Json &path) {
  const Json *v = &metadata;
  for (auto &part : path) {
    auto s = str(part);
    if (!v->is_object() || !v->contains(s))
      fail("invalid_argument", "metadata text path missing");
    v = &v->at(s);
  }
  auto label = str(*v);
  if (label.size() > 4096 || label.find('\0') != std::string::npos)
    fail("invalid_argument", "metadata label byte limit/NUL");
  return label;
}
void collection_metadata_prepare(sqlite3 *db, const std::string &index,
                                 const std::string &partition, Int version,
                                 const Json &profile,
                                 const std::function<void()> &check) {
  collection_metadata_profile(profile);
  Stmt count(db, "SELECT count(*) FROM metadata_indexes WHERE partition_id=?1 "
                 "AND state='ready'");
  count.text(1, partition);
  count.next();
  if (count.integer(0) >= 8)
    fail("resource_exhausted", "metadata index quota8");
  Stmt exists(db, "SELECT 1 FROM metadata_indexes WHERE index_id=?1");
  exists.text(1, index);
  if (exists.next())
    fail("conflict", "metadata index ID already used");
  Stmt put(db, "INSERT INTO metadata_indexes VALUES(?1,?2,?3,'ready',?4)");
  put.text(1, index);
  put.text(2, partition);
  put.text(3, profile.dump());
  put.integer(4, version);
  put.next();
  Stmt scan(db, "SELECT id,group_key,metadata FROM buckets WHERE "
                "partition_id=?1 AND state='live'"),
      insert(db, "INSERT INTO metadata_labels VALUES(?1,?2,?3,?4)");
  scan.text(1, partition);
  while (scan.next()) {
    check();
    insert.text(1, index);
    insert.text(2, scan.text(0));
    insert.text(3, scan.text(1));
    insert.text(4, collection_metadata_label(Json::parse(scan.text(2)),
                                             profile["path"]));
    insert.next();
    insert.reset();
  }
}
void collection_metadata_drop(sqlite3 *db, const std::string &index,
                              const std::string &partition, Int version) {
  Stmt s(db, "UPDATE metadata_indexes SET state='dropped',version=?3 WHERE "
             "index_id=?1 AND partition_id=?2 AND state='ready'");
  s.text(1, index);
  s.text(2, partition);
  s.integer(3, version);
  s.next();
  if (sqlite3_changes(db) != 1)
    fail("not_found", "live metadata index");
  Stmt erase(db, "DELETE FROM metadata_labels WHERE index_id=?1");
  erase.text(1, index);
  erase.next();
}
void collection_metadata_maintain(sqlite3 *db, const std::string &partition,
                                  Int version, const Json &patches,
                                  const std::function<void()> &check) {
  Stmt profiles(db, "SELECT index_id,profile FROM metadata_indexes WHERE "
                    "partition_id=?1 AND state='ready'");
  profiles.text(1, partition);
  Stmt get(db, "SELECT group_key,metadata,state FROM buckets WHERE "
               "partition_id=?1 AND id=?2"),
      erase(db,
            "DELETE FROM metadata_labels WHERE index_id=?1 AND bucket_id=?2"),
      put(db, "INSERT INTO metadata_labels VALUES(?1,?2,?3,?4) ON "
              "CONFLICT(index_id,bucket_id) DO UPDATE SET "
              "group_key=excluded.group_key,label=excluded.label");
  while (profiles.next()) {
    auto index = profiles.text(0);
    auto profile = Json::parse(profiles.text(1));
    for (auto &patch : patches) {
      check();
      auto bucket = str(patch["bucket_id"]);
      get.text(1, partition);
      get.text(2, bucket);
      if (!get.next())
        fail("collection_store", "missing metadata participant bucket");
      if (get.text(2) == "retired") {
        erase.text(1, index);
        erase.text(2, bucket);
        erase.next();
        erase.reset();
      } else {
        put.text(1, index);
        put.text(2, bucket);
        put.text(3, get.text(0));
        put.text(4, collection_metadata_label(Json::parse(get.text(1)),
                                              profile["path"]));
        put.next();
        put.reset();
      }
      get.reset();
    }
  }
  Stmt bump(db, "UPDATE metadata_indexes SET version=?2 WHERE partition_id=?1 "
                "AND state='ready'");
  bump.text(1, partition);
  bump.integer(2, version);
  bump.next();
}
} // namespace ghidrasql
