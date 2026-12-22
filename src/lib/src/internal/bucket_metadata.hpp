// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#pragma once
#include "query_sets.hpp"
#include <atomic>
#include <sqlite3.h>
namespace ghidrasql {
class CollectionProjectionService;
struct BucketMetadataPlan {
  std::string id, partition, workspace, hash, registry_hash, set_id, request,
      definition, enumeration;
  std::int64_t version = 0, selected = 0, effective = 0, changed = 0;
  QueryResourceAllocation allocation;
  std::atomic<std::int64_t> expires{0};
};
// All functions below operate on sidecar metadata only. No Source is accepted.
std::string collection_order_successor(std::string);
std::string collection_registry_hash(sqlite3 *, const std::string &);
void collection_plan_publish(sqlite3 *, const BucketMetadataPlan &,
                             const std::function<void()> &);
void collection_plan_maintain(sqlite3 *, const std::string &, std::int64_t,
                              const std::function<void()> &);
class BucketMetadataService {
public:
  using Allocate = std::function<QueryResourceAllocation(const std::string &)>;
  BucketMetadataService(std::filesystem::path, std::string, Allocate,
                        CollectionProjectionService &, std::int64_t);
  ~BucketMetadataService();
  void register_tables(xsql::Database &);
  std::shared_ptr<const BucketMetadataPlan> pin_plan(const std::string &,
                                                     const std::string &,
                                                     std::int64_t,
                                                     const std::string &);

private:
  struct Impl;
  std::shared_ptr<Impl> impl_;
};
} // namespace ghidrasql
