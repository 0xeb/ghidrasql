// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#pragma once
#include "query_sets.hpp"
#include <ghidrasql/state_store.hpp>
namespace ghidrasql {
class CollectionProjectionService;
class BucketMetadataService;
class CollectionService {
public:
  using AcquireIndex = QuerySetService::Acquire;
  using Allocate = std::function<QueryResourceAllocation(const std::string &)>;
  CollectionService(std::shared_ptr<Source>, AcquireIndex, Allocate,
                    QuerySetService &, QuerySetService::Acquire,
                    std::shared_ptr<StateStore> = {});
  ~CollectionService();
  void register_tables(xsql::Database &);
  bool configured() const;

private:
  struct Impl;
  std::shared_ptr<Impl> impl_;
  std::unique_ptr<CollectionProjectionService> projections_;
  std::unique_ptr<BucketMetadataService> metadata_;
};
} // namespace ghidrasql
