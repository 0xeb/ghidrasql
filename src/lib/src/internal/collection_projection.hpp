// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#pragma once
#include "query_sets.hpp"
namespace ghidrasql {
class CollectionProjectionService {
public:
  // Called at acceptance and publication, validating private live authority as
  // well as the namespace CAS. Empty resolution means current-version only.
  using Validate =
      std::function<void(const std::string &, std::int64_t, const std::string &,
                         const QuerySnapshot *)>;
  CollectionProjectionService(
      std::shared_ptr<Source>, QuerySetService::Acquire,
      std::function<QueryResourceAllocation(const std::string &)>,
      QuerySetService &, std::filesystem::path store, Validate,
      std::int64_t ttl, std::function<void()> write_guard);
  ~CollectionProjectionService();
  void register_tables(xsql::Database &);
  QuerySetService::Enumerate pin_groups(const std::string &selection,
                                        const std::string &projection,
                                        const std::string &partition,
                                        std::int64_t version,
                                        const std::string &source_context);

private:
  struct Impl;
  std::shared_ptr<Impl> impl_;
};
} // namespace ghidrasql
