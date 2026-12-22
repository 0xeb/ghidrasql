// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#pragma once
#include "collection_sqlite.hpp"
#include "query_sets.hpp"
namespace ghidrasql {
struct ProjectionData {
  std::string id, partition, root, resolution, policy;
  std::int64_t version = 0, groups = 0, eligible_groups = 0, entries = 0,
               blocks = 0, open_root = 0, closed_root = 0;
  QueryResourceAllocation allocation;
  std::shared_ptr<const QuerySnapshot> query;
};
void build_projection_data(
    ProjectionData &, const std::filesystem::path &store,
    const xsql::json &request, std::int64_t max_bytes,
    const std::function<void()> &check,
    const std::function<void(std::int64_t)> &vm_check,
    std::exception_ptr &error,
    const std::function<void(std::int64_t, std::int64_t)> &progress);
} // namespace ghidrasql
