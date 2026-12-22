// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#pragma once
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>
#include <xsql/json.hpp>
struct sqlite3;
namespace ghidrasql {
struct QueryViewDefinition {
  struct Impl;
  std::shared_ptr<const Impl> impl;
  std::string canonical_json, semantic_json, hash;
  std::vector<std::string> referenced_facts;
};
QueryViewDefinition parse_query_view(const std::string &);
std::int64_t
prepare_query_view(sqlite3 *, const QueryViewDefinition &,
                   const std::function<bool()> &cancelled,
                   const std::function<void(std::int64_t)> &progress);
} // namespace ghidrasql
