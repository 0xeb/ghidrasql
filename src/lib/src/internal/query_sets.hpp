// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#pragma once
#include <filesystem>
#include <functional>
#include <ghidrasql/source.hpp>
#include "source_authority.hpp"
#include <memory>
#include <string>
namespace xsql {
class Database;
}
namespace ghidrasql {
struct QuerySnapshot {
  std::string id, index_id, fact_coverage, spec_hash, index_metadata;
  bool formatted = false;
  SourceFreshnessToken token;
  AuthorityLease authority;
  std::filesystem::path file, index_file;
  std::int64_t count = 0, index_count = 0;
  std::shared_ptr<void> retention;
};
struct QueryResourceAllocation {
  std::filesystem::path file;
  std::shared_ptr<void> retention;
};
class QuerySetService {
public:
  using Acquire =
      std::function<std::shared_ptr<const QuerySnapshot>(const std::string &)>;
  QuerySetService(std::shared_ptr<Source>, Acquire,
                  std::function<QueryResourceAllocation(const std::string &)>);
  ~QuerySetService();
  void register_tables(xsql::Database &);
  using Visit = std::function<void(const std::string &)>;
  using Check = std::function<void()>;
  using Enumerate = std::function<void(const Visit &, const Check &, const std::function<void(std::int64_t)> &)>;
  Enumerate pin_keys(const std::string &, std::shared_ptr<const QuerySnapshot>);
  void import_keys(const std::string &, std::shared_ptr<const QuerySnapshot>,
                   QueryResourceAllocation, std::int64_t);

private:
  struct Impl;
  std::shared_ptr<Impl> impl_;
};
} // namespace ghidrasql
