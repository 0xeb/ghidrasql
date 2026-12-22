// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#pragma once
#include <functional>
#include <sqlite3.h>
#include <xsql/json.hpp>
namespace ghidrasql {
// All mutations run inside the caller's collection-store CAS transaction.
void collection_metadata_schema(sqlite3 *);
void collection_metadata_profile(const xsql::json &);
std::string collection_metadata_label(const xsql::json &, const xsql::json &);
void collection_metadata_prepare(sqlite3 *, const std::string &index,
                                 const std::string &partition,
                                 std::int64_t version,
                                 const xsql::json &profile,
                                 const std::function<void()> &check);
void collection_metadata_drop(sqlite3 *, const std::string &index,
                              const std::string &partition,
                              std::int64_t version);
void collection_metadata_maintain(sqlite3 *, const std::string &partition,
                                  std::int64_t version,
                                  const xsql::json &patches,
                                  const std::function<void()> &check);
} // namespace ghidrasql
