// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#pragma once
#include <memory>
namespace xsql {
class Database;
}
namespace ghidrasql {
class Source;
void register_metadata_tables(xsql::Database &,
                              const std::shared_ptr<Source> &);
} // namespace ghidrasql
