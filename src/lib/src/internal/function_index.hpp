// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#pragma once
#include <memory>
namespace xsql { class Database; }
namespace ghidrasql {
class Source;
class QuerySetService;
class CollectionService;
class StateStore;
struct SourceAuthority;
class FunctionIndexService {
public:
    explicit FunctionIndexService(std::shared_ptr<Source> source, bool segment_enrichment = true,
                                  std::shared_ptr<SourceAuthority> authority = {},
                                  std::shared_ptr<StateStore> state_store = {});
    ~FunctionIndexService();
    void register_tables(xsql::Database& db);
    bool supported() const;
    bool collections_configured() const;
private:
    struct Impl;
    std::shared_ptr<Impl> impl_;
    std::unique_ptr<QuerySetService> sets_;
    std::unique_ptr<CollectionService> collections_;
};
}
