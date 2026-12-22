// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#pragma once
#include "collection_sqlite.hpp"
#include "query_sets.hpp"
#include <atomic>

namespace ghidrasql {
// Metadata identities deliberately carry no source, intent or fact authority.
struct MetadataTreeResource {
  std::string id, kind, workspace, partition, root, definition, hash,
      input_view;
  std::int64_t version = 0, count = 0, matched = 0, rank_root = 0,
               open_root = 0, closed_root = 0;
  QueryResourceAllocation allocation;
  std::shared_ptr<MetadataTreeResource> index, query;
  std::atomic<std::int64_t> expires{0};
  std::atomic<bool> blocked{false}, uncertain{false}, committed{false};
};
struct MetadataTreeWork {
  std::filesystem::path store;
  std::string job, workspace, partition, result_id;
  std::int64_t version = 0;
  collection_detail::Json request;
  std::shared_ptr<MetadataTreeResource> input, seed, output;
  std::function<void(std::int64_t)> check;
  std::function<void()> scanned;
  std::function<void(collection_detail::Db &, bool)> configure;
};
std::string metadata_tree_validate(const collection_detail::Json &);
void metadata_tree_prepare(MetadataTreeWork &);
enum class MetadataTreeRecovery { committed, rolled_back, unavailable };
MetadataTreeRecovery metadata_tree_recover(MetadataTreeWork &);
std::vector<std::vector<collection_detail::Json>>
metadata_tree_read(int relation, const std::shared_ptr<MetadataTreeResource> &,
                   const std::string &bucket, std::int64_t start,
                   std::int64_t limit, const collection_detail::Json &current,
                   std::int64_t expires);
// Bounded immutable hierarchy context. Polls the executing request's libxsql
// interrupt checker and meters its own private SQLite connection.
std::vector<std::vector<collection_detail::Json>>
metadata_tree_context_read(const std::shared_ptr<MetadataTreeResource> &,
                           std::int64_t start, std::int64_t limit);
} // namespace ghidrasql
