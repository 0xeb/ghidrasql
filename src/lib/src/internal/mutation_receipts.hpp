// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#pragma once
#include <ghidrasql/source.hpp>
#include <xsql/statement_extensions.hpp>
namespace ghidrasql {
class MutationReceiptSink {
  const Source *source_;
  xsql::StatementExtensions &extensions_;
  xsql::json receipts_ = xsql::json::array();
  MutationReceiptSink *previous_;
  std::optional<std::string> expected_source_context_;
  bool entry_set_transition_ = false;
  static thread_local MutationReceiptSink *current_;

public:
  MutationReceiptSink(const Source *, xsql::StatementExtensions &);
  ~MutationReceiptSink();
  MutationReceiptSink(const MutationReceiptSink &) = delete;
  static bool reserve(const Source *, const std::string &);
  static void observe_expected_context(const Source *, const std::string &,
                                       std::uint64_t, bool);
  static bool publish(const Source *, const model::FunctionRenameResult &);
};
} // namespace ghidrasql
