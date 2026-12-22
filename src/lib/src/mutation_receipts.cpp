// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#include "internal/mutation_receipts.hpp"
#include <iomanip>
#include <sstream>
#include <xsql/vtable.hpp>
namespace ghidrasql {
thread_local MutationReceiptSink *MutationReceiptSink::current_ = nullptr;
MutationReceiptSink::MutationReceiptSink(const Source *source,
                                         xsql::StatementExtensions &extensions)
    : source_(source), extensions_(extensions), previous_(current_) {
  current_ = this;
}
MutationReceiptSink::~MutationReceiptSink() { current_ = previous_; }
bool MutationReceiptSink::reserve(const Source *source,
                                  const std::string &name) {
  if (!source->may_produce_function_receipts())
    return true;
  if (!current_ || current_->source_ != source) {
    xsql::set_vtab_error("not_supported: receipt-capable rename requires a "
                         "statement-owned response sink");
    return false;
  }
  // Bound request text before the effect and reserve conservative serialized
  // space for canonical UTF-8 name and native context/identity descriptors.
  if (name.size() > 4096 || current_->receipts_.dump().size() + 32768 >
                                xsql::StatementExtensions::max_bytes) {
    xsql::set_vtab_error(
        "resource_exhausted: mutation receipt budget before effect");
    return false;
  }
  current_->expected_source_context_.reset();
  current_->entry_set_transition_ = false;
  return true;
}
void MutationReceiptSink::observe_expected_context(const Source *source,
                                                   const std::string &binding,
                                                   std::uint64_t modification,
                                                   bool entry_set_transition) {
  if (!current_ || current_->source_ != source)
    return;
  current_->expected_source_context_ = xsql::json{
      {"binding_id", binding},
      {"modification_number",
       std::to_string(modification)}}.dump();
  current_->entry_set_transition_ = entry_set_transition;
}
bool MutationReceiptSink::publish(const Source *source,
                                  const model::FunctionRenameResult &result) {
  if (!result.receipt)
    return true;
  if (!current_ || current_->source_ != source) {
    xsql::set_vtab_error(
        "mutation_acknowledged: originating receipt sink unavailable");
    return false;
  }
  const auto &r = *result.receipt;
  std::ostringstream key;
  key << std::hex << std::setfill('0') << std::setw(16) << r.entry_address;
  auto candidate = current_->receipts_;
  candidate.push_back(
      {{"operation", "rename_function"},
       {"canonical_name", result.canonical_name},
       {"effect_context",
        {{"binding_id", r.binding_id},
         {"modification_number", std::to_string(r.modification_number)}}},
       {"effect_source_context",
        xsql::json{
            {"binding_id", r.binding_id},
            {"modification_number", std::to_string(r.modification_number)}}
            .dump()},
       {"subject_symbol_id", std::to_string(r.subject_symbol_id)},
       {"entry_address_key", key.str()},
       {"address_space_name", r.address_space_name},
       {"observation", "after_write"},
       {"transaction", "independently_committed"}});
  if (current_->expected_source_context_)
    candidate.back()["expected_source_context"] =
        *current_->expected_source_context_;
  if (current_->entry_set_transition_)
    candidate.back()["entry_set_transition"] = {
        {"version", "function_entries.rename.v1"},
        {"key_profile", "source_default_entry.v1"},
        {"requires_current_effect_context", true}};
  std::string error;
  if (!current_->extensions_.set("ghidrasql.mutation_receipts.v1",
                                 {{"receipts", candidate}}, &error)) {
    xsql::set_vtab_error("mutation_acknowledged: receipt carrier failed: " +
                         error);
    return false;
  }
  current_->receipts_ = std::move(candidate);
  return true;
}
} // namespace ghidrasql
