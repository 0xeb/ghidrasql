// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#include "internal/function_facts_collector.hpp"
#include "internal/sha256.hpp"
#include <xsql/vtable.hpp>

namespace ghidrasql {
thread_local FunctionFactsCollector* FunctionFactsCollector::current_ = nullptr;
FunctionFactsCollector::FunctionFactsCollector(const Source* source, xsql::StatementExtensions& extensions)
    : source_(source), extensions_(extensions), previous_(current_) { current_ = this; }
FunctionFactsCollector::~FunctionFactsCollector() { current_ = previous_; }
void FunctionFactsCollector::reference(const Source* source) noexcept {
    if (current_ && current_->source_ == source) current_->referenced_ = true;
}
void FunctionFactsCollector::reject_unbound(const Source* source) noexcept {
    if (!current_) return;
    current_->referenced_ = true;
    ++current_->rejected_;
    if (current_->source_ != source) current_->retention_error_ = "collector_source_mismatch";
}
bool FunctionFactsCollector::reserve(const Source* source, std::string_view request, bool diagnostic) {
    if (!current_) {
        if (diagnostic) return true;
        xsql::set_vtab_error("not_supported: function_facts requires a statement observation collector");
        return false;
    }
    auto& sink = *current_;
    sink.referenced_ = true;
    if (sink.source_ != source || sink.reserved_ || sink.rejected_) {
        ++sink.rejected_;
        if (sink.source_ != source) sink.retention_error_ = "collector_source_mismatch";
        xsql::set_vtab_error("resource_exhausted: function_facts admits one originating request per statement");
        return false;
    }
    sink.reserved_ = true;
    try {
        sink.digest_ = byte_digest::sha256(request);
        sink.request_bytes_ = request.size();
        return true;
    } catch (...) {
        sink.retention_error_ = "request_retention_failed";
        xsql::set_vtab_error("resource_exhausted: function_facts request retention failed before Source read");
        return false;
    }
}
void FunctionFactsCollector::observe(const Source* source, const function_facts::Result& result,
                                     FunctionFactsAdmission admission) noexcept {
    if (!current_ || current_->source_ != source) return;
    auto& sink = *current_;
    sink.referenced_ = true;
    if (!sink.reserved_ || sink.observed_) { sink.retention_error_ = "unexpected_observation"; return; }
    sink.observed_ = true;
    if (admission == FunctionFactsAdmission::RequestRejected || admission == FunctionFactsAdmission::BeforeSourceRejected)
        ++sink.rejected_;
    try {
        sink.observation_ = function_facts::observation::record(sink.digest_, sink.request_bytes_, result, admission);
    } catch (...) { sink.retention_error_ = "observation_retention_failed"; }
}
bool FunctionFactsCollector::finish() noexcept {
    if (!referenced_) return true;
    if (reserved_ && !observed_ && !retention_error_) retention_error_ = "observation_unavailable";
    try {
        auto data = function_facts::observation::payload(observation_, !retention_error_, retention_error_, rejected_);
        auto carrier = function_facts::observation::envelope(data);
        if (extensions_.set(function_facts::observation::kNamespace, carrier)) return !retention_error_;
        retention_error_ = "extension_budget";
    } catch (...) { retention_error_ = "payload_retention_failed"; }
    // Keep sibling namespaces intact. If even this bounded incomplete marker
    // cannot coexist, the caller still fails SQL and the public evidence is absent.
    try {
        auto data = function_facts::observation::payload(std::nullopt, false, retention_error_, rejected_);
        (void)extensions_.set(function_facts::observation::kNamespace,
                              function_facts::observation::envelope(data));
    } catch (...) {}
    return false;
}
} // namespace ghidrasql
