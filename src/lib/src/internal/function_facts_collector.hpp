// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#pragma once
#include "function_facts_observation.hpp"
#include <xsql/statement_extensions.hpp>

namespace ghidrasql {
// One Source, one buffered SQLite statement. It records SDK evidence, not RPC
// delivery, native execution or mutation authority. Nested scopes restore TLS.
class FunctionFactsCollector {
    const Source* source_;
    xsql::StatementExtensions& extensions_;
    FunctionFactsCollector* previous_;
    bool referenced_ = false, reserved_ = false, observed_ = false;
    const char* retention_error_ = nullptr;
    std::uint64_t rejected_ = 0;
    std::string digest_;
    std::size_t request_bytes_ = 0;
    std::optional<xsql::json> observation_;
    static thread_local FunctionFactsCollector* current_;
public:
    FunctionFactsCollector(const Source*, xsql::StatementExtensions&);
    ~FunctionFactsCollector();
    FunctionFactsCollector(const FunctionFactsCollector&) = delete;
    static void reference(const Source*) noexcept;
    static void reject_unbound(const Source*) noexcept;
    static bool reserve(const Source*, std::string_view, bool explicit_diagnostic);
    static void observe(const Source*, const function_facts::Result&, FunctionFactsAdmission) noexcept;
    bool finish() noexcept;
    const char* retention_error() const noexcept { return retention_error_; }
};
} // namespace ghidrasql
