// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
// See LICENSE.
#pragma once
#include <ghidrasql/function_facts.hpp>

namespace xsql { class Database; }
namespace ghidrasql {
enum class FunctionFactsAdmission {
    Admitted, SourceFailure, SourceException, InvalidReport, RowPreparationFailure,
    RequestRejected, BeforeSourceRejected
};
// Admitted means a validated row was prepared; later SQLite/response delivery
// can still fail. The observer is not a SQL success or native write receipt.
using FunctionFactsDiagnosticObserver = std::function<void(const function_facts::Request&,
                                                const function_facts::Result&,
                                                FunctionFactsAdmission)>;
void register_function_facts_table(xsql::Database& database,
                                   const std::shared_ptr<Source>& source);
// Explicit embedding diagnostics do not advertise the ordinary public profile.
// Inside QueryEngine, its mandatory statement collector still applies.
void register_function_facts_diagnostic_table(xsql::Database& database,
                                   const std::shared_ptr<Source>& source,
                                   FunctionFactsDiagnosticObserver observer);
} // namespace ghidrasql
