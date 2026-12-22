// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
// See LICENSE.
#include "internal/function_facts_tables.hpp"
#include "internal/function_facts_wire.hpp"
#include "internal/function_facts_collector.hpp"
#include <xsql/vtable.hpp>

namespace ghidrasql {
namespace {
struct FactsRow { std::string source_context_json, report_json; };
class FactsRows final : public xsql::Generator<FactsRow> {
    FactsRow row_;
    bool visited_ = false;
public:
    explicit FactsRows(FactsRow row) : row_(std::move(row)) {}
    bool next() override {
        if (xsql::vtab_interrupted()) {
            xsql::set_vtab_error("cancelled: function_facts row delivery interrupted");
            return false;
        }
        if (visited_) return false;
        visited_ = true;
        return true;
    }
    const FactsRow& current() const override { return row_; }
    std::int64_t rowid() const override { return 1; }
};
}
namespace {
void register_table(xsql::Database& database,
                                   const std::shared_ptr<Source>& source,
                                   FunctionFactsDiagnosticObserver observer,
                                   bool diagnostic) {
    if (!source || (diagnostic && !observer))
        throw std::invalid_argument("function_facts requires a Source and explicit diagnostic observer");
    const auto table = xsql::generator_table<FactsRow>("function_facts")
        .estimate_rows([source] {
            FunctionFactsCollector::reference(source.get());
            return std::size_t{1};
        })
        .generator([source]() -> std::unique_ptr<xsql::Generator<FactsRow>> {
            FunctionFactsCollector::reject_unbound(source.get());
            xsql::set_vtab_error("function_facts requires _request_json");
            return nullptr;
        })
        .column_text("source_context_json", [](const FactsRow& row) { return row.source_context_json; })
        .column_text("report_json", [](const FactsRow& row) { return row.report_json; })
        .hidden_column_text("_request_json")
        .constraint_filter({xsql::optional_eq("_request_json")},
            [source, observer = std::move(observer), diagnostic](const std::vector<xsql::GeneratorConstraintArg>& args)
                -> std::unique_ptr<xsql::Generator<FactsRow>> {
                if (args.size() != 1 || args[0].value.type() != SQLITE_TEXT || args[0].value.bytes() > 65536) {
                    FunctionFactsCollector::reject_unbound(source.get());
                    xsql::set_vtab_error("invalid_argument: function_facts requires bounded JSON text");
                    return nullptr;
                }
                const auto raw = args[0].value.as_text();
                if (!FunctionFactsCollector::reserve(source.get(), raw, diagnostic)) return nullptr;
                function_facts::Request request;
                try {
                    request = function_facts::detail::parse_request(raw);
                } catch (const std::invalid_argument&) {
                    function_facts::Result rejected;
                    rejected.source_error_code = "invalid_argument";
                    rejected.source_error_message = "Invalid function_facts request";
                    FunctionFactsCollector::observe(source.get(), rejected, FunctionFactsAdmission::RequestRejected);
                    xsql::set_vtab_error("invalid_argument: invalid function_facts request");
                    return nullptr;
                }
                if (xsql::vtab_interrupted()) {
                    function_facts::Result rejected;
                    rejected.source_error_code = "cancelled";
                    rejected.source_error_message = "Function_facts interrupted before Source read";
                    FunctionFactsCollector::observe(source.get(), rejected, FunctionFactsAdmission::BeforeSourceRejected);
                    xsql::set_vtab_error("cancelled: function_facts interrupted before Source read");
                    return nullptr;
                }
                function_facts::Result result;
                const auto failure = [&](FunctionFactsAdmission admission, const char* message)
                    -> std::unique_ptr<xsql::Generator<FactsRow>> {
                    FunctionFactsCollector::observe(source.get(), result, admission);
                    if (observer) observer(request, result, admission);
                    xsql::set_vtab_error(message);
                    return nullptr;
                };
                bool success;
                result.status = function_facts::Status::Unknown;
                try {
                    success = source->read_function_facts(request, result);
                } catch (...) {
                    // Preserve all available SDK/Source evidence before reporting
                    // an outer read failure. Observer failure remains a failure.
                    return failure(FunctionFactsAdmission::SourceException,
                        "source_exception: function_facts Source read failed");
                }
                if (!success || !function_facts::detail::success_evidence_consistent(result) || !result.report ||
                    !result.source_before || !result.source_after ||
                    *result.source_before != request.source_scope.expected_source ||
                    *result.source_after != request.source_scope.expected_source) {
                    return failure(FunctionFactsAdmission::SourceFailure,
                        "source_read_failed: function_facts did not produce an admitted report");
                }
                // Also validate arbitrary custom Source implementations; a bool
                // alone does not certify native identity or coverage.
                try {
                    function_facts::detail::validate_report(*result.report, request.native_request);
                } catch (const std::invalid_argument&) {
                    return failure(FunctionFactsAdmission::InvalidReport,
                        "invalid_data: function_facts report validation failed");
                } catch (const function_facts::detail::Json::exception&) {
                    return failure(FunctionFactsAdmission::InvalidReport,
                        "invalid_data: function_facts report text validation failed");
                } catch (...) {
                    return failure(FunctionFactsAdmission::RowPreparationFailure,
                        "row_preparation_failed: function_facts validation preparation failed");
                }
                std::unique_ptr<FactsRows> rows;
                try {
                    rows = std::make_unique<FactsRows>(FactsRow{
                        function_annotation::detail::source_json(*result.source_after).dump(),
                        function_facts::detail::report_json(*result.report).dump()});
                } catch (...) {
                    return failure(FunctionFactsAdmission::RowPreparationFailure,
                        "row_preparation_failed: function_facts response row failed");
                }
                FunctionFactsCollector::observe(source.get(), result, FunctionFactsAdmission::Admitted);
                if (observer) observer(request, result, FunctionFactsAdmission::Admitted);
                return rows;
            }).build();
    if (!database.register_and_create_generator_table(table))
        throw std::runtime_error("function_facts registration failed");
}
} // namespace
void register_function_facts_table(xsql::Database& database, const std::shared_ptr<Source>& source) {
    register_table(database, source, {}, false);
}
void register_function_facts_diagnostic_table(xsql::Database& database, const std::shared_ptr<Source>& source,
                                             FunctionFactsDiagnosticObserver observer) {
    register_table(database, source, std::move(observer), true);
}
} // namespace ghidrasql
