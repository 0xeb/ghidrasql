// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#include "internal/function_annotation_bridge.hpp"
#include "internal/function_annotation_admission.hpp"
#include <ghidrasql/function_annotation_observation.hpp>
#include <algorithm>
#include <cctype>
#include <type_traits>

namespace ghidrasql {
namespace fa = function_annotation;
namespace wire = fa::wire;
namespace {
xsql::ScriptResult refusal(const char* error) {
    xsql::ScriptResult out;
    out.parse_error = error;
    return out;
}
wire::ResultView<fa::ReportView> borrowed(const fa::ObservationView& observation) noexcept {
    wire::ResultView<fa::ReportView> value;
    value.status = observation.status;
    value.invoked = observation.sdk_method_invoked;
    value.code = observation.code;
    value.message = observation.message;
    value.details_error = observation.details_error;
    value.report = observation.report ? &*observation.report : nullptr;
    if (observation.raw_error_details)
        value.raw = wire::RawView{observation.raw_error_details->type_url, observation.raw_error_details->value};
    value.unretained_sdk_details = observation.unretained_sdk_details;
    return value;
}
bool same_witness(const std::shared_ptr<const fa::RetainedObservation>& a,
                  const std::shared_ptr<const fa::RetainedObservation>& b) noexcept {
    return a && b && a.get() == b.get() && !a.owner_before(b) && !b.owner_before(a);
}
}
struct FunctionAnnotationBridge::Operation final : fa::ExecutionObserver {
    FunctionAnnotationBridge& bridge;
    const fa::Request request;
    const std::string& original_json;
    const std::uint64_t generation;
    const fa::ObservationKind kind;
    std::shared_ptr<const fa::RetainedObservation> pinned;
    wire::PreparedCarrier carrier;
    fa::Result source_result, retained_result;
    xsql::ScriptResult fallback;
    std::optional<xsql::ScriptResult> normal;
    bool called = false, entered = false, hook_violation = false, callback_failed = false;
    bool captured = false, active = false, observer_live = false, finalized = false, evidence_lost = false;
    bool checkpoint_refused = false;

    Operation(FunctionAnnotationBridge& owner, fa::Request input, const std::string& json,
              std::uint64_t epoch, const std::string& statement, bool include_sql)
        : bridge(owner), request(std::move(input)), original_json(json), generation(epoch),
          kind(owner.source_->function_annotation_observation_kind()) {
        fallback.statement_count = 1;
        fallback.first_error_index = 0;
        fallback.results.resize(1);
        fallback.results[0].error = "result_preparation_failed: originating annotation outcome is uncertain";
        if (include_sql) fallback.results[0].sql = statement;
        if (!carrier.prepare(request)) throw std::runtime_error("annotation carrier preparation failed");
    }
    bool before_sdk() noexcept override {
        if (!observer_live || !active || entered || hook_violation) { hook_violation = true; return false; }
        if (bridge.source_->function_annotation_observation_kind() != kind ||
            (kind != fa::ObservationKind::OwnedDto && kind != fa::ObservationKind::RetainedSdk)) {
            hook_violation = true; return false;
        }
        if (kind == fa::ObservationKind::RetainedSdk) {
            const auto& witness = source_result.original_observation;
            if (!witness || witness->phase() != fa::ObservationPhase::Prepared) {
                hook_violation = true; return false;
            }
            pinned = witness; // No allocation; exact owner pinned BEFORE admission.
        } else if (source_result.original_observation) {
            hook_violation = true; return false;
        }
        const auto admission = admit_annotation(*bridge.authority_, generation, pinned,
            [&]() noexcept { return carrier.before_sdk(); });
        checkpoint_refused = admission.checkpoint_refused;
        if (!admission.admitted) return false;
        entered = true;
        return true;
    }
    void capture() noexcept {
        static_assert(std::is_nothrow_move_assignable_v<fa::Result>);
        // Exactly one ownership transfer before any conversion/diagnostics.
        // Subsequent outer updates can only borrow this private stable holder.
        if (!captured) { retained_result = std::move(source_result); captured = true; }
    }
    template<class Value> Value checked(Value value) const noexcept {
        if (value.invoked != entered || hook_violation) {
            value.invoked = value.invoked || entered;
            // Keep the exposed status/report as a claim; incomplete retention
            // and the independent protocol error forbid conclusive promotion.
            value.unretained_sdk_details = true;
        }
        return value;
    }
    template<class Visitor> bool with_view(Visitor&& visit) const noexcept {
        if (kind == fa::ObservationKind::RetainedSdk) {
            if (pinned && pinned->exposed_view())
                return visit(checked(borrowed(*pinned->exposed_view())));
            if (pinned && entered) return false; // LAST attemptedUNKNOWN; never fresh DTO fallback.
        }
        // No admitted pin exists for this exposed claim. Preserve it as
        // explicitly incomplete evidence, never as current-call authority.
        if (hook_violation && retained_result.original_observation &&
            retained_result.original_observation->exposed_view()) {
            auto value = borrowed(*retained_result.original_observation->exposed_view());
            value.unretained_sdk_details = true;
            return visit(checked(value));
        }
        if (kind == fa::ObservationKind::RetainedSdk && entered) return false;
        return visit(checked(wire::view(retained_result)));
    }
    bool publish(const wire::Outer& outer = {}) noexcept {
        return with_view([&](const auto& value) noexcept { return carrier.publish(value, outer); });
    }
    bool dispatch() noexcept {
        if (called || !active) return false;
        called = true;
        observer_live = true;
        try { bridge.source_->set_function_no_return(request, source_result, this); }
        catch (...) { callback_failed = true; }
        observer_live = false;
        capture();
        const auto& claimed = retained_result.original_observation;
        const bool local_refusal = checkpoint_refused && same_witness(pinned, claimed) &&
            bridge.source_->function_annotation_observation_kind() == kind;
        const bool claims = retained_result.sdk_method_invoked || retained_result.report || retained_result.raw_error_details ||
            retained_result.status == fa::Status::Success || retained_result.status == fa::Status::Error ||
            (claimed && (claimed->exposed_view() || (claimed->was_admitted() && !local_refusal)));
        if (bridge.source_->function_annotation_observation_kind() != kind ||
            (kind == fa::ObservationKind::OwnedDto && claimed) ||
            (kind == fa::ObservationKind::RetainedSdk && entered && !same_witness(pinned, claimed)))
            hook_violation = true;
        if (!entered && claims) {
            // A caught contract breach cannot certify not-called or preserve old
            // graph authority. Retain the original holder/claim, fail unknown,
            // and record possible entry without pretending the hook preceded it.
            hook_violation = true;
            entered = carrier.note_unobserved_dispatch();
            evidence_lost = !entered;
        }
        if (hook_violation && (entered || claims)) bridge.authority_->quarantine();
        const bool retained = publish();
        auto outcome = fa::Outcome::Unknown;
        if (entered) with_view([&](const auto& value) noexcept {
            outcome = wire::classify(value.report, request.native_request, value.status,
                value.invoked, value.code.value_or(""), value.raw.has_value(),
                value.details_error && !value.details_error->empty(), !value.unretained_sdk_details);
            // Unknown completion never releases write authority merely because
            // a local callback returned or a client stopped waiting.
            const bool terminal = value.report && (value.report->completion == fa::Completion::NotEntered ||
                value.report->completion == fa::Completion::FinalizedShared);
            if (terminal && !hook_violation && (outcome == fa::Outcome::ChangedFinalized || outcome == fa::Outcome::UnchangedObserved ||
                outcome == fa::Outcome::RejectedBeforeMutation || outcome == fa::Outcome::CancelledBeforeDecision))
                bridge.authority_->occupied.store(false);
            return true;
        });
        return retained && !callback_failed && !hook_violation &&
            (outcome == fa::Outcome::ChangedFinalized || outcome == fa::Outcome::UnchangedObserved);
    }
};
thread_local FunctionAnnotationBridge::Operation* FunctionAnnotationBridge::active_ = nullptr;

bool FunctionAnnotationBridge::references(const std::string& input) {
    std::string lower = input;
    std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) { return char(std::tolower(c)); });
    return lower.find("function_annotation_requests") != std::string::npos;
}
void FunctionAnnotationBridge::register_table(xsql::Database& database) {
    struct Row { std::string request; };
    const auto table = xsql::cached_table<Row>("function_annotation_requests").no_shared_cache()
        .cache_builder([](std::vector<Row>&) {})
        .column_text("request_json", [](const Row& r) { return r.request; })
        .insertable([this](int argc, xsql::FunctionArg* argv) {
            auto* operation = active_;
            if (!operation || &operation->bridge != this || argc != 1 || argv[0].type() != SQLITE_TEXT ||
                static_cast<std::size_t>(argv[0].bytes()) != operation->original_json.size() ||
                argv[0].as_text() != operation->original_json) {
                xsql::set_vtab_error("annotation exact prepared scope required");
                return false;
            }
            if (operation->dispatch()) return true;
            xsql::set_vtab_error("annotation originating operation failed or remains uncertain");
            return false;
        }).build();
    if (!database.register_and_create_cached_table(table)) throw std::runtime_error("annotation table registration failed");
    const auto schema = database.query("SELECT sql FROM main.sqlite_master WHERE name='function_annotation_requests' AND type='table'");
    if (!schema.ok() || schema.rows.size() != 1) throw std::runtime_error("annotation schema identity unavailable");
    registered_schema_ = schema.rows[0].values[0];
    database_ = &database;
}
xsql::ScriptResult FunctionAnnotationBridge::run(const std::string& statement, const xsql::ScriptOptions& options,
                                                const std::function<xsql::ScriptResult()>& ordinary) {
    if (statement != sql || options.continue_on_error || options.expected_source ||
        !options.parameters || options.parameters->size() != 1 ||
        !std::holds_alternative<std::string>((*options.parameters)[0]))
        return refusal("invalid_argument: exact one-bound annotation INSERT required");
    if (active_ || !source_->supports_prepared_function_no_return() || !authority_->available())
        return refusal("not_supported: annotation dispatch authority unavailable");
    const auto schema = database_->query("SELECT sql FROM main.sqlite_master WHERE name='function_annotation_requests' AND type='table'");
    if (!schema.ok() || schema.rows.size() != 1 || schema.rows[0].values[0] != registered_schema_)
        return refusal("not_supported: annotation control schema was replaced");
    xsql::StatementInspectionOptions inspection;
    xsql::StatementAccessPolicy policy;
    policy.tables.push_back({"main", "function_annotation_requests", false, true, false, false});
    inspection.policy = std::move(policy);
    const auto access = database_->inspect_statement(statement, inspection);
    if (!access.complete || std::any_of(access.accesses.begin(), access.accesses.end(),
        [](const auto& event) { return !event.origin.empty(); }))
        return refusal("not_supported: annotation control access was changed");
    const auto& original = std::get<std::string>((*options.parameters)[0]);
    fa::Request request;
    try { request = fa::detail::parse_request(original); }
    catch (const std::invalid_argument&) { return refusal("invalid_argument: invalid annotation request"); }
    if (!request.native_request.expected_symbol_id || !request.native_request.expected_no_return)
        return refusal("invalid_argument: explicit original ID and prior boolean required");
    const auto generation = authority_->generation.load();
    SourceFreshnessToken current;
    if (!source_->read_freshness_token(current) || current != request.source_scope.expected_source ||
        request.source_scope.provider_context.guard_token != authority_->token(current, generation))
        return refusal("source_context_changed: original annotation authority is stale");
    Operation operation(*this, std::move(request), original, generation, statement, options.include_sql);
    struct Scope {
        Operation* previous;
        explicit Scope(Operation& value) : previous(active_) { active_ = &value; value.active = true; }
        ~Scope() { active_->active = false; active_ = previous; }
    } scope(operation);
    operation.carrier.run([&](auto&) {
        static_assert(std::is_nothrow_move_constructible_v<xsql::ScriptResult>);
        operation.normal.emplace(ordinary());
        const bool ok = operation.normal->success && !operation.callback_failed && !operation.hook_violation;
        const auto error = operation.hook_violation ? "source_dispatch_protocol_violation" : "sql_execution_failed";
        const wire::Outer outer{ok ? "success" : "error", ok ? std::nullopt : std::optional<std::string_view>(error), std::nullopt, nullptr};
        if (!operation.publish(outer) || !operation.carrier.finish()) return false;
        operation.finalized = true;
        return ok;
    });
    // A thrown SQL/row/script conversion never replaces the captured upstream
    // holder. If the frame revoked the writer, its LAST checkpoint survives.
    xsql::experimental::FrozenStatementExtensions frozen;
    const bool frozen_ok = operation.carrier.freeze(frozen) == xsql::experimental::PreparedStatus::ok;
    // If even emergency publication failed, omit an obsolete not-called record.
    // Missing evidence is uncertainty, never evidence of no possible entry.
    if (operation.evidence_lost) return std::move(operation.fallback);
    if (frozen_ok && operation.normal && (operation.finalized || !operation.normal->success) &&
        operation.normal->results.size() == 1 &&
        xsql::experimental::adopt_frozen_extensions(operation.normal->results[0].extensions, std::move(frozen)) ==
            xsql::experimental::PreparedStatus::ok)
        return std::move(*operation.normal);
    if (frozen_ok) (void)xsql::experimental::adopt_frozen_extensions(operation.fallback.results[0].extensions, std::move(frozen));
    return std::move(operation.fallback);
}
}
