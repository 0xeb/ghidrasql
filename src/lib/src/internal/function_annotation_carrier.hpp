// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#pragma once
#include "function_annotation_request.hpp"
#include "function_annotation_result.hpp"
#include <array>
#include <optional>
#include <xsql/prepared_statement.hpp>

namespace ghidrasql::function_annotation::wire {
inline constexpr std::size_t capacity = 47104;
inline constexpr const char *result_namespace = "function_annotation.result.v1";
enum class Evidence { Retained, Absent, NotExposed, Oversize, Invalid };
inline const char *state_name(Evidence s) noexcept {
    switch (s) {
    case Evidence::Retained:
        return "retained";
    case Evidence::Absent:
        return "absent";
    case Evidence::NotExposed:
        return "not_exposed";
    case Evidence::Oversize:
        return "unretained_oversize";
    default:
        return "unretained_invalid";
    }
}
inline Evidence text_state(std::optional<std::string_view> value, std::size_t limit) noexcept {
    if (!value)
        return Evidence::Absent;
    if (value->size() > limit)
        return Evidence::Oversize;
    return utf8(*value) ? Evidence::Retained : Evidence::Invalid;
}
inline bool retained(Evidence s) noexcept {
    return s != Evidence::Oversize && s != Evidence::Invalid;
}
inline void empty_evidence(Cbor &c, Evidence state) noexcept {
    c.map(2);
    c.text("state");
    c.text(state_name(state));
    c.text("value");
    c.null();
    c.end();
}
inline void text_evidence(Cbor &c, std::optional<std::string_view> value,
                          std::size_t limit) noexcept {
    const auto state = text_state(value, limit);
    c.map(state == Evidence::Oversize ? 3 : 2);
    if (state == Evidence::Oversize) {
        c.text("original_bytes");
        c.decimal(value->size());
    }
    c.text("state");
    c.text(state_name(state));
    c.text("value");
    if (state == Evidence::Retained)
        c.text(*value);
    else
        c.null();
    c.end();
}
template <class T> void opt_decimal(Cbor &c, const std::optional<T> &value) noexcept {
    if (value)
        c.decimal(*value);
    else
        c.null();
}
inline void opt_bool(Cbor &c, const std::optional<bool> &value) noexcept {
    if (value)
        c.boolean(*value);
    else
        c.null();
}
template <class T> void context(Cbor &c, const T &v) noexcept {
    c.map(2);
    c.text("binding_id");
    c.text(v.binding_id);
    c.text("modification_number");
    opt_decimal(c, v.modification_number);
    c.end();
}
template <class T> void entry(Cbor &c, const T &v) noexcept {
    c.map(2);
    c.text("address_space_name");
    c.text(v.address_space_name);
    c.text("entry_address");
    opt_decimal(c, v.entry_address);
    c.end();
}
template <class T> void subject(Cbor &c, const T &v) noexcept {
    c.map(2);
    c.text("entry");
    entry(c, v.entry);
    c.text("symbol_id");
    opt_decimal(c, v.symbol_id);
    c.end();
}
inline void source(Cbor &c, const SourceFreshnessToken &v) noexcept {
    c.map(7);
    c.text("binding_id");
    c.text(v.binding_id);
    c.text("file_id");
    c.text(v.file_id);
    c.text("file_last_modified_time");
    c.decimal(v.file_last_modified_time);
    c.text("file_version");
    c.decimal(v.file_version);
    c.text("modification_number");
    c.decimal(static_cast<std::uint64_t>(v.modification_number));
    c.text("program_id");
    c.text(v.program_id);
    c.text("program_path");
    c.text(v.program_path);
    c.end();
}
inline void scope(Cbor &c, const SourceScope &v) noexcept {
    c.map(3);
    c.text("expected_source");
    source(c, v.expected_source);
    c.text("provider_context");
    c.map(4);
    c.text("guard_token");
    if (v.provider_context.guard_token)
        c.text(*v.provider_context.guard_token);
    else
        c.null();
    c.text("program_id");
    c.text(v.provider_context.program_id);
    c.text("revision");
    c.text(v.provider_context.revision);
    c.text("source_id");
    c.text(v.provider_context.source_id);
    c.end();
    c.text("version");
    c.text("sql_source_scope.v1");
    c.end();
}
inline void native_input(Cbor &c, const NativeRequest &v) noexcept {
    c.map(6);
    c.text("desired_no_return");
    opt_bool(c, v.desired_no_return);
    c.text("expected_context");
    context(c, v.expected_context);
    c.text("expected_no_return");
    opt_bool(c, v.expected_no_return);
    c.text("expected_symbol_id");
    opt_decimal(c, v.expected_symbol_id);
    c.text("profile_id");
    c.text(v.profile_id);
    c.text("target");
    entry(c, v.target);
    c.end();
}
inline void origin(Cbor &c, const Request &v) noexcept {
    c.map(5);
    c.text("correlation_id");
    c.text(v.correlation_id);
    c.text("native_request");
    native_input(c, v.native_request);
    c.text("op");
    c.text("set_no_return");
    c.text("source_scope");
    scope(c, v.source_scope);
    c.text("version");
    c.text("function_annotation_request.v1");
    c.end();
}
template <class R> void report(Cbor &c, const R &r) noexcept {
    c.map(17);
    c.text("analysis");
    c.integer(number(r.analysis));
    c.text("before_no_return");
    opt_bool(c, r.before_no_return);
    c.text("cancellation");
    c.integer(number(r.cancellation));
    c.text("checks");
    if (r.checks) {
        c.map(4);
        c.text("dependency_admission");
        c.integer(number(r.checks->dependency_admission));
        c.text("identity_profile");
        c.integer(number(r.checks->identity_profile));
        c.text("postcondition");
        c.integer(number(r.checks->postcondition));
        c.text("prior_annotation");
        c.integer(number(r.checks->prior_annotation));
        c.end();
    } else
        c.null();
    c.text("completion");
    c.integer(number(r.completion));
    c.text("effective_owner");
    if (r.effective_owner)
        subject(c, *r.effective_owner);
    else
        c.null();
    c.text("mutation_started");
    opt_bool(c, r.mutation_started);
    c.text("observation");
    c.integer(number(r.observation));
    c.text("observed_context");
    if (r.observed_context)
        context(c, *r.observed_context);
    else
        c.null();
    c.text("observed_function_id");
    opt_decimal(c, r.observed_function_id);
    c.text("observed_no_return");
    opt_bool(c, r.observed_no_return);
    c.text("outcome");
    c.integer(number(r.outcome));
    c.text("postcondition");
    c.integer(number(r.postcondition));
    c.text("profile_id");
    if (r.profile_id)
        c.text(*r.profile_id);
    else
        c.null();
    c.text("reason");
    c.integer(number(r.reason));
    c.text("subject");
    if (r.subject)
        subject(c, *r.subject);
    else
        c.null();
    c.text("validated_context");
    if (r.validated_context)
        context(c, *r.validated_context);
    else
        c.null();
    c.end();
}
struct RawView {
    std::string_view type_url;
    std::span<const std::uint8_t> value;
};
template <class R = Report> struct ResultView {
    Status status = Status::NotCalled;
    bool invoked = false;
    std::optional<std::string_view> code, message, details_error;
    const R *report = nullptr;
    std::optional<RawView> raw;
    bool unretained_sdk_details = false;
};
// Borrow the caller-owned result: no DTO/string/report/Any copying.
inline ResultView<> view(const Result &r) noexcept {
    ResultView<> v;
    v.status = r.status;
    v.invoked = r.sdk_method_invoked;
    v.code = r.code;
    v.message = r.message;
    if (r.details_error)
        v.details_error = *r.details_error;
    if (r.report)
        v.report = &*r.report;
    if (r.raw_error_details)
        v.raw = RawView{r.raw_error_details->type_url, r.raw_error_details->value};
    return v;
}
struct Outer {
    std::string_view state = "in_progress";
    std::optional<std::string_view> code, message;
    const SourceFreshnessToken *current = nullptr;
};
inline Evidence raw_state(const std::optional<RawView> &value) noexcept {
    if (!value)
        return Evidence::Absent;
    if (value->type_url.size() > 256 || value->value.size() > 16384)
        return Evidence::Oversize;
    return utf8(value->type_url) ? Evidence::Retained : Evidence::Invalid;
}
inline void raw_evidence(Cbor &c, const std::optional<RawView> &raw, Evidence state) noexcept {
    c.map(state == Evidence::Oversize ? 4 : 2);
    if (state == Evidence::Oversize) {
        c.text("original_type_url_bytes");
        c.decimal(raw->type_url.size());
        c.text("original_value_bytes");
        c.decimal(raw->value.size());
    }
    c.text("state");
    c.text(state_name(state));
    c.text("value");
    if (state == Evidence::Retained) {
        c.map(2);
        c.text("type_url");
        c.text(raw->type_url);
        c.text("value");
        c.bytes(raw->value);
        c.end();
    } else
        c.null();
    c.end();
}
inline const char *status_name(Status s) noexcept {
    switch (s) {
    case Status::Success:
        return "success";
    case Status::Error:
        return "error";
    case Status::NotCalled:
        return "not_called";
    default:
        return "unknown";
    }
}
// Complete fixed-schema provider envelope. Failure never publishes its scratch.
template <class R>
bool encode(std::span<std::uint8_t> output, const Request &q, const ResultView<R> &v,
            const Outer &outer, std::size_t &used) noexcept {
    used = 0;
    if (outer.state != "in_progress" && outer.state != "success" && outer.state != "error")
        return false;
    Cbor sm, nm;
    scope(sm, q.source_scope);
    native_input(nm, q.native_request);
    if (!sm.complete() || sm.size() > 4096 || !nm.complete() || nm.size() > 2048)
        return false;
    Evidence rs = Evidence::Absent;
    std::size_t report_size = 0;
    if (v.report) {
        Cbor m;
        report(m, *v.report);
        report_size = m.size();
        rs = !m.complete() || report_size > 8192 ? Evidence::Oversize
             : report_valid(*v.report)           ? Evidence::Retained
                                                 : Evidence::Invalid;
    }
    Evidence cs = Evidence::Absent;
    std::size_t current_size = 0;
    if (outer.current) {
        Cbor m;
        source(m, *outer.current);
        current_size = m.size();
        cs = current_size > 4096 ? Evidence::Oversize
             : utf8(outer.current->program_id) && utf8(outer.current->program_path) &&
                     utf8(outer.current->file_id) && utf8(outer.current->binding_id)
                 ? Evidence::Retained
                 : Evidence::Invalid;
    }
    const auto raw = raw_state(v.raw);
    const bool complete =
        allocated(v.status, 3) && !v.unretained_sdk_details && retained(rs) && retained(cs) &&
        retained(raw) && retained(text_state(v.code, 256)) &&
        retained(text_state(v.message, 2048)) && retained(text_state(v.details_error, 2048)) &&
        retained(text_state(outer.code, 256)) && retained(text_state(outer.message, 2048));
    const auto classified =
        classify(rs == Evidence::Retained ? v.report : nullptr, q.native_request, v.status,
                 v.invoked, v.code.value_or(""), v.raw.has_value(),
                 v.details_error && !v.details_error->empty(), complete);
    Cbor c(output);
    c.map(7);
    c.text("authority_state");
    c.text(v.invoked ? "suspended_revalidation_required" : "unknown");
    c.text("dispatch");
    c.map(1);
    c.text("sdk_method_invoked");
    c.boolean(v.invoked);
    c.end();
    c.text("native_outcome");
    c.text(outcome_name(classified));
    c.text("origin");
    origin(c, q);
    c.text("outer");
    c.map(4);
    c.text("code");
    text_evidence(c, outer.code, 256);
    c.text("current_source");
    if (cs == Evidence::Retained) {
        c.map(2);
        c.text("state");
        c.text("retained");
        c.text("value");
        source(c, *outer.current);
        c.end();
    } else if (cs == Evidence::Oversize) {
        c.map(3);
        c.text("original_bytes");
        c.decimal(current_size);
        c.text("state");
        c.text(state_name(cs));
        c.text("value");
        c.null();
        c.end();
    } else
        empty_evidence(c, cs);
    c.text("message");
    text_evidence(c, outer.message, 2048);
    c.text("state");
    c.text(outer.state);
    c.end();
    c.text("upstream");
    c.map(8);
    c.text("code");
    text_evidence(c, v.code, 256);
    c.text("details_error");
    text_evidence(c, v.details_error, 2048);
    c.text("message");
    text_evidence(c, v.message, 2048);
    c.text("raw_error_details");
    raw_evidence(c, v.raw, raw);
    c.text("raw_success");
    empty_evidence(c, Evidence::NotExposed);
    c.text("report");
    c.map(rs == Evidence::Oversize ? 3 : 2);
    if (rs == Evidence::Oversize) {
        c.text("original_bytes");
        c.decimal(report_size);
    }
    c.text("state");
    c.text(state_name(rs));
    c.text("value");
    if (rs == Evidence::Retained)
        report(c, *v.report);
    else
        c.null();
    c.end();
    c.text("retention_complete");
    c.boolean(complete);
    c.text("status");
    c.text(status_name(v.status));
    c.end();
    c.text("version");
    c.text(result_namespace);
    c.end();
    if (!c.complete() || c.size() > capacity)
        return false;
    used = c.size();
    return true;
}

// Local publication only: no normal-result adoption, executor or HTTP guarantee.
// Caller serializes access and keeps the validated original Request alive/const.
// After SDK observation, outer updates must use the same alive, unmoved and
// unchanged original SDK holder/view. This is not an arbitrary evidence-replace
// API; preventing a fresh UNKNOWN view replacing a known report belongs to the
// actual coordinator's custody contract and tests.
class PreparedCarrier {
    xsql::experimental::PreparedStatementFrame frame_;
    xsql::experimental::PreparedOpaqueWriter writer_;
    std::array<std::uint8_t, capacity> scratch_{}, attempted_{};
    const Request *original_ = nullptr;
    std::size_t attempted_size_ = 0;
    bool entered_ = false;

  public:
    bool prepare(const Request &q, const xsql::StatementExtensions *baseline = nullptr) noexcept {
        if (original_)
            return false;
        try {
            detail::validate(q);
        } catch (...) {
            return false;
        }
        ResultView<> initial, attempt;
        attempt.status = Status::Unknown;
        attempt.invoked = true;
        std::size_t initial_size = 0;
        if (!encode(scratch_, q, initial, {}, initial_size) ||
            !encode(attempted_, q, attempt, {}, attempted_size_))
            return false;
        using S = xsql::experimental::PreparedStatus;
        if ((baseline ? frame_.initialize(*baseline) : frame_.initialize()) != S::ok ||
            frame_.prepare_opaque(result_namespace, capacity, {scratch_.data(), initial_size}) !=
                S::ok ||
            frame_.arm(result_namespace, writer_) != S::ok)
            return false;
        original_ = &q;
        return true;
    }
    bool before_sdk() noexcept {
        using S = xsql::experimental::PreparedStatus;
        if (!original_ || entered_ ||
            frame_.outcome() != xsql::experimental::PreparedOuterOutcome::running ||
            writer_.begin_dispatch() != S::ok)
            return false;
        if (writer_.publish({attempted_.data(), attempted_size_}) != S::ok)
            return false;
        entered_ = true;
        return true;
    }
    // Emergency accounting after a dispatcher violated its hook contract.
    // This records possible entry only, supplies NO pre-entry proof and never
    // authorizes another call. The coordinator must quarantine its authority.
    bool note_unobserved_dispatch() noexcept { return before_sdk(); }
    template <class R> bool publish(const ResultView<R> &result, const Outer &outer = {}) noexcept {
        if (!original_ || result.invoked != entered_)
            return false;
        std::size_t used = 0;
        if (!encode(scratch_, *original_, result, outer, used))
            return false;
        return writer_.publish({scratch_.data(), used}) == xsql::experimental::PreparedStatus::ok;
    }
    bool finish() noexcept { return writer_.finish() == xsql::experimental::PreparedStatus::ok; }
    template <class Executor> auto run(Executor &&exec) noexcept {
        return frame_.run(std::forward<Executor>(exec));
    }
    const xsql::json *extensions() const noexcept { return frame_.extensions(); }
    auto state() const noexcept { return frame_.slot_state(result_namespace); }
    auto outcome() const noexcept { return frame_.outcome(); }
    // Available only with a shared core that supports terminal frozen handoff.
    template<class Token, class Frame = xsql::experimental::PreparedStatementFrame>
    auto freeze(Token& token) noexcept { return static_cast<Frame&>(frame_).freeze(token); }
};
} // namespace ghidrasql::function_annotation::wire
