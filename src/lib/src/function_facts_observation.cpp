// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#include "internal/function_facts_observation.hpp"
#include "internal/function_facts_wire.hpp"
#include <algorithm>
#include <stdexcept>

namespace ghidrasql::function_facts::observation {
namespace {
using Json = xsql::json;
[[noreturn]] void invalid() { throw std::invalid_argument("function facts evidence exceeds its encoding profile"); }
void text(const std::string& value, std::size_t limit) {
    if (value.size() > limit) invalid();
    // JSON's strict string encoder validates UTF-8 without rewriting the value.
    (void)Json(value).dump();
}
void bounded(const Json& value, std::size_t depth, std::size_t& nodes) {
    if (++nodes > 4096 || value.is_number_float() || value.is_discarded()) invalid();
    if (value.is_string()) text(value.get_ref<const std::string&>(), kPayloadLimit);
    if (!value.is_structured() || value.is_binary()) return;
    if (depth >= 16) invalid();
    if (value.is_object()) {
        for (auto it = value.begin(); it != value.end(); ++it) {
            if (++nodes > 4096) invalid();
            text(it.key(), kPayloadLimit);
            bounded(it.value(), depth + 1, nodes);
        }
    } else {
        for (const auto& child : value) bounded(child, depth + 1, nodes);
    }
}
Json component(Json value, std::size_t limit) {
    std::size_t nodes = 0;
    bounded(value, 0, nodes);
    if (Json::to_cbor(value).size() > limit) invalid();
    return value;
}
Json source(const std::optional<SourceFreshnessToken>& value) {
    if (!value) return nullptr;
    std::size_t bytes = 0;
    for (const auto* part : {&value->program_id, &value->program_path, &value->file_id, &value->binding_id}) {
        if (part->size() > kSourceLimit - bytes) invalid();
        bytes += part->size();
    }
    return component(function_annotation::detail::source_json(*value), kSourceLimit);
}
void report_inputs(const Report& value) {
    if (value.groups.size() > 4) invalid();
    const auto string = [](const auto& value) { if (value && value->size() > kReportLimit) invalid(); };
    string(value.profile_id);
    for (const auto* context : {&value.validated_context, &value.observed_context})
        if (*context && (*context)->binding_id.size() > kReportLimit) invalid();
    for (const auto* subject : {&value.subject, &value.effective_owner})
        if (*subject && (*subject)->entry.address_space_name.size() > kReportLimit) invalid();
    for (const auto& group : value.groups) if (group.abi_scalars) {
        string(group.abi_scalars->calling_convention_name);
        string(group.abi_scalars->signature_source);
    }
}
const char* admission(FunctionFactsAdmission value) {
    switch (value) {
    case FunctionFactsAdmission::Admitted: return "admitted";
    case FunctionFactsAdmission::SourceFailure: return "source_failure";
    case FunctionFactsAdmission::SourceException: return "source_exception";
    case FunctionFactsAdmission::InvalidReport: return "invalid_report";
    case FunctionFactsAdmission::RowPreparationFailure: return "row_preparation_failure";
    case FunctionFactsAdmission::RequestRejected: return "request_rejected";
    case FunctionFactsAdmission::BeforeSourceRejected: return "before_source_rejected";
    }
    invalid();
}
const char* status(Status value) {
    switch (value) {
    case Status::NotCalled: return "not_called";
    case Status::Success: return "success";
    case Status::Error: return "error";
    case Status::Unknown: return "unknown";
    }
    invalid();
}
std::string base64(const std::vector<std::uint8_t>& value) {
    constexpr char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string output;
    output.reserve(4 * ((value.size() + 2) / 3));
    for (std::size_t i = 0; i < value.size(); i += 3) {
        const auto remaining = value.size() - i;
        const auto bits = (std::uint32_t(value[i]) << 16) |
            (remaining > 1 ? std::uint32_t(value[i + 1]) << 8 : 0) |
            (remaining > 2 ? std::uint32_t(value[i + 2]) : 0);
        output.push_back(alphabet[(bits >> 18) & 63]);
        output.push_back(alphabet[(bits >> 12) & 63]);
        output.push_back(remaining > 1 ? alphabet[(bits >> 6) & 63] : '=');
        output.push_back(remaining > 2 ? alphabet[bits & 63] : '=');
    }
    return output;
}
} // namespace
Json record(std::string_view digest, std::size_t request_bytes, const Result& result,
            FunctionFactsAdmission state) {
    if (digest.size() != 64 || !std::all_of(digest.begin(), digest.end(), [](char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        })) invalid();
    text(result.code, 128); text(result.message, 2048);
    text(result.source_error_code, 128); text(result.source_error_message, 2048);
    if (result.details_error) text(*result.details_error, 2048);
    Json raw = nullptr, report = nullptr;
    if (result.raw_error_details) {
        const auto& details = *result.raw_error_details;
        text(details.type_url, 256);
        if (details.value.size() > 16384) invalid();
        raw = {{"type_url", details.type_url}, {"value", Json::binary(details.value)}};
    }
    if (result.report) {
        report_inputs(*result.report);
        report = component(detail::report_json(*result.report), kReportLimit);
    }
    return {{"request_digest", {{"algorithm", "sha256"}, {"encoding", "sqlite-text-utf8-bytes"},
                {"byte_length", std::to_string(request_bytes)}, {"value", std::string(digest)}}},
            {"admission", admission(state)}, {"sdk_status", status(result.status)},
            {"sdk_method_invoked", result.sdk_method_invoked}, {"sdk_code", result.code},
            {"sdk_message", result.message}, {"source_before", source(result.source_before)},
            {"source_after", source(result.source_after)},
            {"source_error", {{"code", result.source_error_code}, {"message", result.source_error_message}}},
            {"report", std::move(report)}, {"raw_error_details", std::move(raw)},
            {"details_error", function_annotation::detail::nullable(result.details_error)}};
}
Json payload(const std::optional<Json>& observation, bool complete,
             const char* retention_error, std::uint64_t rejected) {
    Json observations = Json::array();
    if (observation) observations.push_back(*observation);
    return {{"retention_complete", complete},
            {"retention_error", retention_error ? Json(retention_error) : Json(nullptr)},
            {"observations", std::move(observations)}, {"rejected_before_source", std::to_string(rejected)}};
}
Json envelope(const Json& value) {
    std::size_t nodes = 0;
    bounded(value, 0, nodes);
    auto bytes = Json::to_cbor(value);
    if (bytes.size() > kPayloadLimit) invalid();
    return {{"version", kNamespace}, {"encoding", "cbor-base64"},
            {"payload_bytes", std::to_string(bytes.size())}, {"payload", base64(bytes)}};
}
} // namespace ghidrasql::function_facts::observation
