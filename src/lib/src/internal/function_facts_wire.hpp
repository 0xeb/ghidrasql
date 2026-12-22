// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
// See LICENSE.
#pragma once
#include <ghidrasql/function_facts.hpp>
#include "function_annotation_request.hpp"
#include <array>

namespace ghidrasql::function_facts::detail {
namespace common = function_annotation::detail;
using common::Json;
using common::invalid;
inline bool success_evidence_consistent(const Result& result) noexcept {
    return result.status == Status::Success && result.sdk_method_invoked && result.code.empty() &&
        !result.raw_error_details && (!result.details_error || result.details_error->empty()) &&
        result.source_error_code.empty() && result.source_error_message.empty();
}
inline const char* selector(Group group) {
    switch (group) {
    case Group::Annotations: return "annotations";
    case Group::AbiScalars: return "abi_scalars";
    case Group::FrameExtents: return "frame_extents";
    case Group::SignatureStorage: return "signature_storage";
    default: invalid("unknown function facts group");
    }
}
inline Json groups_json(const std::vector<Group>& groups) {
    Json array = Json::array();
    for (auto group : groups) array.push_back(selector(group));
    return array;
}
inline Json native_json(const NativeRequest& request) {
    return {{"expected_context", {{"binding_id", request.expected_context.binding_id},
                {"modification_number", common::nullable_decimal(request.expected_context.modification_number)}}},
            {"target", {{"address_space_name", request.target.address_space_name},
                {"entry_address", common::nullable_decimal(request.target.entry_address)}}},
            {"expected_symbol_id", common::nullable_decimal(request.expected_symbol_id)},
            {"profile_id", request.profile_id}, {"groups", groups_json(request.groups)},
            {"required_groups", groups_json(request.required_groups)}};
}
inline std::array<bool, 5> group_set(const std::vector<Group>& groups) {
    if (groups.size() > 4) invalid("function facts group limit");
    std::array<bool, 5> seen{};
    for (auto group : groups) {
        const auto value = static_cast<unsigned>(group);
        if (value < 1 || value > 4 || seen[value]) invalid("function facts duplicate or unknown group");
        seen[value] = true;
    }
    return seen;
}
inline void validate(const Request& request) {
    const auto& input = request.native_request;
    const auto requested = group_set(input.groups), required = group_set(input.required_groups);
    if (input.groups.empty()) invalid("function facts requested groups required");
    for (unsigned i = 1; i <= 4; ++i)
        if (required[i] && !requested[i]) invalid("function facts required group not requested");
    if (!common::nonblank(input.expected_context.binding_id, 1024) ||
        !input.expected_context.modification_number || !common::nonblank(input.target.address_space_name, 256) ||
        !input.target.entry_address || input.profile_id != kProfile) invalid("function facts original identity or profile");
    const auto& scope = request.source_scope;
    const auto& source = scope.expected_source;
    const auto& provider = scope.provider_context;
    if (source.binding_id != input.expected_context.binding_id ||
        static_cast<std::uint64_t>(source.modification_number) != *input.expected_context.modification_number)
        invalid("function facts source and native context disagree");
    common::text_budget({source.program_id, source.program_path, source.file_id, source.binding_id,
        provider.program_id, provider.revision, provider.source_id,
        provider.guard_token ? std::string_view(*provider.guard_token) : std::string_view{}}, 4096);
    common::text_budget({input.expected_context.binding_id, input.target.address_space_name, input.profile_id}, 2048);
    const auto encoded_scope = common::scope_json(scope), encoded_native = native_json(input);
    (void)encoded_scope.dump(); (void)encoded_native.dump();
    if (Json::to_cbor(encoded_scope).size() > 4096 || Json::to_cbor(encoded_native).size() > 2048)
        invalid("function facts request component limit");
}
inline std::vector<Group> parse_groups(const Json& value) {
    if (!value.is_array() || value.size() > 4) invalid("function facts group array required");
    std::vector<Group> groups;
    for (const auto& item : value) {
        const auto name = common::text(item);
        bool found = false;
        for (auto group : {Group::Annotations, Group::AbiScalars, Group::FrameExtents, Group::SignatureStorage})
            if (name == selector(group)) { groups.push_back(group); found = true; break; }
        if (!found) invalid("unknown function facts selector");
    }
    (void)group_set(groups);
    return groups;
}
inline Request parse_request(const std::string& wire) {
    const auto json = common::parse_json(wire);
    common::shape(json, {"version", "source_scope", "native_request"});
    if (json.at("version") != "function_facts_request.v1") invalid("function facts request version");
    Request request;
    request.source_scope = common::parse_scope(json.at("source_scope"));
    const auto& native = json.at("native_request");
    common::shape(native, {"expected_context", "target", "expected_symbol_id", "profile_id", "groups", "required_groups"});
    const auto& context = native.at("expected_context");
    const auto& target = native.at("target");
    common::shape(context, {"binding_id", "modification_number"});
    common::shape(target, {"address_space_name", "entry_address"});
    auto& input = request.native_request;
    input.expected_context = {common::text(context.at("binding_id")), common::decimal<std::uint64_t>(context.at("modification_number"))};
    input.target = {common::text(target.at("address_space_name")), common::decimal<std::uint64_t>(target.at("entry_address"))};
    if (!native.at("expected_symbol_id").is_null()) input.expected_symbol_id = common::decimal<std::uint64_t>(native.at("expected_symbol_id"));
    input.profile_id = common::text(native.at("profile_id"));
    input.groups = parse_groups(native.at("groups"));
    input.required_groups = parse_groups(native.at("required_groups"));
    validate(request);
    return request;
}
inline Json context_json(const Context& context) {
    return {{"binding_id", context.binding_id}, {"modification_number", common::nullable_decimal(context.modification_number)}};
}
inline Json subject_json(const Subject& subject) {
    return {{"entry", {{"address_space_name", subject.entry.address_space_name},
                        {"entry_address", common::nullable_decimal(subject.entry.entry_address)}}},
            {"symbol_id", common::nullable_decimal(subject.symbol_id)}};
}
inline Json report_json(const Report& report) {
    Json groups = Json::array();
    for (const auto& group : report.groups) {
        Json annotations = nullptr, abi = nullptr;
        if (group.annotations) annotations = {{"no_return", common::nullable(group.annotations->no_return)}};
        if (group.abi_scalars) {
            const auto& value = *group.abi_scalars;
            abi = {{"raw_stack_purge", common::nullable(value.raw_stack_purge)},
                   {"native_is_valid", common::nullable(value.native_is_valid)}, {"purge_state", static_cast<int>(value.purge_state)},
                   {"custom_variable_storage", common::nullable(value.custom_variable_storage)},
                   {"var_args", common::nullable(value.var_args)},
                   {"calling_convention_name", common::nullable(value.calling_convention_name)},
                   {"signature_source", common::nullable(value.signature_source)}};
        }
        groups.push_back({{"group", static_cast<int>(group.group)}, {"coverage", static_cast<int>(group.coverage)},
                          {"annotations", std::move(annotations)}, {"abi_scalars", std::move(abi)}});
    }
    return {{"profile_id", common::nullable(report.profile_id)},
            {"validated_context", report.validated_context ? context_json(*report.validated_context) : Json(nullptr)},
            {"observed_context", report.observed_context ? context_json(*report.observed_context) : Json(nullptr)},
            {"subject", report.subject ? subject_json(*report.subject) : Json(nullptr)},
            {"effective_owner", report.effective_owner ? subject_json(*report.effective_owner) : Json(nullptr)},
            {"groups", std::move(groups)}, {"reason", static_cast<int>(report.reason)}};
}
inline bool same(const Context& a, const Context& b) {
    return a.binding_id == b.binding_id && a.modification_number == b.modification_number;
}
inline bool same(const Entry& a, const Entry& b) {
    return a.address_space_name == b.address_space_name && a.entry_address == b.entry_address;
}
inline void validate_report(const Report& report, const NativeRequest& request) {
    if (request.profile_id != kProfile || !request.expected_context.modification_number ||
        !request.target.entry_address || !common::nonblank(request.expected_context.binding_id, 1024) ||
        !common::nonblank(request.target.address_space_name, 256) || request.groups.empty())
        invalid("function facts originating request identity");
    if (report.profile_id != kProfile || report.reason != Reason::Unknown ||
        !report.validated_context || !report.observed_context || !report.subject || !report.effective_owner ||
        !same(*report.validated_context, request.expected_context) || !same(*report.observed_context, request.expected_context) ||
        !same(report.subject->entry, request.target) || !same(report.subject->entry, report.effective_owner->entry) ||
        !report.subject->symbol_id || report.subject->symbol_id != report.effective_owner->symbol_id ||
        (request.expected_symbol_id && request.expected_symbol_id != report.subject->symbol_id) || report.groups.size() != 4)
        invalid("function facts originating report identity");
    const auto requested = group_set(request.groups), required = group_set(request.required_groups);
    std::array<bool, 5> seen{};
    for (const auto& group : report.groups) {
        const auto id = static_cast<unsigned>(group.group);
        if (id < 1 || id > 4 || seen[id]) invalid("function facts report group identity");
        seen[id] = true;
        const auto expected = !requested[id] ? Coverage::NotRequested : id <= 2 ? Coverage::Complete : Coverage::UnavailableProfile;
        if (group.coverage != expected || (required[id] && group.coverage != Coverage::Complete))
            invalid("function facts report coverage");
        if (group.coverage != Coverage::Complete) {
            if (group.annotations || group.abi_scalars) invalid("function facts uncovered payload");
        } else if (group.group == Group::Annotations) {
            if (!group.annotations || !group.annotations->no_return.has_value() || group.abi_scalars)
                invalid("function facts incomplete annotations");
        } else {
            if (!group.abi_scalars || group.annotations) invalid("function facts incomplete ABI");
            const auto& abi = *group.abi_scalars;
            if (!abi.raw_stack_purge || !abi.native_is_valid.has_value() || !abi.custom_variable_storage.has_value() ||
                !abi.var_args.has_value() || !abi.calling_convention_name || !abi.signature_source ||
                !common::nonblank(*abi.calling_convention_name, 256) || !common::nonblank(*abi.signature_source, 64) ||
                *abi.native_is_valid != (*abi.raw_stack_purge <= 0xffffff) ||
                abi.purge_state != (*abi.native_is_valid ? PurgeState::Known :
                    *abi.raw_stack_purge == 0x7fffffff ? PurgeState::Unknown : PurgeState::Invalid))
                invalid("function facts inconsistent native ABI");
        }
    }
    const auto json = report_json(report);
    (void)json.dump();
    if (Json::to_cbor(json).size() > 8192) invalid("function facts report component limit");
}
} // namespace ghidrasql::function_facts::detail
