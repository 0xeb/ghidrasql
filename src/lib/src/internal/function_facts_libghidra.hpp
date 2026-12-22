// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
// See LICENSE.
#pragma once
#include <ghidrasql/function_facts.hpp>
#include <libghidra/models.hpp>
#include <libghidra/status.hpp>

namespace ghidrasql::function_facts::native_adapter {
namespace native = libghidra::client;
inline native::GetFunctionFactsRequest request(const NativeRequest& input) {
    native::GetFunctionFactsRequest out;
    out.expected_context = {input.expected_context.binding_id, input.expected_context.modification_number};
    out.target = {input.target.address_space_name, input.target.entry_address};
    out.expected_symbol_id = input.expected_symbol_id;
    out.profile_id = input.profile_id;
    for (auto group : input.groups) out.groups.push_back(static_cast<native::FunctionFactsGroup>(group));
    for (auto group : input.required_groups) out.required_groups.push_back(static_cast<native::FunctionFactsGroup>(group));
    return out;
}
inline Context context(const native::ExpectedProgramContext& input) {
    return {input.binding_id, input.modification_number};
}
inline Subject subject(const native::FunctionAnnotationSubject& input) {
    return {{input.entry.address_space_name, input.entry.entry_address}, input.symbol_id};
}
inline Report report(const native::FunctionFactsReport& input) {
    Report out;
    out.profile_id = input.profile_id;
    if (input.validated_context) out.validated_context = context(*input.validated_context);
    if (input.observed_context) out.observed_context = context(*input.observed_context);
    if (input.subject) out.subject = subject(*input.subject);
    if (input.effective_owner) out.effective_owner = subject(*input.effective_owner);
    out.reason = static_cast<Reason>(input.reason);
    for (const auto& item : input.groups) {
        GroupFacts group;
        group.group = static_cast<Group>(item.group);
        group.coverage = static_cast<Coverage>(item.coverage);
        if (item.annotations) group.annotations = Annotations{item.annotations->no_return};
        if (item.abi_scalars) {
            const auto& abi = *item.abi_scalars;
            group.abi_scalars = AbiScalars{abi.raw_stack_purge, abi.native_is_valid,
                static_cast<PurgeState>(abi.purge_state), abi.custom_variable_storage, abi.var_args,
                abi.calling_convention_name, abi.signature_source};
        }
        out.groups.push_back(std::move(group));
    }
    return out;
}
// Preserve normalized SDK evidence, including error details and their byte type.
// This does not manufacture the original unexposed success envelope.
inline void retain(const native::StatusOr<native::FunctionFactsReport>& input, Result& out) {
    out.report.reset();
    out.raw_error_details.reset();
    out.details_error.reset();
    out.status = input.ok() ? Status::Success : input.status.ok() ? Status::Unknown : Status::Error;
    out.code = input.status.code;
    out.message = input.status.message;
    if (input.ok()) out.report = report(*input.value);
    else if (const auto* typed = input.status.details_as<native::FunctionFactsReport>()) out.report = report(*typed);
    if (input.status.raw_details) {
        const auto& raw = *input.status.raw_details;
        out.raw_error_details = RawErrorDetails{raw.type_url, {raw.value.begin(), raw.value.end()}};
    }
    if (!input.status.details_error.empty()) out.details_error = input.status.details_error;
}
} // namespace ghidrasql::function_facts::native_adapter
