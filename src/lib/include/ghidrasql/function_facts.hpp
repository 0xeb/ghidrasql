// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
// See LICENSE.
#pragma once

#include <ghidrasql/function_annotation.hpp>

namespace ghidrasql::function_facts {
inline constexpr const char* kProfile = "programdb.function.scalar.p1";
inline constexpr const char* kNativeCapability = "functions.facts.scalar.v1";
using function_annotation::Context;
using function_annotation::Entry;
using function_annotation::SourceScope;
using function_annotation::Subject;
using function_annotation::Coverage;
using function_annotation::Reason;
using function_annotation::Status;
using function_annotation::RawErrorDetails;

enum class Group { Unknown = 0, Annotations = 1, AbiScalars = 2, FrameExtents = 3, SignatureStorage = 4 };
enum class PurgeState { Unknown = 0, Known = 1, Invalid = 2 };
struct NativeRequest {
    Context expected_context;
    Entry target;
    std::optional<std::uint64_t> expected_symbol_id;
    std::string profile_id = kProfile;
    std::vector<Group> groups, required_groups;
};
struct Request {
    SourceScope source_scope;
    NativeRequest native_request;
};
struct Annotations {
    std::optional<bool> no_return;
};
struct AbiScalars {
    std::optional<std::int32_t> raw_stack_purge;
    std::optional<bool> native_is_valid;
    PurgeState purge_state = PurgeState::Unknown;
    std::optional<bool> custom_variable_storage, var_args;
    std::optional<std::string> calling_convention_name, signature_source;
};
struct GroupFacts {
    Group group = Group::Unknown;
    Coverage coverage = Coverage::Unknown;
    std::optional<Annotations> annotations;
    std::optional<AbiScalars> abi_scalars;
};
struct Report {
    std::optional<std::string> profile_id;
    std::optional<Context> validated_context, observed_context;
    std::optional<Subject> subject, effective_owner;
    std::vector<GroupFacts> groups;
    Reason reason = Reason::Unknown;
};
struct Result {
    Status status = Status::NotCalled;
    bool sdk_method_invoked = false;
    std::string code, message;
    std::optional<Report> report;
    std::optional<RawErrorDetails> raw_error_details;
    std::optional<std::string> details_error;
    // Separate local admission/validation failure from original SDK evidence.
    std::string source_error_code, source_error_message;
    std::optional<SourceFreshnessToken> source_before, source_after;
    // Matching Source polls do not make the seven-field token and native report
    // one locked snapshot, prove absence of ABA or grant future write authority.
};
} // namespace ghidrasql::function_facts
