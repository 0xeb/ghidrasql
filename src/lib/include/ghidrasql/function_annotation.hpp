// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
// See LICENSE.
#pragma once

#include <ghidrasql/source.hpp>

namespace ghidrasql::function_annotation {
class RetainedObservation;

inline constexpr const char* kProfile = "programdb.function.no_return.shared.p1";
inline constexpr const char* kNativeCapability = "functions.no_return.guarded.shared.v1";

struct Context {
    std::string binding_id;
    std::optional<std::uint64_t> modification_number;
};
struct Entry {
    std::string address_space_name;
    std::optional<std::uint64_t> entry_address;
};
struct ProviderContext {
    std::string program_id, revision, source_id;
    std::optional<std::string> guard_token;
};
struct SourceScope {
    SourceFreshnessToken expected_source;
    ProviderContext provider_context;
};
struct NativeRequest {
    Context expected_context;
    Entry target;
    std::optional<std::uint64_t> expected_symbol_id;
    std::string profile_id = kProfile;
    std::optional<bool> desired_no_return, expected_no_return;
};
struct Request {
    std::string correlation_id;
    SourceScope source_scope;
    NativeRequest native_request;
};

// Allocated p1 values. Presence is independent of false, zero and enum UNKNOWN.
enum class Coverage { Unknown = 0, NotRequested = 1, Complete = 2, UnavailableProfile = 3 };
enum class Observation { Unobserved = 0, Present = 1, Absent = 2 };
enum class Postcondition { Unobserved = 0, Satisfied = 1, Mismatched = 2 };
enum class Completion { Unknown = 0, NotEntered = 1, PendingShared = 2, FinalizedShared = 3 };
enum class Outcome {
    Unknown = 0, UnchangedObserved = 1, ChangedFinalized = 2,
    RejectedBeforeMutation = 3, CancelledBeforeDecision = 4,
    Unconfirmed = 5, PartialOrUnknown = 6
};
enum class Reason {
    Unknown = 0, InvalidRequest = 1, ProfileUnsupported = 2, UnmappedTarget = 3,
    MissingExactTarget = 4, ContextMismatch = 5, IdMismatch = 6,
    ExpectedValueMismatch = 7, OutgoingThunk = 8, IncomingDependency = 9,
    CoverageUnavailable = 10, LimitExceeded = 11, Busy = 12,
    InconsistentState = 13, Cancelled = 14, NativeFailure = 15,
    PostconditionFailed = 16, CompletionUnconfirmed = 17
};
enum class Cancellation {
    Unknown = 0, NotObservedAtDecision = 1, HonoredBeforeDecision = 2, DeferredAfterDecision = 3
};
enum class Analysis { Unknown = 0, NotAwaited = 1 };
struct Subject {
    Entry entry;
    std::optional<std::uint64_t> symbol_id;
};
struct Checks {
    Coverage identity_profile = Coverage::Unknown;
    Coverage dependency_admission = Coverage::Unknown;
    Coverage prior_annotation = Coverage::Unknown;
    Coverage postcondition = Coverage::Unknown;
};
struct Report {
    std::optional<std::string> profile_id;
    std::optional<Context> validated_context, observed_context;
    std::optional<Subject> subject, effective_owner;
    std::optional<bool> before_no_return, mutation_started, observed_no_return;
    Observation observation = Observation::Unobserved;
    std::optional<std::uint64_t> observed_function_id;
    Postcondition postcondition = Postcondition::Unobserved;
    std::optional<Checks> checks;
    Completion completion = Completion::Unknown;
    Outcome outcome = Outcome::Unknown;
    Reason reason = Reason::Unknown;
    Cancellation cancellation = Cancellation::Unknown;
    Analysis analysis = Analysis::Unknown;
};
struct RawErrorDetails {
    std::string type_url;
    std::vector<std::uint8_t> value;
};
enum class Status { NotCalled, Success, Error, Unknown };
struct Result {
    // RetainedSdk providers install this before the observer hook. The ordinary
    // coordinator pins the exact owner independently of subsequent DTO changes.
    std::shared_ptr<const RetainedObservation> original_observation;
    // In RetainedSdk mode an admitted observation is exclusive. These DTO
    // fields are pre-entry diagnostics, never an unexposed-SDK fallback.
    Status status = Status::NotCalled;
    // Set immediately before invoking the typed SDK, not at callback entry.
    // This does not prove an RPC, setter, independent commit or save occurred.
    bool sdk_method_invoked = false;
    std::string code, message;
    std::optional<Report> report;
    std::optional<RawErrorDetails> raw_error_details;
    std::optional<std::string> details_error;
    // The current SDK exposes no original success bytes. Never reconstruct them
    // from a normalized report. Freshness after return is separate evidence.
};

// Borrowed synchronously by an explicitly opted-in dispatcher. Invoke exactly
// once, after fallible admission/argument preparation and immediately before
// upstream entry. A false return forbids entry. Never retain or reenter it.
// Success records possible entry, not RPC receipt or native completion.
class ExecutionObserver {
public:
    virtual ~ExecutionObserver() = default;
    virtual bool before_sdk() noexcept = 0;
};

} // namespace ghidrasql::function_annotation
