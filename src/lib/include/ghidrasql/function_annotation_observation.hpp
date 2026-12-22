// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#pragma once
#include <atomic>
#include <ghidrasql/function_annotation.hpp>
#include <span>
#include <string_view>

namespace ghidrasql::function_annotation {
struct ContextView {
  std::string_view binding_id;
  std::optional<std::uint64_t> modification_number;
};
struct EntryView {
  std::string_view address_space_name;
  std::optional<std::uint64_t> entry_address;
};
struct SubjectView {
  EntryView entry;
  std::optional<std::uint64_t> symbol_id;
};
struct ReportView {
  std::optional<std::string_view> profile_id;
  std::optional<ContextView> validated_context, observed_context;
  std::optional<SubjectView> subject, effective_owner;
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
struct RawDetailsView {
  std::string_view type_url;
  std::span<const std::uint8_t> value;
};
struct ObservationView {
  Status status = Status::Unknown;
  bool sdk_method_invoked = false;
  std::optional<std::string_view> code, message, details_error;
  // The view owns its nested shallow subviews by value. Their referents must
  // remain alive in the pinned concrete observation owner, without mutation.
  std::optional<ReportView> report;
  std::optional<RawDetailsView> raw_error_details;
  bool unretained_sdk_details = false;
};
enum class ObservationKind { OwnedDto, RetainedSdk };
enum class ObservationPhase { Prepared, Admitted, Exposed, UnexposedTerminal };

// Owners are immovable; control/capture operations on one owner are serialized.
// Release/acquire publication allows observers holding a lifetime pin to read
// immutable exposed data on another thread. It does not permit concurrent abort
// or capture, cancel a native call or attest native worker completion.
class RetainedObservation {
  // The extra terminal state preserves admission history in the SAME atomic
  // transition as phase changes. History means possible entry, never an RPC,
  // native effect or operation completion.
  enum class State { Prepared, Admitted, Exposed, UnexposedTerminal, AbortedAfterAdmission };
  mutable std::atomic<State> state_{State::Prepared};

protected:
  RetainedObservation() noexcept = default;
  bool expose_once() noexcept {
    auto expected = State::Admitted;
    return state_.compare_exchange_strong(expected, State::Exposed,
                                          std::memory_order_release,
                                          std::memory_order_relaxed);
  }

public:
  RetainedObservation(const RetainedObservation &) = delete;
  RetainedObservation &operator=(const RetainedObservation &) = delete;
  RetainedObservation(RetainedObservation &&) = delete;
  RetainedObservation &operator=(RetainedObservation &&) = delete;
  virtual ~RetainedObservation() noexcept = default;
  ObservationPhase phase() const noexcept {
    const auto state = state_.load(std::memory_order_acquire);
    return state == State::AbortedAfterAdmission ? ObservationPhase::UnexposedTerminal :
        static_cast<ObservationPhase>(state);
  }
  bool was_admitted() const noexcept {
    const auto state = state_.load(std::memory_order_acquire);
    return state == State::Admitted || state == State::Exposed || state == State::AbortedAfterAdmission;
  }
  virtual const ObservationView *exposed_view() const noexcept = 0;
  bool try_admit() const noexcept {
    auto expected = State::Prepared;
    return state_.compare_exchange_strong(expected, State::Admitted,
                                          std::memory_order_acq_rel,
                                          std::memory_order_acquire);
  }
  void abort_unexposed() const noexcept {
    auto expected = state_.load(std::memory_order_acquire);
    while (expected == State::Prepared || expected == State::Admitted) {
      const auto terminal = expected == State::Admitted ? State::AbortedAfterAdmission : State::UnexposedTerminal;
      if (state_.compare_exchange_weak(
              expected, terminal,
              std::memory_order_acq_rel, std::memory_order_acquire))
        return;
    }
  }
};
} // namespace ghidrasql::function_annotation
