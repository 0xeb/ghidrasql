// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#pragma once
#include "function_annotation_carrier.hpp"
#include <ghidrasql/function_annotation_observation.hpp>
#include <libghidra/models.hpp>
#include <libghidra/status.hpp>
#include <memory>
#include <type_traits>

namespace ghidrasql::function_annotation::original {
namespace sdk = libghidra::client;
using SdkResult = sdk::StatusOr<sdk::NoReturnMutationReport>;
inline ContextView context(const sdk::ExpectedProgramContext &value) noexcept {
  return {value.binding_id, value.modification_number};
}
inline SubjectView
subject(const sdk::FunctionAnnotationSubject &value) noexcept {
  return {{value.entry.address_space_name, value.entry.entry_address},
          value.symbol_id};
}
inline ReportView report(const sdk::NoReturnMutationReport &value) noexcept {
  ReportView view;
  if (value.profile_id)
    view.profile_id = *value.profile_id;
  if (value.validated_context)
    view.validated_context = context(*value.validated_context);
  if (value.observed_context)
    view.observed_context = context(*value.observed_context);
  if (value.subject)
    view.subject = subject(*value.subject);
  if (value.effective_owner)
    view.effective_owner = subject(*value.effective_owner);
  view.before_no_return = value.before_no_return;
  view.mutation_started = value.mutation_started;
  view.observed_no_return = value.observed_no_return;
  view.observation = static_cast<Observation>(value.observation);
  view.observed_function_id = value.observed_function_id;
  view.postcondition = static_cast<Postcondition>(value.postcondition);
  if (value.checks)
    view.checks =
        Checks{static_cast<Coverage>(value.checks->identity_profile),
               static_cast<Coverage>(value.checks->dependency_admission),
               static_cast<Coverage>(value.checks->prior_annotation),
               static_cast<Coverage>(value.checks->postcondition)};
  view.completion = static_cast<Completion>(value.completion);
  view.outcome = static_cast<Outcome>(value.outcome);
  view.reason = static_cast<Reason>(value.reason);
  view.cancellation = static_cast<Cancellation>(value.cancellation);
  view.analysis = static_cast<Analysis>(value.analysis);
  return view;
}

class SdkCapture;
// Private provider implementation: no caller can move this owner or replace its
// original result/view. Capture authority is separate from const observation.
class SdkObservation final : public RetainedObservation {
  friend class SdkCapture;
  std::optional<SdkResult> sdk_result_;
  ObservationView observation_;
  bool capture(SdkResult &&value) noexcept {
    static_assert(std::is_nothrow_move_constructible_v<SdkResult>);
    static_assert(std::is_nothrow_move_constructible_v<sdk::Status>);
    static_assert(std::is_nothrow_move_constructible_v<std::any>);
    static_assert(
        std::is_nothrow_move_constructible_v<sdk::NoReturnMutationReport>);
    static_assert(std::is_nothrow_move_constructible_v<sdk::RpcErrorDetails>);
    static_assert(std::is_nothrow_move_assignable_v<ObservationView>);
    if (phase() != ObservationPhase::Admitted || sdk_result_)
      return false;
    sdk_result_.emplace(std::move(value)); // Stable owner BEFORE any borrowing.
    const auto &result = *sdk_result_;
    observation_.status = result.ok()          ? Status::Success
                          : result.status.ok() ? Status::Unknown
                                               : Status::Error;
    observation_.sdk_method_invoked = true;
    observation_.code = result.status.code;
    observation_.message = result.status.message;
    observation_.details_error = result.status.details_error;
    const auto *details =
        result.status.details_as<sdk::NoReturnMutationReport>();
    const auto *exposed = result.value ? &*result.value : details;
    if (exposed)
      observation_.report = report(*exposed);
    observation_.unretained_sdk_details =
        (result.status.details.has_value() && !details) ||
        (result.value && details) || (result.status.ok() && !result.value);
    if (result.status.raw_details) {
      const auto &raw = *result.status.raw_details;
      observation_.raw_error_details = RawDetailsView{
          raw.type_url,
          {reinterpret_cast<const std::uint8_t *>(raw.value.data()),
           raw.value.size()}};
    }
    return expose_once();
  }

public:
  SdkObservation() noexcept = default;
  const ObservationView *exposed_view() const noexcept override {
    return phase() == ObservationPhase::Exposed ? &observation_ : nullptr;
  }
};
class SdkCapture {
  std::shared_ptr<SdkObservation> owner_;

public:
  explicit SdkCapture(std::shared_ptr<SdkObservation> owner) noexcept
      : owner_(std::move(owner)) {}
  SdkCapture(const SdkCapture &) = delete;
  SdkCapture &operator=(const SdkCapture &) = delete;
  SdkCapture(SdkCapture &&) noexcept = default;
  SdkCapture &operator=(SdkCapture &&) = delete;
  ~SdkCapture() {
    if (owner_)
      owner_->abort_unexposed();
  }
  bool capture(SdkResult &&result) noexcept {
    if (!owner_ || !owner_->capture(std::move(result)))
      return false;
    owner_.reset(); // The const witness must be pinned by the caller.
    return true;
  }
};
struct PreparedObservation {
  std::shared_ptr<const RetainedObservation> witness;
  SdkCapture capture;
};
// Fallible preparation only: state and control block exist before SDK entry.
inline PreparedObservation prepare() {
  auto owner = std::make_shared<SdkObservation>();
  return {owner, SdkCapture(std::move(owner))};
}
inline wire::ResultView<ReportView>
view(const ObservationView &observation) noexcept {
  wire::ResultView<ReportView> result;
  result.status = observation.status;
  result.invoked = observation.sdk_method_invoked;
  result.code = observation.code;
  result.message = observation.message;
  result.details_error = observation.details_error;
  result.report = observation.report ? &*observation.report : nullptr;
  if (observation.raw_error_details)
    result.raw = wire::RawView{observation.raw_error_details->type_url,
                               observation.raw_error_details->value};
  result.unretained_sdk_details = observation.unretained_sdk_details;
  return result;
}
} // namespace ghidrasql::function_annotation::original
