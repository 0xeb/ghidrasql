// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#pragma once
#include "function_annotation_original.hpp"

namespace ghidrasql::function_annotation::original {
struct CaptureFailure {};
// Request/argument preparation and native preflight precede this recipe.
// Production invokes the typed SDK; fault qualification supplies an original
// prebuilt StatusOr. No result/report/diagnostic conversion follows that call.
template<class Invoke> bool call(Result& output, ExecutionObserver* observer, Invoke&& invoke) {
    static_assert(std::is_same_v<std::invoke_result_t<Invoke>, SdkResult>);
    auto prepared = prepare();
    output.original_observation = prepared.witness;
    if (observer ? !observer->before_sdk() : !prepared.witness->try_admit()) {
        prepared.witness->abort_unexposed();
        return false;
    }
    if (prepared.witness->phase() != ObservationPhase::Admitted) {
        prepared.witness->abort_unexposed();
        return false;
    }
    if (!prepared.capture.capture(std::forward<Invoke>(invoke)()))
        throw CaptureFailure{}; // Possible entry; NEVER recast as pre-call refusal.
    return true;
}
}
