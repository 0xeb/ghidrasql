// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#pragma once
#include "source_authority.hpp"
#include <ghidrasql/function_annotation_observation.hpp>

namespace ghidrasql {
struct AnnotationAdmission {
    bool admitted = false;
    bool checkpoint_refused = false;
};
// One admission recipe for the ordinary coordinator and bounded publisher.
// Refusal proof is minted only by OUR successful phase admission followed by
// the actual local checkpoint refusing. A failed try_admit cannot mint it.
template<class Checkpoint> AnnotationAdmission admit_annotation(
    SourceAuthority& authority, std::uint64_t generation,
    const std::shared_ptr<const function_annotation::RetainedObservation>& witness,
    Checkpoint&& checkpoint) noexcept {
    static_assert(std::is_nothrow_invocable_r_v<bool, Checkpoint>);
    AnnotationAdmission result;
    result.admitted = authority.admit(generation, [&]() noexcept {
        if (witness && !witness->try_admit()) return false;
        if (checkpoint()) return true;
        result.checkpoint_refused = bool(witness);
        if (witness) witness->abort_unexposed();
        return false;
    });
    if (!result.admitted && witness) witness->abort_unexposed();
    return result;
}
}
