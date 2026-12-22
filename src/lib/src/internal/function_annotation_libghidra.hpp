// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#pragma once
#include "function_annotation_carrier.hpp"
#include <libghidra/models.hpp>
#include <libghidra/status.hpp>

namespace ghidrasql::function_annotation::wire {
// Borrow the original SDK object. Pointer any_cast and string/span views cannot
// allocate; caller retains it unchanged until bounded publication completes.
inline auto
sdk_view(const libghidra::client::StatusOr<libghidra::client::NoReturnMutationReport> &r,
         bool invoked) noexcept {
    using R = libghidra::client::NoReturnMutationReport;
    ResultView<R> v;
    v.status = r.ok() ? Status::Success : Status::Error;
    v.invoked = invoked;
    v.code = r.status.code;
    v.message = r.status.message;
    v.details_error = r.status.details_error;
    const auto *details = r.status.details_as<R>();
    v.report = r.value ? &*r.value : details;
    v.unretained_sdk_details = (r.status.details.has_value() && !details) || (r.value && details);
    if (r.status.raw_details) {
        const auto &raw = *r.status.raw_details;
        v.raw =
            RawView{raw.type_url,
                    {reinterpret_cast<const std::uint8_t *>(raw.value.data()), raw.value.size()}};
    }
    return v;
}
} // namespace ghidrasql::function_annotation::wire
