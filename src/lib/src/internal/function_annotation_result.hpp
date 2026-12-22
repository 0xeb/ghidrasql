// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#pragma once
#include "function_annotation_cbor.hpp"
#include <ghidrasql/function_annotation.hpp>

namespace ghidrasql::function_annotation::wire {
template <class T> constexpr int number(T value) noexcept { return static_cast<int>(value); }
template <class E> bool allocated(E value, int maximum) noexcept {
    return number(value) >= 0 && number(value) <= maximum;
}
inline bool native_text(std::string_view value, std::size_t cap) noexcept {
    if (value.empty() || value.size() > cap || !utf8(value))
        return false;
    // Native p1 uses Java String.isBlank/Character.isWhitespace, which excludes
    // NBSP, NEL, figure space and narrow NBSP. Preserve all identity bytes.
    for (std::size_t i = 0; i < value.size();) {
        std::uint32_t cp = static_cast<unsigned char>(value[i++]);
        if (cp >= 0x80) {
            unsigned n = cp < 0xe0 ? 1 : cp < 0xf0 ? 2 : 3;
            cp &= n == 1 ? 31 : n == 2 ? 15 : 7;
            while (n--)
                cp = (cp << 6) | (static_cast<unsigned char>(value[i++]) & 63);
        }
        const bool blank = (cp >= 9 && cp <= 13) || (cp >= 0x1c && cp <= 0x20) || cp == 0x1680 ||
                           (cp >= 0x2000 && cp <= 0x2006) || (cp >= 0x2008 && cp <= 0x200a) ||
                           cp == 0x2028 || cp == 0x2029 || cp == 0x205f || cp == 0x3000;
        if (!blank)
            return true;
    }
    return false;
}
template <class T> bool context_valid(const T &c) noexcept {
    return native_text(c.binding_id, 1024) && c.modification_number.has_value();
}
template <class T> bool subject_valid(const T &s) noexcept {
    return native_text(s.entry.address_space_name, 256) && s.entry.entry_address.has_value() &&
           s.symbol_id.has_value();
}
template <class A, class B> bool same_context(const A &a, const B &b) noexcept {
    return a.binding_id == b.binding_id && a.modification_number == b.modification_number;
}
template <class A, class B> bool same_entry(const A &a, const B &b) noexcept {
    return a.address_space_name == b.address_space_name && a.entry_address == b.entry_address;
}
template <class R> bool report_valid(const R &r) noexcept {
    if (!allocated(r.observation, 2) || !allocated(r.postcondition, 2) ||
        !allocated(r.completion, 3) || !allocated(r.outcome, 6) || !allocated(r.reason, 17) ||
        !allocated(r.cancellation, 3) || !allocated(r.analysis, 1))
        return false;
    if (r.profile_id && *r.profile_id != kProfile)
        return false;
    if ((r.validated_context && !context_valid(*r.validated_context)) ||
        (r.observed_context && !context_valid(*r.observed_context)) ||
        (r.subject && !subject_valid(*r.subject)) ||
        (r.effective_owner && !subject_valid(*r.effective_owner)))
        return false;
    if ((r.subject || r.effective_owner) && !r.validated_context)
        return false;
    if (r.checks &&
        (!allocated(r.checks->identity_profile, 3) ||
         !allocated(r.checks->dependency_admission, 3) ||
         !allocated(r.checks->prior_annotation, 3) || !allocated(r.checks->postcondition, 3)))
        return false;
    if (number(r.observation) == 0) {
        if (r.observed_context || r.observed_no_return.has_value() || r.observed_function_id)
            return false;
    } else if (!r.observed_context ||
               (number(r.observation) == 1) != r.observed_function_id.has_value() ||
               (number(r.observation) == 1) != r.observed_no_return.has_value())
        return false;
    if (r.validated_context && r.observed_context &&
        r.validated_context->binding_id != r.observed_context->binding_id)
        return false;
    if (r.mutation_started == true && number(r.completion) == 1)
        return false;
    if (number(r.cancellation) == 2 && r.mutation_started != false)
        return false;
    if ((number(r.outcome) == 3 || number(r.outcome) == 4) && r.mutation_started != false)
        return false;
    if ((number(r.outcome) == 5 || number(r.outcome) == 6) && r.mutation_started != true)
        return false;
    if (number(r.outcome) == 5 && number(r.completion) != 0 && number(r.completion) != 2)
        return false;
    return true;
}
template <class R> bool complete_observation(const R &r) noexcept {
    return report_valid(r) && r.profile_id == kProfile && r.validated_context &&
           r.observed_context && r.subject && r.effective_owner &&
           same_entry(r.subject->entry, r.effective_owner->entry) &&
           r.subject->symbol_id == r.effective_owner->symbol_id && r.before_no_return.has_value() &&
           r.mutation_started.has_value() && r.observed_no_return.has_value() &&
           number(r.observation) == 1 && r.observed_function_id == r.subject->symbol_id &&
           number(r.postcondition) == 1 && number(r.analysis) == 1 &&
           (number(r.cancellation) == 1 || number(r.cancellation) == 3) && r.checks &&
           number(r.checks->identity_profile) == 2 && number(r.checks->dependency_admission) == 2 &&
           number(r.checks->prior_annotation) == 2 && number(r.checks->postcondition) == 2;
}
template <class R> bool matches(const R &r, const NativeRequest &q) noexcept {
    return q.profile_id == kProfile && q.desired_no_return.has_value() && r.validated_context &&
           r.subject && same_context(*r.validated_context, q.expected_context) &&
           same_entry(r.subject->entry, q.target) &&
           (!q.expected_symbol_id || q.expected_symbol_id == r.subject->symbol_id) &&
           (!q.expected_no_return || q.expected_no_return == r.before_no_return) &&
           q.desired_no_return == r.observed_no_return;
}
template <class R> bool success_report(const R &r, const NativeRequest &q) noexcept {
    if (!complete_observation(r) || !matches(r, q) || number(r.reason) != 0)
        return false;
    return (number(r.outcome) == 1 && r.mutation_started == false && number(r.completion) == 1 &&
            r.before_no_return == r.observed_no_return &&
            same_context(*r.validated_context, *r.observed_context)) ||
           (number(r.outcome) == 2 && r.mutation_started == true && number(r.completion) == 3 &&
            r.before_no_return != r.observed_no_return);
}
template <class R>
Outcome classify(const R *r, const NativeRequest &q, Status status, bool invoked,
                 std::string_view code, bool raw_error, bool details_error,
                 bool complete) noexcept {
    if (!complete || !invoked || !r || !report_valid(*r) || details_error)
        return Outcome::Unknown;
    if (status == Status::Success)
        return code.empty() && !raw_error && success_report(*r, q)
                   ? static_cast<Outcome>(number(r->outcome))
                   : Outcome::Unknown;
    if (status != Status::Error || code.empty() || number(r->outcome) == 1 ||
        number(r->outcome) == 2)
        return Outcome::Unknown;
    if ((r->validated_context && !same_context(*r->validated_context, q.expected_context)) ||
        (r->subject && !same_entry(r->subject->entry, q.target)) ||
        (r->effective_owner && !same_entry(r->effective_owner->entry, q.target)) ||
        (r->subject && r->effective_owner &&
         r->subject->symbol_id != r->effective_owner->symbol_id))
        return Outcome::Unknown;
    if (number(r->outcome) == 3 && r->mutation_started == false && number(r->cancellation) != 2 &&
        number(r->reason) != 14 && code != "cancelled")
        return Outcome::RejectedBeforeMutation;
    if (number(r->outcome) == 4 && r->mutation_started == false && code == "cancelled" &&
        number(r->reason) == 14 && number(r->cancellation) == 2)
        return Outcome::CancelledBeforeDecision;
    if (number(r->outcome) == 5 && code == "access_conflict" && number(r->reason) == 17 &&
        complete_observation(*r) && matches(*r, q) && r->before_no_return != r->observed_no_return)
        return Outcome::Unconfirmed;
    if (number(r->outcome) == 6 && r->mutation_started == true && number(r->completion) != 1)
        return Outcome::PartialOrUnknown;
    return Outcome::Unknown;
}
inline const char *outcome_name(Outcome value) noexcept {
    switch (value) {
    case Outcome::UnchangedObserved:
        return "unchanged_observed";
    case Outcome::ChangedFinalized:
        return "changed_finalized";
    case Outcome::RejectedBeforeMutation:
        return "rejected_before_mutation";
    case Outcome::CancelledBeforeDecision:
        return "cancelled_before_decision";
    case Outcome::Unconfirmed:
        return "unconfirmed";
    case Outcome::PartialOrUnknown:
        return "partial_or_unknown";
    default:
        return "unknown";
    }
}
} // namespace ghidrasql::function_annotation::wire
