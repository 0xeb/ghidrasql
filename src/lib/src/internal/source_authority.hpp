// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#pragma once
#include <ghidrasql/source.hpp>
#include <xsql/json.hpp>
#include <atomic>
#include <limits>
#include <memory>
#include <random>
#include <stdexcept>
#include <type_traits>

namespace ghidrasql {
// SQL lifecycle fence, deliberately separate from native Source7/E. No native
// authorization is inferred from this token or from a successful reservation.
struct SourceAuthority {
    const std::string engine_id;
    std::atomic<std::uint64_t> generation{0};
    std::atomic<bool> occupied{false};
    std::atomic<bool> quarantined{false};
    SourceAuthority() : engine_id(identifier()) {}
    static std::string identifier() {
        std::random_device random;
        std::string result;
        constexpr char digits[] = "0123456789abcdef";
        for (int i = 0; i < 8; ++i) {
            const std::uint32_t value = random();
            for (int j = 0; j < 8; ++j) result += digits[(value >> (j * 4)) & 15];
        }
        return result;
    }
    std::string token(const SourceFreshnessToken& native, std::uint64_t epoch) const {
        return xsql::json{{"version", "sql.source_authority.v1"}, {"engine_id", engine_id},
            {"generation", std::to_string(epoch)}, {"native", {{"binding_id", native.binding_id},
            {"modification_number", std::to_string(static_cast<std::uint64_t>(native.modification_number))}}}}.dump();
    }
    template<class Checkpoint> bool admit(std::uint64_t epoch, Checkpoint&& checkpoint) noexcept {
        static_assert(std::is_nothrow_invocable_r_v<bool, Checkpoint>);
        if (quarantined.load() || epoch == std::numeric_limits<std::uint64_t>::max() || occupied.exchange(true)) return false;
        if (generation.load() != epoch || !checkpoint()) {
            occupied.store(false);
            return false;
        }
        // The occupied slot excludes competing admissions. No generation is
        // exposed/retired until the complete possible-entry checkpoint exists.
        generation.store(epoch + 1);
        return true;
    }
    void quarantine() noexcept {
        occupied.store(true);
        quarantined.store(true);
        const auto epoch = generation.load();
        if (epoch != std::numeric_limits<std::uint64_t>::max()) generation.store(epoch + 1);
    }
    bool available() const noexcept {
        return !occupied.load() && !quarantined.load() && generation.load() != std::numeric_limits<std::uint64_t>::max();
    }
};
struct AuthorityLease {
    std::shared_ptr<SourceAuthority> owner;
    std::uint64_t generation = 0;
    bool valid() const noexcept { return !owner || (!owner->quarantined.load() && owner->generation.load() == generation); }
    void check() const {
        if (!valid()) throw std::runtime_error("source_context_changed: SQL authority generation retired");
    }
};
}
