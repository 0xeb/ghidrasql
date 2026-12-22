// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#pragma once
#include "function_facts_tables.hpp"
#include <xsql/json.hpp>
#include <string_view>

namespace ghidrasql::function_facts::observation {
inline constexpr const char* kNamespace = "functions.facts.forward.v1";
inline constexpr std::size_t kPayloadLimit = 47104;
inline constexpr std::size_t kSourceLimit = 4096;
inline constexpr std::size_t kReportLimit = 8192;
// The digest binds exact SQLite TEXT bytes, including locally rejected text.
xsql::json record(std::string_view digest, std::size_t request_bytes,
                  const Result&, FunctionFactsAdmission);
xsql::json envelope(const xsql::json& payload);
xsql::json payload(const std::optional<xsql::json>& record, bool complete,
                   const char* retention_error, std::uint64_t rejected);
} // namespace ghidrasql::function_facts::observation
