// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#pragma once

// Built-in `state_info` (read-only) and `state_kv` (read/write) SQLite virtual
// tables backed by ghidrasql::StateStore (subsystem "kv", schema v1).

#include <functional>
#include <memory>
#include <string>

#include <xsql/database.hpp>
#include <ghidrasql/state_store.hpp>

namespace ghidrasql {

struct StateTablesOptions {
    // Optional dynamic read-only check (e.g. CLI --readonly). Combined with
    // store->read_only(); either being true blocks writes to state_kv.
    std::function<bool()> is_read_only;
    // Optional env-var name checked for dynamic quota overrides.
    std::string max_bytes_env;
};

// Registers `state_info` and `state_kv` virtual tables on `db`.
// When `store` is nullptr (unconfigured):
//   - `state_info` returns one row with configured = 0.
//   - `state_kv` reads return 0 rows; writes fail with "not_supported: state store not configured".
// When `store` is non-null:
//   - Ensures subsystem "kv" (v1) with table `kv_entries` inside `state.sqlite`.
//   - `state_kv` supports SELECT, INSERT, INSERT OR REPLACE, UPDATE, DELETE.
bool register_state_tables(xsql::Database& db,
                           std::shared_ptr<StateStore> store,
                           StateTablesOptions options = {});

} // namespace ghidrasql
