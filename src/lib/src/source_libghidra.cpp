// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#include <ghidrasql/source.hpp>
#include "internal/mutation_receipts.hpp"
#include "internal/function_facts_wire.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdlib>
#include <cstdint>
#include <iostream>
#include <iterator>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <unordered_map>
#include <unordered_set>
#include <utility>

#ifdef GHIDRASQL_HAS_LIBGHIDRA
#include "internal/function_annotation_original_call.hpp"
#include "internal/function_facts_libghidra.hpp"
#include <libghidra/http.hpp>
#include <xsql/vtable.hpp>
#include <xsql/json.hpp>

#include <cstdlib>

// ---------------------------------------------------------------------------
// Decompiler timeout.
//
// libghidra's DecompileFunctionRequest carries a `timeout_ms` (proto field 3), the C++
// client takes it as a parameter, and the Java side normalises it:
//   normalizeDecompileTimeoutSeconds(ms): ms <= 0 -> 30s, else ceil(ms/1000), CAPPED AT 300s.
//
// Every call site here previously passed a hardcoded 30000, so the 300 s ceiling was
// unreachable and any function needing more than 30 s of decompiler time failed with
// "Exception while decompiling <addr>: process: timeout" and no way to retry harder.
// A single heavily-inlined -O2 translation unit is not exotic; this made the most
// interesting function in such a binary permanently unreadable.
//
// Now overridable via GHIDRASQL_DECOMPILE_TIMEOUT_MS. Default is unchanged at 30000, so
// this is behaviour-preserving unless the operator opts in. Clamped to the Java cap.
static int decompile_timeout_ms() {
    static const int value = [] {
        const char* env = std::getenv("GHIDRASQL_DECOMPILE_TIMEOUT_MS");
        if (env == nullptr || *env == '\0') return 30000;
        char* end = nullptr;
        long parsed = std::strtol(env, &end, 10);
        if (end == env || parsed <= 0) return 30000;   // unparseable -> documented default
        // TWO ceilings, and the lower one is the SQL layer's, not Ghidra's.
        //
        // Ghidra caps the decompiler at 300 s. But `queue_admission_timeout_ms` defaults to
        // 120 s, and a decompile that outlives it makes the QUERY give up while the
        // decompiler keeps running: /query returns an EMPTY BODY (the wedged-worker
        // signature), /health/deep goes 503, and an orphaned `decompile` child is left
        // burning 100% of a core until something kills it.
        //
        // Verified the hard way: 300000 here turned a clean "process: timeout" at 30 s into
        // a wedged server plus a runaway child. Raising this past the admission timeout
        // makes the failure mode strictly WORSE, not longer.
        //
        // So clamp to just under the admission timeout by default. To go higher you must
        // also raise the SQL side, and opting into that is deliberate:
        //     SELECT setting_set('queue_admission_timeout_ms', 280000);
        constexpr int kGhidraCapMs = 300000;
        constexpr int kSafeVsAdmissionMs = 110000;   // < the 120 s default admission timeout
        const char* unsafe = std::getenv("GHIDRASQL_DECOMPILE_TIMEOUT_UNSAFE");
        const int ceiling = (unsafe != nullptr && *unsafe != '\0') ? kGhidraCapMs
                                                                   : kSafeVsAdmissionMs;
        if (parsed > ceiling) return ceiling;
        return static_cast<int>(parsed);
    }();
    return value;
}
#endif

namespace ghidrasql {

#ifdef GHIDRASQL_HAS_LIBGHIDRA
class LibGhidraSource final : public Source {
    inline static thread_local std::unordered_map<const LibGhidraSource*,
        libghidra::client::ExpectedProgramContext> expected_contexts_;
public:
    static constexpr std::uint64_t kAllAddressesMin = 0;
    static constexpr std::uint64_t kAllAddressesMax = std::numeric_limits<std::uint64_t>::max();

    function_annotation::ObservationKind function_annotation_observation_kind() const noexcept override {
        return function_annotation::ObservationKind::RetainedSdk;
    }
    bool supports_prepared_function_no_return() const override {
        std::lock_guard<std::mutex> lock(mu_);
        return annotation_bound_locked(); // Metadata only: no initialization, discovery or RPC.
    }
    bool supports_function_no_return() const override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!annotation_bound_locked()) {
            last_error_ = options_.read_only ? "not_supported: SQL source is read-only" :
                "not_supported: explicit active read binding required for guarded NoReturn";
            return false;
        }
        const auto status = annotation_readiness_locked();
        if (!status.ok()) {
            last_error_ = "NoReturn readiness [" + status.code + "]: " + status.message;
            return false;
        }
        last_error_.clear();
        return true;
    }
    void set_function_no_return(const function_annotation::Request& request,
                               function_annotation::Result& result,
                               function_annotation::ExecutionObserver* observer = nullptr) override {
        namespace fa = function_annotation;
        result = {};
        std::lock_guard<std::mutex> lock(mu_);
        const auto refuse = [&](const std::string& code, const std::string& message) {
            // Readiness/freshness RPC failure precedes the typed mutator. Do not
            // mislabel its diagnostics as a mutation SDK Error/report.
            result.code = code; result.message = message;
            last_error_ = code + ": " + message;
        };
        if (!annotation_bound_locked()) {
            refuse("not_supported", options_.read_only ? "SQL source is read-only" :
                "explicit active read binding required for guarded NoReturn"); return;
        }
        try { fa::detail::validate(request); }
        catch (const std::invalid_argument& error) { refuse("invalid_argument", error.what()); return; }
        if (!request.native_request.expected_symbol_id || !request.native_request.expected_no_return) {
            refuse("invalid_argument", "explicit original ID and prior boolean required"); return;
        }
        // Dedicated no-open path. Neither freshness nor writable/open Source
        // helpers may be called here, even with auto_open_program=false.
        auto revision = client_.GetRevision();
        if (!revision.ok()) {
            annotation_binding_.reset();
            refuse(revision.status.code, revision.status.message); return;
        }
        if (revision_token(*revision.value) != request.source_scope.expected_source) {
            annotation_binding_.reset();
            refuse("source_context_changed", "original full Source changed before guarded NoReturn"); return;
        }
        auto readiness = annotation_readiness_locked();
        if (!readiness.ok()) { refuse(readiness.code, readiness.message); return; }
        const auto& input = request.native_request;
        libghidra::client::SetFunctionNoReturnRequest native;
        native.expected_context = {input.expected_context.binding_id, input.expected_context.modification_number};
        native.target = {input.target.address_space_name, input.target.entry_address};
        native.expected_symbol_id = input.expected_symbol_id;
        native.profile_id = input.profile_id;
        native.desired_no_return = input.desired_no_return;
        native.expected_no_return = input.expected_no_return;
        last_error_.clear();
        if (!fa::original::call(result, observer, [&]() { return client_.SetFunctionNoReturn(native); }))
            refuse("access_conflict", "pre-entry observer refused guarded NoReturn");
        // SDK return, error/Any and throw paths retain their ORIGINAL owner.
        // No allocating diagnostics, DTO conversion or last_error copy here.
    }

    bool request_cancel() const override {
        // Deliberately do not take mu_: the query thread can hold it while
        // blocked inside an RPC. HttpClient::Cancel uses a dedicated control
        // connection and is safe to call concurrently with that RPC.
        return client_.Cancel().ok();
    }
    bool supports_function_index() const override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        const auto capabilities = client_.GetCapabilities();
        if (!ok_or_record_error_locked(capabilities, "GetCapabilities")) return false;
        last_error_.clear();
        return std::any_of(capabilities.value->begin(), capabilities.value->end(), [](const auto& capability) {
            return capability.id == "session.revision.read_lock.v1" && capability.status == "ready";
        });
    }

    bool supports_function_facts() const override {
        std::lock_guard<std::mutex> lock(mu_);
        // Discovery must not open a program or collapse operational errors into
        // an absent profile. Per-call typed SDK admission remains independent.
        const auto capabilities = client_.GetCapabilities();
        if (!capabilities.ok() && capabilities.status.code == "not_supported") {
            last_error_.clear();
            return false;
        }
        if (!capabilities.ok()) {
            last_error_ = "GetCapabilities for scalar facts failed [" + capabilities.status.code +
                "]: " + capabilities.status.message;
            throw std::runtime_error(last_error_);
        }
        last_error_.clear();
        const libghidra::client::Capability* match = nullptr;
        for (const auto& capability : *capabilities.value) {
            if (capability.id != function_facts::kNativeCapability) continue;
            if (match) return false;
            match = &capability;
        }
        return match && match->status == "ready";
    }

    bool read_function_facts(const function_facts::Request& request,
                             function_facts::Result& result) const override {
        result = {};
        std::lock_guard<std::mutex> lock(mu_);
        const auto fail = [&](const char* code, const std::string& message) {
            result.source_error_code = code;
            result.source_error_message = message;
            last_error_ = std::string(code) + ": " + message;
            return false;
        };
        try {
            function_facts::detail::validate(request);
        } catch (const std::invalid_argument&) {
            return fail("invalid_argument", "Invalid scalar function facts request");
        } catch (const function_facts::detail::Json::exception&) {
            return fail("invalid_argument", "Invalid scalar function facts text");
        }
        // The typed SDK owns the authoritative per-call capability gate. A
        // discovery bool would collapse degraded into unsupported and lose the
        // SDK's access_conflict/operational diagnostics. It may reject locally
        // without a Facts RPC; the invocation marker refers to the typed method.
        if (!ensure_session_open_locked()) return fail("source_unavailable", last_error_);
        auto before = client_.GetRevision();
        if (!ok_or_record_error_locked(before, "GetRevision before scalar facts"))
            return fail("source_unavailable", last_error_);
        result.source_before = revision_token(*before.value);
        if (*result.source_before != request.source_scope.expected_source)
            return fail("context_mismatch", "Original Source context no longer matches");
        if (xsql::vtab_interrupted()) return fail("cancelled", "Scalar function facts read was interrupted");
        const auto input = function_facts::native_adapter::request(request.native_request);
        trace_rpc_locked("GetFunctionFacts");
        result.status = function_facts::Status::Unknown;
        result.sdk_method_invoked = true;
        const auto upstream = client_.GetFunctionFacts(input);
        function_facts::native_adapter::retain(upstream, result);
        if (result.status != function_facts::Status::Success) {
            last_error_ = result.code.empty() ? "unknown: scalar function facts SDK outcome" :
                result.code + ": " + result.message;
            return false;
        }
        if (!function_facts::detail::success_evidence_consistent(result))
            return fail("invalid_data", "Scalar facts success has contradictory SDK evidence");
        try {
            if (!result.report) return fail("invalid_data", "Scalar function facts report is absent");
            function_facts::detail::validate_report(*result.report, request.native_request);
        } catch (const std::invalid_argument&) {
            return fail("invalid_data", "Invalid originating scalar function facts report");
        } catch (const function_facts::detail::Json::exception&) {
            return fail("invalid_data", "Invalid scalar function facts report text");
        }
        auto after = client_.GetRevision();
        if (!ok_or_record_error_locked(after, "GetRevision after scalar facts"))
            return fail("source_unavailable", last_error_);
        result.source_after = revision_token(*after.value);
        if (*result.source_after != request.source_scope.expected_source)
            return fail("context_mismatch", "Source context changed around scalar function facts read");
        last_error_.clear();
        return true;
    }

    bool supports_feature(const std::string& id) const override {
        std::lock_guard<std::mutex> lock(mu_);
        return supports_feature_locked(id);
    }
    bool supports_feature_locked(const std::string& id) const {
        if (!ensure_session_open_locked()) return false;
        if (id == "primary_symbols.point.v1") { last_error_.clear(); return true; }
        auto capabilities = client_.GetCapabilities();
        if (!ok_or_record_error_locked(capabilities, "GetCapabilities")) return false;
        last_error_.clear();
        return std::any_of(capabilities.value->begin(), capabilities.value->end(), [&](const auto& feature) {
            return feature.id == id && feature.status == "ready";
        });
    }
    bool read_primary_symbol_at(std::int64_t address, std::vector<model::SymbolRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        auto before = client_.GetRevision();
        if (!ok_or_record_error_locked(before, "GetRevision")) return false;
        if (!before.value->program_id) { last_error_ = "not_loaded: no active program"; return false; }
        trace_rpc_locked("GetSymbol");
        auto result = client_.GetSymbol(to_u64(address));
        if (!ok_or_record_error_locked(result, "GetSymbol")) return false;
        if (result.value->symbol) {
            const auto& symbol = *result.value->symbol;
            if (symbol.address != to_u64(address) || !symbol.is_primary || symbol.is_external) {
                last_error_ = "invalid_data: primary symbol identity mismatch"; return false;
            }
            out.push_back(map_symbol(symbol));
        }
        return verify_metadata_revision_locked(*before.value, out);
    }
    bool read_memory_block_at(std::int64_t address, const std::optional<std::string>& space,
                              std::vector<model::MemoryBlockRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        auto active = client_.GetRevision();
        if (!ok_or_record_error_locked(active, "GetRevision")) return false;
        if (!active.value->program_id) { last_error_ = "not_loaded: no active program"; return false; }
        // HttpClient negotiates memory.block_lookup.v1 before sending the
        // filtered RPC and preserves degraded/no-program and operational errors.
        libghidra::client::RevisionResponse before;
        if (!load_program_metadata_locked(before)) return false;
        trace_rpc_locked("ListMemoryBlocks point");
        auto result = client_.ListMemoryBlocks(1, 0, libghidra::client::MemoryBlockLookup{to_u64(address), space});
        if (!ok_or_record_error_locked(result, "ListMemoryBlocks point")) return false;
        if (result.value->blocks.size() > 1) { last_error_ = "invalid_data: oversized block point response"; return false; }
        const auto expected_space = space ? space : opened_program_->default_address_space
            ? std::optional<std::string>(opened_program_->default_address_space->name) : std::nullopt;
        for (const auto& block : result.value->blocks) {
            if (!expected_space || !block.address_space || block.address_space->name != *expected_space ||
                !block.size || block.end_address < block.start_address ||
                block.end_address - block.start_address != block.size - 1 ||
                to_u64(address) < block.start_address || to_u64(address) > block.end_address) {
                last_error_ = "invalid_data: block qualification or containment mismatch"; return false;
            }
            model::MemoryBlockRow row;
            row.start_ea = to_i64(block.start_address); row.end_ea = to_i64(block.start_address + block.size);
            row.name = block.name; row.block_class = block.is_execute ? "CODE" : "DATA";
            row.perm = (block.is_read ? 4 : 0) | (block.is_write ? 2 : 0) | (block.is_execute ? 1 : 0);
            row.bitness = derive_bitness_locked(); row.size = to_i64(block.size);
            row.is_read = block.is_read; row.is_write = block.is_write; row.is_exec = block.is_execute;
            row.is_initialized = block.is_initialized; row.address_space = map_space(*block.address_space);
            out.push_back(std::move(row));
        }
        return verify_metadata_revision_locked(before, out);
    }

    // Full-table decompilation (ListDecompilations) is the single most expensive
    // RPC: every row is a live decompile of one function. A large page means one
    // HTTP request decompiles that many functions server-side and can exceed the
    // client read timeout mid-request -> connection_failed (httplib Read/error 2).
    // This bit a whole class of decompiler-backed surfaces (function_frame_layout,
    // stack_var_layout, pseudocode, decomp tokens/lvars): a bounded query like
    // `SELECT * FROM function_frame_layout LIMIT 5` still triggers a full cache
    // build, and the full build must stay within the timeout. Keeping each page
    // small bounds every single HTTP round-trip and resets the read-timeout window
    // per page, so the full scan completes as many bounded requests instead of one
    // giant one. (SQLite LIMIT is applied after the vtable cache is built, so it
    // cannot shrink this work; the fix is bounding the per-request cost.)
    static constexpr int kDecompilationPageSize = 16;

    explicit LibGhidraSource(LibGhidraSourceOptions options)
        : options_(std::move(options)),
          client_(make_http_client_options(options_)) {}

private:
    static libghidra::client::HttpClientOptions
    make_http_client_options(const LibGhidraSourceOptions& opts) {
        libghidra::client::HttpClientOptions out{opts.base_url, opts.auth_token};
        if (opts.read_timeout_ms > 0) {
            out.read_timeout = std::chrono::milliseconds(opts.read_timeout_ms);
        }
        return out;
    }

public:

    std::string last_error() const override {
        std::lock_guard<std::mutex> lock(mu_);
        return last_error_;
    }

    bool read_project_files(std::vector<model::ProjectFileRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_project_open_locked()) return false;
        libghidra::client::ListProjectFilesRequest req;
        req.include_folders = true;
        auto listed = client_.ListProjectFiles(req);
        if (!ok_or_record_error_locked(listed, "ListProjectFiles")) return false;
        out.reserve(listed.value->files.size());
        for (const auto& row : listed.value->files) {
            model::ProjectFileRow mapped;
            mapped.path = row.path;
            mapped.name = row.name;
            mapped.folder_path = row.folder_path;
            mapped.content_type = row.content_type;
            mapped.domain_object_class = row.domain_object_class;
            mapped.is_folder = row.is_folder ? 1 : 0;
            mapped.is_program = row.is_program ? 1 : 0;
            out.push_back(std::move(mapped));
        }
        last_error_.clear();
        return true;
    }

    bool read_functions(std::vector<model::FunctionRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        // Do not use offset pagination here. The Java host implements an offset
        // by reopening the function iterator at the program minimum and skipping
        // `offset` rows. For N rows that makes a full read O(N^2/page_size), which
        // is costly on large programs. Advance the address
        // range instead, so every function is traversed once.
        constexpr int page_size = 2048;
        std::uint64_t range_start = kAllAddressesMin;
        for (;;) {
            if (xsql::vtab_interrupted()) {
                out.clear();
                return false;
            }
            trace_rpc_locked("ListFunctions");
            auto listed = client_.ListFunctions(
                range_start, kAllAddressesMax, page_size, 0);
            if (!ok_or_record_error_locked(listed, "ListFunctions")) {
                out.clear();
                return false;
            }
            const auto& rows = listed.value->functions;
            if (rows.empty()) break;
            out.reserve(out.size() + rows.size());
            for (const auto& row : rows) {
                out.push_back(map_function(row));
            }
            if (rows.size() < static_cast<std::size_t>(page_size)) break;
            const std::uint64_t last = rows.back().entry_address;
            if (last == kAllAddressesMax) break;
            range_start = last + 1;
        }
        last_error_.clear();
        return true;
    }

    bool supports_function_scan() const override {
        std::lock_guard<std::mutex> lock(mu_);
        auto revision = client_.GetRevision();
        return revision.ok() && !revision.value->binding_id.empty();
    }
    bool supports_expected_source() const override { return supports_function_scan(); }
    bool may_produce_function_receipts() const override { return true; }

    bool set_expected_source(const std::optional<std::string>& token) override {
        std::lock_guard<std::mutex> lock(mu_);
        expected_contexts_.erase(this);
        if (!token) return true;
        try {
            const auto value = xsql::json::parse(*token);
            if (!value.is_object() || value.size() != 2 ||
                !value.contains("binding_id") || !value["binding_id"].is_string() ||
                !value.contains("modification_number") || !value["modification_number"].is_string())
                throw std::invalid_argument("context");
            libghidra::client::ExpectedProgramContext expected;
            expected.binding_id = value["binding_id"].get<std::string>();
            const auto text = value["modification_number"].get<std::string>();
            std::uint64_t revision = 0;
            const auto parsed = std::from_chars(text.data(), text.data() + text.size(), revision);
            if (expected.binding_id.empty() || text.empty() || parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size())
                throw std::invalid_argument("context");
            expected.modification_number = revision;
            auto current = client_.GetRevision();
            if (!ok_or_record_error_locked(current, "GetRevision")) return false;
            if (current.value->binding_id.empty()) {
                last_error_ = "not_supported: native expected source context unavailable"; return false;
            }
            if (current.value->binding_id != expected.binding_id || current.value->modification_number != revision) {
                last_error_ = "access_conflict: expected source context is stale"; return false;
            }
            expected_contexts_.emplace(this, std::move(expected));
            last_error_.clear(); return true;
        } catch (...) {
            last_error_ = "invalid_argument: invalid opaque expected source context";
            return false;
        }
    }

    bool supports_function_entry_pages() const override { return true; }

    bool read_function_page(std::uint64_t start, std::uint64_t end, std::size_t limit,
                            std::vector<model::FunctionRow>& out) const override {
        out.clear();
        std::vector<libghidra::client::FunctionRecord> rows;
        if (!fetch_function_page(start, end, limit, rows)) return false;
        out.reserve(rows.size());
        for (const auto& row : rows) out.push_back(map_function(row));
        return true;
    }

    bool read_function_entry_page(std::uint64_t start, std::uint64_t end, std::size_t limit,
                                 FunctionEntryPage& out) const override {
        out = {};
        std::vector<libghidra::client::FunctionRecord> rows;
        if (!fetch_function_page(start, end, limit, rows)) return false;
        out.producer = FunctionEntryProducer::native_default_space_entries_v1;
        out.rows.reserve(rows.size());
        for (const auto& row : rows)
            out.rows.push_back({map_function(row), row.entry_address_space_name});
        return true;
    }

    // Both projections use exactly one bounded transport read. Preserve the
    // zero-only guard: GetFunction may otherwise return a containing function.
    bool fetch_function_page(std::uint64_t start, std::uint64_t end, std::size_t limit,
                             std::vector<libghidra::client::FunctionRecord>& out) const {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        if (start > end || limit == 0 || limit > 4096) {
            last_error_ = "invalid_argument: invalid function page bounds or limit";
            return false;
        }
        if (xsql::vtab_interrupted()) { last_error_ = "cancelled"; return false; }
        if (start == 0 && end == 0) {
            auto got = client_.GetFunction(0);
            if (!ok_or_record_error_locked(got, "GetFunction")) return false;
            if (got.value->function && got.value->function->entry_address == 0)
                out.push_back(std::move(*got.value->function));
            last_error_.clear(); return true;
        }
        auto listed = client_.ListFunctions(start, end, static_cast<int>(limit), 0);
        if (!ok_or_record_error_locked(listed, "ListFunctions")) return false;
        if (listed.value->functions.size() > limit) {
            last_error_ = "invalid_response: oversized function page"; return false;
        }
        std::optional<std::uint64_t> previous;
        for (const auto& row : listed.value->functions) {
            if (row.entry_address < start || row.entry_address > end ||
                (previous && row.entry_address <= *previous)) {
                last_error_ = "invalid_response: unordered or out-of-range function page";
                return false;
            }
            previous = row.entry_address;
        }
        out = std::move(listed.value->functions);
        last_error_.clear(); return true;
    }

    bool read_leaf_functions(std::vector<model::FunctionRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        // The host performs one native reference/function pass. Request the
        // complete relation in one RPC so pagination cannot repeat that pass.
        trace_rpc_locked("ListLeafFunctions");
        auto listed = client_.ListLeafFunctions(
            kAllAddressesMin, kAllAddressesMax,
            std::numeric_limits<int>::max(), 0);
        if (!ok_or_record_error_locked(listed, "ListLeafFunctions")) {
            return false;
        }
        const auto& rows = listed.value->functions;
        out.reserve(rows.size());
        for (const auto& row : rows) {
            out.push_back(map_function(row));
        }
        last_error_.clear();
        return true;
    }

    bool read_function_at(std::int64_t address, model::FunctionRow& out) const override {
        out = {};
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        // Observe cooperative interruption before starting a downstream RPC.
        if (xsql::vtab_interrupted()) {
            last_error_ = "cancelled";
            return false;
        }
        trace_rpc_locked("GetFunction");
        auto got = client_.GetFunction(to_u64(address));
        if (!ok_or_record_error_locked(got, "GetFunction")) return false;
        if (!got.value->function.has_value()) {
            last_error_.clear();
            return false;
        }
        out = map_function(*got.value->function);
        // libghidra resolves interior addresses too. Preserve the exact-entry
        // contract of this Source method rather than silently satisfying
        // `funcs.addr = ?` with a different address.
        if (out.address != address) {
            out = {};
            last_error_.clear();
            return false;
        }
        last_error_.clear();
        return true;
    }

    bool read_segments(std::vector<model::SegmentRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        libghidra::client::RevisionResponse metadata;
        if (!load_program_metadata_locked(metadata)) return false;
        int bitness = derive_bitness_locked();
        const bool success = paginate_locked(256, out, [&](int ps, int off, auto& dest, std::size_t& count) {
            auto listed = client_.ListMemoryBlocks(ps, off);
            if (!ok_or_record_error_locked(listed, "ListMemoryBlocks")) return false;
            const auto& rows = listed.value->blocks;
            count = rows.size();
            dest.reserve(dest.size() + count);
            for (const auto& row : rows) {
                model::SegmentRow mapped;
                mapped.start_ea = to_i64(row.start_address);
                // The wire end_address is INCLUSIVE (Ghidra maxAddress); the
                // ghidrasql model is EXCLUSIVE [start, end). Derive it from the
                // host's exact size so a block ending at the top of the address
                // space wraps naturally instead of overflowing on +1.
                mapped.end_ea = to_i64(row.start_address + row.size);
                mapped.name = row.name;
                mapped.segment_class = row.is_execute ? "CODE" : "DATA";
                mapped.perm = (row.is_read ? 4 : 0) | (row.is_write ? 2 : 0) | (row.is_execute ? 1 : 0);
                mapped.bitness = bitness;
                if (row.address_space) mapped.address_space = map_space(*row.address_space);
                dest.push_back(std::move(mapped));
            }
            return true;
        });
        return success && verify_metadata_revision_locked(metadata, out);
    }

    bool read_memory_blocks(std::vector<model::MemoryBlockRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        libghidra::client::RevisionResponse metadata;
        if (!load_program_metadata_locked(metadata)) return false;
        int bitness = derive_bitness_locked();
        const bool success = paginate_locked(256, out, [&](int ps, int off, auto& dest, std::size_t& count) {
            auto listed = client_.ListMemoryBlocks(ps, off);
            if (!ok_or_record_error_locked(listed, "ListMemoryBlocks")) return false;
            const auto& rows = listed.value->blocks;
            count = rows.size();
            dest.reserve(dest.size() + count);
            for (const auto& row : rows) {
                model::MemoryBlockRow mapped;
                mapped.start_ea = to_i64(row.start_address);
                // Wire end_address is INCLUSIVE; the model is EXCLUSIVE (see
                // read_segments). end_ea - start_ea must equal size.
                mapped.end_ea = to_i64(row.start_address + row.size);
                mapped.name = row.name;
                mapped.block_class = row.is_execute ? "CODE" : "DATA";
                mapped.perm = (row.is_read ? 4 : 0) | (row.is_write ? 2 : 0) | (row.is_execute ? 1 : 0);
                mapped.bitness = bitness;
                mapped.size = to_i64(row.size);
                mapped.is_read = row.is_read ? 1 : 0;
                mapped.is_write = row.is_write ? 1 : 0;
                mapped.is_exec = row.is_execute ? 1 : 0;
                mapped.is_initialized = row.is_initialized ? 1 : 0;
                if (row.address_space) mapped.address_space = map_space(*row.address_space);
                dest.push_back(std::move(mapped));
            }
            return true;
        });
        return success && verify_metadata_revision_locked(metadata, out);
    }

    bool read_imports(std::vector<model::ImportRow>& out) const override {
        out.clear();
        std::vector<model::SymbolRow> symbols;
        if (!read_symbols(symbols)) {
            return false;
        }
        out.reserve(symbols.size());
        for (const auto& sym : symbols) {
            if (!sym.is_external) {
                continue;
            }
            model::ImportRow row;
            // An external symbol's own address is an EXTERNAL-space offset (1..N)
            // that no memory address equals. SQL reports an import by its slot,
            // the IAT/GOT pointer the program reads it through -- what IDA calls
            // the import's address -- so it joins xrefs and the call graph. 0 when
            // Ghidra records no such pointer.
            row.address = sym.import_slot;
            row.name = sym.name;
            std::string module = sym.namespace_name.empty() ? "external" : sym.namespace_name;
            // Canonical import module names carry no file extension (idasql/bnsql
            // report "KERNEL32"), but Ghidra's ExternalLibrary keeps the real
            // filename ("KERNEL32.DLL"). Strip a trailing case-insensitive ".dll"
            // so ghidra matches the canonical schema. libghidra stays faithful to
            // Ghidra's raw name; the canonical normalization lives in this SQL layer.
            if (module.size() > 4) {
                const char* t = module.c_str() + module.size() - 4;
                if (t[0] == '.' && (t[1] == 'd' || t[1] == 'D') &&
                    (t[2] == 'l' || t[2] == 'L') && (t[3] == 'l' || t[3] == 'L')) {
                    module.resize(module.size() - 4);
                }
            }
            row.module = std::move(module);
            out.push_back(std::move(row));
        }
        return true;
    }

    bool read_exports(std::vector<model::ExportRow>& out) const override {
        out.clear();
        std::vector<model::SymbolRow> symbols;
        if (!read_symbols(symbols)) {
            return false;
        }

        // Canonical `entries` means Ghidra external entry points/exports plus
        // the loader entry point. "Primary" only means the preferred symbol at
        // an address and must not admit every ordinary function/data label.
        std::unordered_set<std::int64_t> seen;
        out.reserve(symbols.size());
        auto append_symbol = [&](const model::SymbolRow& sym) {
            if (sym.is_external || !seen.insert(sym.address).second) {
                return;
            }
            model::ExportRow row;
            row.address = sym.address;
            row.name = sym.name;
            row.module = sym.namespace_name;
            out.push_back(std::move(row));
        };
        std::unordered_map<std::int64_t, const model::SymbolRow*> entry_symbols;
        for (const auto& sym : symbols) {
            if (!sym.is_external_entry_point || sym.is_external) {
                continue;
            }
            auto [it, inserted] = entry_symbols.emplace(sym.address, &sym);
            if (!inserted && sym.is_primary && !it->second->is_primary) {
                it->second = &sym;
            }
        }
        for (const auto& [address, sym] : entry_symbols) {
            (void)address;
            append_symbol(*sym);
        }

        model::ProgramInfoRow info;
        if (!read_program_info(info)) {
            out.clear();
            return false;
        }
        if (info.has_entry_point != 0 &&
            seen.find(info.entry_point) == seen.end()) {
            const model::SymbolRow* best = nullptr;
            for (const auto& sym : symbols) {
                if (sym.address != info.entry_point || sym.is_external) {
                    continue;
                }
                if (best == nullptr || sym.is_primary) {
                    best = &sym;
                }
                if (sym.is_primary) {
                    break;
                }
            }
            if (best != nullptr) {
                append_symbol(*best);
            } else {
                model::ExportRow row;
                row.address = info.entry_point;
                model::FunctionRow fn;
                if (read_function_at(info.entry_point, fn)) {
                    row.name = fn.name;
                    row.module = fn.namespace_name;
                } else if (!xsql::get_vtab_error().empty()) {
                    out.clear();
                    return false;
                }
                seen.insert(row.address);
                out.push_back(std::move(row));
            }
        }

        std::sort(out.begin(), out.end(),
                  [](const model::ExportRow& lhs, const model::ExportRow& rhs) {
                      return lhs.address < rhs.address;
                  });
        return true;
    }

    bool read_strings(std::vector<model::StringRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        return paginate_locked(2048, out, [&](int ps, int off, auto& dest, std::size_t& count) {
            auto listed = client_.ListDefinedStrings(kAllAddressesMin, kAllAddressesMax, ps, off);
            if (!ok_or_record_error_locked(listed, "ListDefinedStrings")) return false;
            const auto& rows = listed.value->strings;
            count = rows.size();
            dest.reserve(dest.size() + count);
            for (const auto& row : rows) {
                dest.push_back(map_string(row));
            }
            return true;
        });
    }

    bool read_strings_at(std::int64_t address, std::vector<model::StringRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        return paginate_locked(64, out, [&](int ps, int off, auto& dest, std::size_t& count) {
            auto listed = client_.ListDefinedStrings(to_u64(address), to_u64(address), ps, off);
            if (!ok_or_record_error_locked(listed, "ListDefinedStrings")) return false;
            const auto& rows = listed.value->strings;
            count = rows.size();
            dest.reserve(dest.size() + count);
            for (const auto& row : rows) {
                if (to_i64(row.address) == address) {
                    dest.push_back(map_string(row));
                }
            }
            return true;
        });
    }

    bool read_strings_in_range(
            std::int64_t start_address,
            std::int64_t end_address,
            std::vector<model::StringRow>& out) const override {
        out.clear();
        if (end_address < start_address) return true;
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        for (const auto& span : address_window(start_address, end_address).unsigned_spans()) {
            const auto signed_start = to_i64(span.lo);
            const auto signed_end = to_i64(span.hi);
            // The host lists strings by START address, so widen the low RPC
            // bound so a string that begins just below the window but covers
            // into it is still listed (kItemLowSlackBytes documents the
            // heuristic bound); the span-intersection filter clamps the result.
            const std::uint64_t lo = widen_low(span.lo, kItemLowSlackBytes);
            std::vector<model::StringRow> page;
            const bool ok = paginate_locked(2048, page, [&](int ps, int off, auto& dest, std::size_t& count) {
                auto listed = client_.ListDefinedStrings(lo, span.hi, ps, off);
                if (!ok_or_record_error_locked(listed, "ListDefinedStrings")) return false;
                const auto& rows = listed.value->strings;
                count = rows.size();
                for (const auto& row : rows) {
                    auto mapped = map_string(row);
                    if (byte_span_intersects_range(
                            mapped.address, string_byte_span(mapped),
                            signed_start, signed_end)) {
                        dest.push_back(std::move(mapped));
                    }
                }
                return true;
            });
            if (!ok) return false;
            out.insert(out.end(),
                       std::make_move_iterator(page.begin()),
                       std::make_move_iterator(page.end()));
        }
        last_error_.clear();
        return true;
    }

    bool read_bytes(std::int64_t address, std::int64_t length,
                    std::vector<std::uint8_t>& out) const override {
        out.clear();
        if (length <= 0) return true;
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        if (static_cast<std::uint64_t>(length) >
            std::numeric_limits<std::uint32_t>::max()) {
            last_error_ =
                "ReadBytes length exceeds the uint32 RPC limit: " +
                std::to_string(length);
            xsql::set_vtab_error(last_error_);
            return false;
        }
        auto got = client_.ReadBytes(to_u64(address), static_cast<std::uint32_t>(length));
        if (!got.ok()) {
            // The host errors on unmapped/uninitialized memory BY CONTRACT, and
            // callers legitimately read across ranges that may include such
            // bytes (memory_bytes derivation, hexdump). "There are no bytes
            // here" is a clean false, not a query-poisoning error; only
            // unexpected failures are recorded. The host distinguishes a truly
            // unmapped address ("unmapped_address") from a mapped-but-
            // uninitialized block such as .bss ("uninitialized_memory"); both
            // mean "no readable bytes here" for these range readers.
            if (got.status.code == "unmapped_address" ||
                got.status.code == "uninitialized_memory" ||
                got.status.code == "not_loaded") {
                return false;
            }
            (void)ok_or_record_error_locked(got, "ReadBytes");
            return false;
        }
        out = got.value->data;
        return true;
    }

    // Sort `functions` by address in place and return an ea → owning-function
    // resolver backed by binary search. The returned lambda references
    // `functions`, so the vector must outlive it.
    static auto make_owner_resolver(std::vector<model::FunctionRow>& functions) {
        std::sort(functions.begin(), functions.end(), [](const auto& a, const auto& b) {
            return a.address < b.address;
        });
        return [&functions](std::int64_t ea) -> std::int64_t {
            // Find first function with address > ea
            auto it = std::upper_bound(functions.begin(), functions.end(), ea,
                [](std::int64_t addr, const model::FunctionRow& fn) { return addr < fn.address; });
            if (it != functions.begin()) {
                --it;
                // Unsigned offset from the entry: exact for a body straddling 2^63.
                if (static_cast<std::uint64_t>(ea) - static_cast<std::uint64_t>(it->address) <
                    function_extent(*it)) {
                    return it->address;
                }
            }
            return 0;
        };
    }

    // A call through an import goes to an external symbol, whose address is an
    // EXTERNAL-space offset. SQL names such a destination by the import's slot
    // (its IAT/GOT pointer, imports.addr) and the import's name; it is in no
    // function of this program, so dst_func_addr is 0. Every call-edge reader
    // applies this, which is what keeps the bounded paths row-equal to the full
    // scan.
    struct ExternalTarget {
        std::int64_t slot = 0;
        std::string name;
    };
    using ExternalTargets = std::unordered_map<std::uint64_t, ExternalTarget>;

    // The imports by EXTERNAL-space offset. The host lists external symbols only
    // in a full-range symbol scan, so this reads them once per program revision
    // (identity + modification number) and keeps the map.
    bool external_targets_locked(std::shared_ptr<const ExternalTargets>& out) const {
        trace_rpc_locked("GetRevision");
        auto rev = client_.GetRevision();
        if (!ok_or_record_error_locked(rev, "GetRevision")) return false;
        const std::string key = program_identity_key(*rev.value) + '\x1f' +
                                std::to_string(rev.value->modification_number);
        if (external_targets_ && external_targets_key_ == key) {
            out = external_targets_;
            last_error_.clear();
            return true;
        }
        std::vector<libghidra::client::SymbolRecord> symbols;
        if (!paginate_locked(4096, symbols, [&](int ps, int off, auto& dest, std::size_t& count) {
                auto listed = client_.ListSymbols(kAllAddressesMin, kAllAddressesMax, ps, off);
                if (!ok_or_record_error_locked(listed, "ListSymbols")) return false;
                const auto& rows = listed.value->symbols;
                count = rows.size();
                for (const auto& row : rows) {
                    if (row.is_external) dest.push_back(row);
                }
                return true;
            })) {
            return false;
        }
        auto built = std::make_shared<ExternalTargets>();
        for (const auto& s : symbols) {
            (*built)[s.address] = ExternalTarget{to_i64(s.import_slot_address), s.name};
        }
        external_targets_ = std::move(built);
        external_targets_key_ = key;
        out = external_targets_;
        last_error_.clear();
        return true;
    }

    // The destination of a call through an import (see ExternalTarget).
    static void set_external_destination(const libghidra::client::XrefRecord& xref,
                                         const ExternalTargets& externals,
                                         model::CallEdgeRow& edge) {
        edge.dst_func_addr = 0;
        auto it = externals.find(xref.to_address);
        if (it != externals.end()) {
            edge.dst_addr = it->second.slot;
            edge.dst_func_name = it->second.name;
        } else {
            edge.dst_addr = 0;
            edge.dst_func_name = xref.to_function_name;
        }
    }

    bool read_call_edges(std::vector<model::CallEdgeRow>& out) const override {
        out.clear();
        std::vector<model::FunctionRow> functions;
        if (!read_functions(functions)) {
            return false;
        }
        std::vector<libghidra::client::XrefRecord> xrefs;
        std::shared_ptr<const ExternalTargets> externals;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (!ensure_session_open_locked()) return false;
            if (!list_all_xrefs_locked(xrefs)) return false;
            // The import map only when a call goes through an import.
            if (std::any_of(xrefs.begin(), xrefs.end(), [](const auto& x) {
                    return x.is_external && is_call_ref(x.ref_type);
                }) &&
                !external_targets_locked(externals)) {
                return false;
            }
        }

        auto find_owner = make_owner_resolver(functions);
        auto name_of = [&](std::int64_t entry) -> std::string {
            auto it = std::lower_bound(functions.begin(), functions.end(), entry,
                [](const model::FunctionRow& fn, std::int64_t addr) { return fn.address < addr; });
            return it != functions.end() && it->address == entry ? it->name : std::string();
        };

        out.reserve(xrefs.size());
        for (const auto& xref : xrefs) {
            // A call to a stack or register destination names no program address.
            if (!is_call_ref(xref.ref_type) || !(xref.is_memory || xref.is_external)) {
                continue;
            }
            model::CallEdgeRow row;
            row.call_site = to_i64(xref.from_address);
            row.src_func_addr = find_owner(row.call_site);
            row.src_func_name = name_of(row.src_func_addr);
            if (xref.is_external) {
                set_external_destination(xref, *externals, row);
            } else {
                row.dst_addr = to_i64(xref.to_address);
                row.dst_func_addr = find_owner(row.dst_addr);
                row.dst_func_name = name_of(row.dst_func_addr);
            }
            row.kind = xref.ref_type;
            out.push_back(std::move(row));
        }
        return true;
    }

    bool read_call_edges_at(
        std::int64_t call_site,
        std::vector<model::CallEdgeRow>& out) const override {
        out.clear();

        // GetFunction intentionally accepts an interior address. Do not route
        // this through read_function_at(), whose SQL-facing contract rejects
        // interiors for exact funcs.addr equality.
        model::FunctionRow owner;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (!ensure_session_open_locked()) return false;
            if (xsql::vtab_interrupted()) {
                last_error_ = "cancelled";
                return false;
            }
            trace_rpc_locked("GetFunction");
            auto got = client_.GetFunction(to_u64(call_site));
            if (!ok_or_record_error_locked(got, "GetFunction")) return false;
            if (!got.value->function.has_value()) {
                last_error_.clear();
                return true;
            }
            owner = map_function(*got.value->function);
            last_error_.clear();
        }

        std::vector<model::CallEdgeRow> owner_edges;
        if (!read_call_edges_from_resolved_function(owner, owner_edges)) {
            return false;
        }
        for (auto& edge : owner_edges) {
            if (edge.call_site == call_site) {
                out.push_back(std::move(edge));
            }
        }
        return true;
    }

    bool read_call_edges_from(
        std::int64_t function_address,
        std::vector<model::CallEdgeRow>& out) const override {
        out.clear();

        model::FunctionRow source_function;
        if (!read_function_at(function_address, source_function)) {
            // A valid equality probe with no function is an empty result, not
            // a failed source read. Interior addresses also cannot equal the
            // src_func_addr column, which always stores the entry address.
            return last_error().empty();
        }
        if (source_function.address != function_address) {
            return true;
        }

        return read_call_edges_from_resolved_function(source_function, out);
    }

    bool read_call_edges_from_resolved_function(
        const model::FunctionRow& source_function,
        std::vector<model::CallEdgeRow>& out) const {
        out.clear();

        std::vector<libghidra::client::XrefRecord> xrefs;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (!ensure_session_open_locked()) return false;
            if (!paginate_locked(4096, xrefs,
                    [&](int page_size, int offset, auto& dest, std::size_t& count) {
                        auto listed = client_.ListXrefsFromFunction(
                            to_u64(source_function.address), page_size, offset);
                        if (!listed.ok() && is_absent_subject(listed)) {
                            count = 0;
                            return true;  // no function there -> no rows
                        }
                        if (!ok_or_record_error_locked(listed, "ListXrefsFromFunction")) return false;
                        const auto& rows = listed.value->xrefs;
                        count = rows.size();
                        dest.reserve(dest.size() + count);
                        for (const auto& row : rows) {
                            dest.push_back(row);
                        }
                        return true;
                    })) {
                out.clear();
                return false;
            }
        }

        std::shared_ptr<const ExternalTargets> externals;
        if (std::any_of(xrefs.begin(), xrefs.end(), [](const auto& x) {
                return x.is_external && is_call_ref(x.ref_type);
            })) {
            std::lock_guard<std::mutex> lock(mu_);
            if (!external_targets_locked(externals)) {
                out.clear();
                return false;
            }
        }

        out.reserve(xrefs.size());
        for (const auto& xref : xrefs) {
            // A call to a stack or register destination names no program address.
            if (!is_call_ref(xref.ref_type) || !(xref.is_memory || xref.is_external)) {
                continue;
            }
            model::CallEdgeRow edge;
            edge.src_func_addr = source_function.address;
            edge.src_func_name = !xref.from_function_name.empty()
                ? xref.from_function_name : source_function.name;
            edge.call_site = to_i64(xref.from_address);
            edge.dst_addr = to_i64(xref.to_address);
            edge.kind = xref.ref_type;
            if (xref.is_external) {
                set_external_destination(xref, *externals, edge);
                out.push_back(std::move(edge));
                continue;
            }
            // KNOWN DIVERGENCE from the full-scan path, for memory destinations
            // that are NOT inside a function (PLT/thunk stubs without a
            // function, unresolved indirect targets). Imports are handled above.
            //
            // The full scan derives ownership with find_owner(), which returns
            // 0 when nothing contains the address. This bounded path cannot:
            // the host seeds XrefRecord.to_function_address with the RAW
            // destination offset and only overwrites it when
            // getFunctionContaining() hits, so the field is never 0 for a valid
            // destination and the ternary below always takes the first branch.
            // Such rows therefore carry dst_func_addr = raw address here but 0
            // under a full scan.
            //
            // Fixing it needs either one GetFunction per edge (this reader
            // returns every call FROM a function, so destinations vary per row
            // -- that is a per-edge RPC, which is exactly the cost the pushdown
            // exists to avoid) or a host-side change making
            // to_function_address mean "containing function, or 0".
            // read_call_edges_to_addr resolves its single destination once and
            // does not have this problem.
            //
            // dst_addr is always the raw target, in its own column, either way.
            edge.dst_func_addr =
                xref.to_function_address != 0 ? to_i64(xref.to_function_address) : 0;
            edge.dst_func_name = xref.to_function_name;
            out.push_back(std::move(edge));
        }
        return true;
    }

    bool read_call_edges_to(
        std::int64_t function_address,
        std::vector<model::CallEdgeRow>& out) const override {
        out.clear();

        model::FunctionRow destination_function;
        if (!read_function_at(function_address, destination_function)) {
            return last_error().empty();
        }
        if (destination_function.address != function_address) {
            return true;
        }

        std::vector<libghidra::client::XrefRecord> xrefs;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (!ensure_session_open_locked()) return false;
            if (!paginate_locked(4096, xrefs,
                    [&](int page_size, int offset, auto& dest, std::size_t& count) {
                        auto listed = client_.ListXrefsToFunction(
                            to_u64(destination_function.address), page_size, offset);
                        if (!ok_or_record_error_locked(listed, "ListXrefsToFunction")) return false;
                        const auto& rows = listed.value->xrefs;
                        count = rows.size();
                        dest.reserve(dest.size() + count);
                        for (const auto& row : rows) {
                            dest.push_back(row);
                        }
                        return true;
                    })) {
                out.clear();
                return false;
            }
        }

        out.reserve(xrefs.size());
        for (const auto& xref : xrefs) {
            if (!is_call_ref(xref.ref_type)) {
                continue;
            }
            model::CallEdgeRow edge;
            edge.src_func_addr = to_i64(xref.from_function_address);
            edge.src_func_name = xref.from_function_name;
            edge.call_site = to_i64(xref.from_address);
            edge.dst_addr = to_i64(xref.to_address);
            edge.dst_func_addr = destination_function.address;
            edge.dst_func_name = !xref.to_function_name.empty()
                ? xref.to_function_name : destination_function.name;
            edge.kind = xref.ref_type;
            out.push_back(std::move(edge));
        }
        return true;
    }

    // Calls targeting one exact RAW destination address.
    //
    // Unlike read_call_edges_to this must NOT require a function at `address`
    // -- imports, PLT/thunk stubs and unresolved indirect targets are not
    // function entries, and they are exactly the rows this reader exists to
    // serve. But it must still RESOLVE the destination, because the host's
    // XrefRecord.to_function_address is not a reliable "is this a function"
    // signal: XrefsRuntime seeds it with the raw destination offset and only
    // overwrites it when getFunctionContaining() hits. Trusting it directly
    // gives every unresolved target a NON-ZERO dst_func_addr, which then fails
    // the callers view's `dst_func_addr = 0` unresolved arm -- silently dropping
    // precisely the import/thunk rows the UNION ALL exists to keep.
    //
    // So resolve the target once with GetFunction and use its address (0 when
    // there is no function there). That keeps the resolved and unresolved arms
    // disjoint, which is what makes the two bounded paths add up to the same
    // row set as the unbounded scan.
    bool read_call_edges_to_addr(
        std::int64_t address,
        std::vector<model::CallEdgeRow>& out) const override {
        out.clear();

        std::vector<libghidra::client::XrefRecord> xrefs;
        model::FunctionRow destination_function;  // address stays 0 when absent
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (!ensure_session_open_locked()) return false;
            const std::uint64_t target = to_u64(address);

            trace_rpc_locked("GetFunction");
            auto got = client_.GetFunction(target);
            if (!ok_or_record_error_locked(got, "GetFunction")) return false;
            if (got.value->function.has_value()) {
                destination_function = map_function(*got.value->function);
            }
            if (!paginate_locked(4096, xrefs,
                    [&](int page_size, int offset, auto& dest, std::size_t& count) {
                        auto listed = client_.ListXrefsTo(target, page_size, offset);
                        if (!ok_or_record_error_locked(listed, "ListXrefsTo")) return false;
                        const auto& rows = listed.value->xrefs;
                        count = rows.size();
                        dest.reserve(dest.size() + count);
                        for (const auto& row : rows) {
                            dest.push_back(row);
                        }
                        return true;
                    })) {
                out.clear();
                return false;
            }
            // An import slot is also the destination of every call through its
            // import (set_external_destination): those references go to the
            // external symbol, so list them by its EXTERNAL-space offset.
            std::shared_ptr<const ExternalTargets> externals;
            if (!external_targets_locked(externals)) {
                out.clear();
                return false;
            }
            for (const auto& [offset, ext] : *externals) {
                if (address == 0 || ext.slot != address) continue;
                std::vector<libghidra::client::XrefRecord> through;
                if (!paginate_locked(4096, through,
                        [&](int page_size, int page_offset, auto& dest, std::size_t& count) {
                            auto listed = client_.ListXrefsToExternal(offset, page_size, page_offset);
                            if (!ok_or_record_error_locked(listed, "ListXrefsToExternal")) return false;
                            const auto& rows = listed.value->xrefs;
                            count = rows.size();
                            dest.insert(dest.end(), rows.begin(), rows.end());
                            return true;
                        })) {
                    out.clear();
                    return false;
                }
                for (const auto& xref : through) {
                    if (!is_call_ref(xref.ref_type)) continue;
                    model::CallEdgeRow edge;
                    edge.src_func_addr = to_i64(xref.from_function_address);
                    edge.src_func_name = xref.from_function_name;
                    edge.call_site = to_i64(xref.from_address);
                    edge.kind = xref.ref_type;
                    set_external_destination(xref, *externals, edge);
                    out.push_back(std::move(edge));
                }
            }
        }

        out.reserve(out.size() + xrefs.size());
        for (const auto& xref : xrefs) {
            if (!is_call_ref(xref.ref_type) || !xref.is_memory) {
                continue;
            }
            model::CallEdgeRow edge;
            edge.src_func_addr = to_i64(xref.from_function_address);
            edge.src_func_name = xref.from_function_name;
            edge.call_site = to_i64(xref.from_address);
            edge.dst_addr = to_i64(xref.to_address);
            // 0 when the destination is not inside a function -- which is
            // exactly the unresolved case this reader exists to serve. Taken
            // from the resolved lookup, NOT from xref.to_function_address (see
            // the note above: that field falls back to the raw offset).
            edge.dst_func_addr = destination_function.address;
            edge.dst_func_name = !xref.to_function_name.empty()
                ? xref.to_function_name : destination_function.name;
            edge.kind = xref.ref_type;
            out.push_back(std::move(edge));
        }
        return true;
    }

    bool read_function_calls(std::vector<model::FunctionCallRow>& out) const override {
        out.clear();
        std::vector<model::FunctionRow> functions;
        std::vector<model::CallEdgeRow> edges;
        if (!read_functions(functions) || !read_call_edges(edges)) {
            return false;
        }

        // Sort functions by address for binary search
        std::sort(functions.begin(), functions.end(), [](const auto& a, const auto& b) {
            return a.address < b.address;
        });

        auto func_name = [&](std::int64_t func_addr) -> std::string {
            auto it = std::lower_bound(functions.begin(), functions.end(), func_addr,
                [](const model::FunctionRow& fn, std::int64_t addr) { return fn.address < addr; });
            if (it != functions.end() && it->address == func_addr) {
                return it->name;
            }
            return std::string{};
        };

        // Dedup on (src, dst), preserving first-encounter output order.
        std::map<std::pair<std::int64_t, std::int64_t>, std::size_t> seen;
        for (const auto& edge : edges) {
            auto [it, inserted] =
                seen.try_emplace({edge.src_func_addr, edge.dst_func_addr}, out.size());
            if (inserted) {
                model::FunctionCallRow row;
                row.src_func_addr = edge.src_func_addr;
                row.src_func_name = func_name(edge.src_func_addr);
                row.dst_func_addr = edge.dst_func_addr;
                row.dst_func_name = func_name(edge.dst_func_addr);
                row.edge_count = 1;
                out.push_back(std::move(row));
            } else {
                out[it->second].edge_count += 1;
            }
        }
        return true;
    }

    bool read_blocks(std::vector<model::BlockRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        return paginate_locked(2048, out, [&](int ps, int off, auto& dest, std::size_t& count) {
            auto listed = client_.ListBasicBlocks(kAllAddressesMin, kAllAddressesMax, ps, off);
            if (!ok_or_record_error_locked(listed, "ListBasicBlocks")) return false;
            const auto& rows = listed.value->blocks;
            count = rows.size();
            dest.reserve(dest.size() + count);
            for (const auto& row : rows) {
                model::BlockRow mapped;
                mapped.func_addr = to_i64(row.function_entry);
                mapped.start_ea = to_i64(row.start_address);
                // Wire end_address is INCLUSIVE (basic-block maxAddress); the
                // model is EXCLUSIVE, so blocks.size = end_ea - start_ea.
                mapped.end_ea = to_i64(row.end_address + 1);
                mapped.in_degree = static_cast<int>(row.in_degree);
                mapped.out_degree = static_cast<int>(row.out_degree);
                dest.push_back(std::move(mapped));
            }
            return true;
        });
    }

    bool read_cfg_edges(std::vector<model::CfgEdgeRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        return paginate_locked(2048, out, [&](int ps, int off, auto& dest, std::size_t& count) {
            auto listed = client_.ListCFGEdges(kAllAddressesMin, kAllAddressesMax, ps, off);
            if (!ok_or_record_error_locked(listed, "ListCFGEdges")) return false;
            const auto& rows = listed.value->edges;
            count = rows.size();
            dest.reserve(dest.size() + count);
            for (const auto& row : rows) {
                model::CfgEdgeRow mapped;
                mapped.func_addr = to_i64(row.function_entry);
                mapped.src_start_ea = to_i64(row.src_block_start);
                mapped.dst_start_ea = to_i64(row.dst_block_start);
                mapped.edge_kind = row.edge_kind;
                dest.push_back(std::move(mapped));
            }
            return true;
        });
    }

    bool read_switch_tables(std::vector<model::SwitchTableRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        return paginate_locked(2048, out, [&](int ps, int off, auto& dest, std::size_t& count) {
            auto listed = client_.ListSwitchTables(kAllAddressesMin, kAllAddressesMax, ps, off);
            if (!ok_or_record_error_locked(listed, "ListSwitchTables")) return false;
            const auto& rows = listed.value->switch_tables;
            count = rows.size();
            dest.reserve(dest.size() + count);
            for (const auto& row : rows) {
                model::SwitchTableRow mapped;
                mapped.func_addr = to_i64(row.function_entry);
                mapped.instr_ea = to_i64(row.switch_address);
                mapped.case_count = static_cast<std::int64_t>(row.case_count);
                mapped.default_ea = to_i64(row.default_address);
                dest.push_back(std::move(mapped));
            }
            return true;
        });
    }

    bool read_dominators(std::vector<model::DominatorRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        return paginate_locked(2048, out, [&](int ps, int off, auto& dest, std::size_t& count) {
            auto listed = client_.ListDominators(kAllAddressesMin, kAllAddressesMax, ps, off);
            if (!ok_or_record_error_locked(listed, "ListDominators")) return false;
            const auto& rows = listed.value->dominators;
            count = rows.size();
            dest.reserve(dest.size() + count);
            for (const auto& row : rows) {
                model::DominatorRow mapped;
                mapped.func_addr = to_i64(row.function_entry);
                mapped.node_ea = to_i64(row.block_address);
                mapped.idom_ea = to_i64(row.idom_address);
                mapped.depth = static_cast<int>(row.depth);
                mapped.is_entry = row.is_entry ? 1 : 0;
                dest.push_back(std::move(mapped));
            }
            return true;
        });
    }

    bool read_post_dominators(std::vector<model::PostDominatorRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        return paginate_locked(2048, out, [&](int ps, int off, auto& dest, std::size_t& count) {
            auto listed = client_.ListPostDominators(kAllAddressesMin, kAllAddressesMax, ps, off);
            if (!ok_or_record_error_locked(listed, "ListPostDominators")) return false;
            const auto& rows = listed.value->post_dominators;
            count = rows.size();
            dest.reserve(dest.size() + count);
            for (const auto& row : rows) {
                model::PostDominatorRow mapped;
                mapped.func_addr = to_i64(row.function_entry);
                mapped.node_ea = to_i64(row.block_address);
                mapped.ipdom_ea = to_i64(row.ipdom_address);
                mapped.depth = static_cast<int>(row.depth);
                mapped.is_exit = row.is_exit ? 1 : 0;
                dest.push_back(std::move(mapped));
            }
            return true;
        });
    }

    bool read_loops(std::vector<model::LoopRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        return paginate_locked(2048, out, [&](int ps, int off, auto& dest, std::size_t& count) {
            auto listed = client_.ListLoops(kAllAddressesMin, kAllAddressesMax, ps, off);
            if (!ok_or_record_error_locked(listed, "ListLoops")) return false;
            const auto& rows = listed.value->loops;
            count = rows.size();
            dest.reserve(dest.size() + count);
            for (const auto& row : rows) {
                model::LoopRow mapped;
                mapped.func_addr = to_i64(row.function_entry);
                mapped.header_ea = to_i64(row.header_address);
                mapped.latch_ea = to_i64(row.back_edge_source);
                mapped.loop_kind = row.loop_kind;
                mapped.block_count = static_cast<std::int64_t>(row.block_count);
                mapped.depth = static_cast<int>(row.depth);
                dest.push_back(std::move(mapped));
            }
            return true;
        });
    }

    // ---- Decompiler-free stack frames + stack variables ----
    // Both are served by the single ListFunctionFrames RPC (listing-layer
    // StackFrame; never touches the decompiler). read_stack_vars flattens the
    // embedded StackVariableRecord list.

    bool read_stack_frames_range_locked(
            std::uint64_t lo, std::uint64_t hi,
            std::vector<model::FunctionFrameRow>& out) const {
        out.clear();
        if (!ensure_session_open_locked()) return false;
        return paginate_locked(256, out, [&](int ps, int off, auto& dest, std::size_t& count) {
            auto listed = client_.ListFunctionFrames(lo, hi, ps, off);
            if (!ok_or_record_error_locked(listed, "ListFunctionFrames")) return false;
            const auto& rows = listed.value->frames;
            count = rows.size();
            dest.reserve(dest.size() + count);
            for (const auto& row : rows) {
                if (row.function_entry < lo || row.function_entry > hi) {
                    continue;
                }
                model::FunctionFrameRow mapped;
                mapped.func_addr = to_i64(row.function_entry);
                mapped.frame_size = row.frame_size;
                mapped.arg_size = row.parameter_size;
                mapped.local_size = row.local_size;
                // The listing-layer StackFrame does not expose a saved-register
                // size; leave it unknown (SQL NULL) rather than fabricate it.
                mapped.saved_reg_size = 0;
                mapped.saved_reg_size_known = false;
                mapped.stack_base_reg = row.stack_pointer_register;
                // StackFrame carries no frame-pointer flag; report unknown.
                mapped.has_frame_pointer = -1;
                dest.push_back(std::move(mapped));
            }
            return true;
        });
    }

    bool read_stack_vars_range_locked(
            std::uint64_t lo, std::uint64_t hi,
            std::vector<model::StackVarRow>& out) const {
        out.clear();
        if (!ensure_session_open_locked()) return false;
        return paginate_locked(256, out, [&](int ps, int off, auto& dest, std::size_t& count) {
            auto listed = client_.ListFunctionFrames(lo, hi, ps, off);
            if (!ok_or_record_error_locked(listed, "ListFunctionFrames")) return false;
            const auto& frames = listed.value->frames;
            count = frames.size();
            for (const auto& frame : frames) {
                if (frame.function_entry < lo || frame.function_entry > hi) {
                    continue;
                }
                const std::int64_t func_addr = to_i64(frame.function_entry);
                for (const auto& var : frame.stack_variables) {
                    model::StackVarRow mapped;
                    mapped.func_addr = func_addr;
                    mapped.var_id = var.var_id;
                    mapped.name = var.name;
                    mapped.var_type = var.data_type;
                    mapped.stack_offset = var.stack_offset;
                    mapped.size = static_cast<std::int64_t>(var.size);
                    mapped.is_param = var.is_parameter ? 1 : 0;
                    dest.push_back(std::move(mapped));
                }
            }
            return true;
        });
    }

    bool read_stack_frames(std::vector<model::FunctionFrameRow>& out) const override {
        std::lock_guard<std::mutex> lock(mu_);
        return read_stack_frames_range_locked(kAllAddressesMin, kAllAddressesMax, out);
    }

    bool read_stack_frames_in_range(
            std::int64_t start_address,
            std::int64_t end_address,
            std::vector<model::FunctionFrameRow>& out) const override {
        out.clear();
        if (end_address < start_address) return true;
        std::lock_guard<std::mutex> lock(mu_);
        // A window crossing the sign seam (start < 0 <= end, e.g. an
        // unconstrained `addr <= X`) is two unsigned spans for the host RPCs; a
        // bare cast would yield lo > hi and silently return nothing (see
        // address_window).
        for (const auto& span : address_window(start_address, end_address).unsigned_spans()) {
            std::vector<model::FunctionFrameRow> page;
            if (!read_stack_frames_range_locked(span.lo, span.hi, page)) return false;
            out.insert(out.end(),
                       std::make_move_iterator(page.begin()),
                       std::make_move_iterator(page.end()));
        }
        return true;
    }

    bool read_stack_vars(std::vector<model::StackVarRow>& out) const override {
        std::lock_guard<std::mutex> lock(mu_);
        return read_stack_vars_range_locked(kAllAddressesMin, kAllAddressesMax, out);
    }

    bool read_stack_vars_in_range(
            std::int64_t start_address,
            std::int64_t end_address,
            std::vector<model::StackVarRow>& out) const override {
        out.clear();
        if (end_address < start_address) return true;
        std::lock_guard<std::mutex> lock(mu_);
        // See read_stack_frames_in_range: route through address_window so a
        // sign-seam-crossing range is not collapsed to an empty lo > hi RPC.
        for (const auto& span : address_window(start_address, end_address).unsigned_spans()) {
            std::vector<model::StackVarRow> page;
            if (!read_stack_vars_range_locked(span.lo, span.hi, page)) return false;
            out.insert(out.end(),
                       std::make_move_iterator(page.begin()),
                       std::make_move_iterator(page.end()));
        }
        return true;
    }

    bool read_data_items(std::vector<model::DataItemRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        // Offset pagination makes the host reopen its defined-data iterator and
        // skip every preceding item on every page. Cursor by address so a full
        // relation read is linear in the number of data items.
        constexpr int page_size = 2048;
        std::uint64_t range_start = kAllAddressesMin;
        for (;;) {
            if (xsql::vtab_interrupted()) {
                out.clear();
                return false;
            }
            auto listed = client_.ListDataItems(
                range_start, kAllAddressesMax, page_size, 0);
            if (!ok_or_record_error_locked(listed, "ListDataItems")) {
                out.clear();
                return false;
            }
            const auto& rows = listed.value->data_items;
            if (rows.empty()) break;
            out.reserve(out.size() + rows.size());
            for (const auto& row : rows) {
                out.push_back(map_data_item(row));
            }
            if (rows.size() < static_cast<std::size_t>(page_size)) break;
            const std::uint64_t last = rows.back().address;
            if (last == kAllAddressesMax) break;
            range_start = last + 1;
        }
        last_error_.clear();
        return true;
    }

    bool read_data_items_at(std::int64_t address, std::vector<model::DataItemRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        return paginate_locked(64, out, [&](int ps, int off, auto& dest, std::size_t& count) {
            auto listed = client_.ListDataItems(to_u64(address), to_u64(address), ps, off);
            if (!ok_or_record_error_locked(listed, "ListDataItems")) return false;
            const auto& rows = listed.value->data_items;
            count = rows.size();
            dest.reserve(dest.size() + count);
            for (const auto& row : rows) {
                if (to_i64(row.address) == address) {
                    dest.push_back(map_data_item(row));
                }
            }
            return true;
        });
    }

    bool read_data_items_in_range(
            std::int64_t start_address,
            std::int64_t end_address,
            std::vector<model::DataItemRow>& out) const override {
        out.clear();
        if (end_address < start_address) return true;
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        for (const auto& span : address_window(start_address, end_address).unsigned_spans()) {
            const auto signed_start = to_i64(span.lo);
            const auto signed_end = to_i64(span.hi);
            // Widen the low RPC bound so an item that starts just below the
            // window but covers into it is still listed (see kItemLowSlackBytes
            // for the heuristic's limits); span-intersection filters the rest.
            const std::uint64_t lo = widen_low(span.lo, kItemLowSlackBytes);
            constexpr int page_size = 2048;
            std::uint64_t range_start = lo;
            for (;;) {
                if (xsql::vtab_interrupted()) {
                    out.clear();
                    return false;
                }
                auto listed = client_.ListDataItems(
                    range_start, span.hi, page_size, 0);
                if (!ok_or_record_error_locked(listed, "ListDataItems")) {
                    out.clear();
                    return false;
                }
                const auto& rows = listed.value->data_items;
                if (rows.empty()) break;
                for (const auto& row : rows) {
                    auto mapped = map_data_item(row);
                    if (byte_span_intersects_range(
                            mapped.address, data_item_byte_span(mapped),
                            signed_start, signed_end)) {
                        out.push_back(std::move(mapped));
                    }
                }
                if (rows.size() < static_cast<std::size_t>(page_size)) break;
                const std::uint64_t last = rows.back().address;
                if (last == span.hi || last == kAllAddressesMax) break;
                range_start = last + 1;
            }
        }
        last_error_.clear();
        return true;
    }

    bool read_decomp_lvars(std::vector<model::DecompLvarRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        return paginate_locked(kDecompilationPageSize, out, [&](int ps, int off, auto& dest, std::size_t& count) {
            auto listed = client_.ListDecompilations(kAllAddressesMin, kAllAddressesMax, ps, off, decompile_timeout_ms());
            if (!ok_or_record_error_locked(listed, "ListDecompilations")) return false;
            const auto& rows = listed.value->decompilations;
            count = rows.size();
            for (const auto& row : rows) {
                auto detail = to_decompilation_detail(row);
                dest.insert(dest.end(), detail.locals.begin(), detail.locals.end());
            }
            return true;
        });
    }

    bool read_decomp_comments(std::vector<model::DecompCommentRow>& out) const override {
        out.clear();
        std::vector<model::CommentRow> comments;
        std::vector<model::FunctionRow> functions;
        if (!read_comments(comments) || !read_functions(functions)) {
            return false;
        }

        auto find_owner = make_owner_resolver(functions);

        out.reserve(comments.size());
        for (const auto& comment : comments) {
            model::DecompCommentRow row;
            row.func_addr = find_owner(comment.address);
            row.address = comment.address;
            row.comment = comment.comment;
            row.source = comment.source;
            out.push_back(std::move(row));
        }
        return true;
    }

    bool read_decomp_tokens(std::vector<model::DecompTokenRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        return paginate_locked(kDecompilationPageSize, out, [&](int ps, int off, auto& dest, std::size_t& count) {
            auto listed = client_.ListDecompilations(kAllAddressesMin, kAllAddressesMax, ps, off, decompile_timeout_ms());
            if (!ok_or_record_error_locked(listed, "ListDecompilations")) return false;
            const auto& rows = listed.value->decompilations;
            count = rows.size();
            for (const auto& row : rows) {
                const std::int64_t func_addr = to_i64(row.function_entry_address);
                std::int64_t token_idx = 0;
                for (const auto& t : row.tokens) {
                    model::DecompTokenRow mapped;
                    mapped.func_addr = func_addr;
                    mapped.token_index = token_idx++;
                    mapped.text = t.text;
                    mapped.kind = decomp_token_kind_name(t.kind);
                    mapped.line = t.line_number;
                    mapped.column = t.column_offset;
                    mapped.var_name = t.var_name;
                    mapped.var_type = t.var_type;
                    mapped.var_storage = t.var_storage;
                    dest.push_back(std::move(mapped));
                }
            }
            return true;
        });
    }

    bool read_parity_findings(std::vector<model::ParityFindingRow>& out) const override {
        out.clear();
        return true;
    }

    bool read_perf_benchmarks(std::vector<model::PerfBenchmarkRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        auto listed = client_.ListPerfBenchmarks();
        if (!ok_or_record_error_locked(listed, "ListPerfBenchmarks")) return false;
        out.reserve(listed.value->records.size());
        for (const auto& rec : listed.value->records) {
            model::PerfBenchmarkRow row;
            row.bench_id = rec.bench_id;
            row.query_family = rec.query_family;
            row.dataset_profile = rec.dataset_profile;
            row.cold_ms_p50 = rec.cold_ms_p50;
            row.cold_ms_p95 = rec.cold_ms_p95;
            row.warm_ms_p50 = rec.warm_ms_p50;
            row.warm_ms_p95 = rec.warm_ms_p95;
            row.throughput_qps = rec.throughput_qps;
            row.regression_pct = rec.regression_pct;
            row.status = rec.status;
            out.push_back(std::move(row));
        }
        return true;
    }

    bool read_program_options(std::vector<model::ProgramOptionRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        auto listed = client_.ListProgramOptions(std::string{}, std::string{});
        if (!ok_or_record_error_locked(listed, "ListProgramOptions")) return false;
        out.reserve(listed.value->options.size());
        for (const auto& rec : listed.value->options) {
            model::ProgramOptionRow row;
            row.option_key = rec.name;
            row.option_value = rec.value;
            row.value_type = rec.type;
            row.option_scope = rec.category;
            row.description = rec.description;
            row.default_value = rec.default_value;
            row.settable = rec.settable ? 1 : 0;
            row.allowed_values = rec.allowed_values;
            out.push_back(std::move(row));
        }
        return true;
    }

    static model::AnalysisPassRow to_analysis_pass_row(
        const libghidra::client::AnalysisJobRecord& job) {
        model::AnalysisPassRow row;
        row.pass_id = static_cast<std::int64_t>(job.job_id);
        row.mode = job.mode;
        row.state = job.state;
        row.started_unix_ms = job.started_unix_ms;
        row.ended_unix_ms = job.ended_unix_ms;
        row.elapsed_ms = static_cast<std::int64_t>(job.elapsed_ms);
        row.message = job.message;
        return row;
    }

    bool read_analysis_passes(std::vector<model::AnalysisPassRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        auto listed = client_.ListAnalysisJobs();
        if (!ok_or_record_error_locked(listed, "ListAnalysisJobs")) return false;
        out.reserve(listed.value->jobs.size());
        for (const auto& job : listed.value->jobs) {
            out.push_back(to_analysis_pass_row(job));
        }
        return true;
    }

    bool read_transactions(std::vector<model::TransactionRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        auto listed = client_.ListTransactions();
        if (!ok_or_record_error_locked(listed, "ListTransactions")) return false;
        out.reserve(listed.value->transactions.size());
        for (const auto& rec : listed.value->transactions) {
            model::TransactionRow row;
            row.tx_position = static_cast<std::int64_t>(rec.position);
            row.tx_name = rec.name;
            row.tx_kind = rec.kind;
            row.open_subtransactions = rec.open_subtransactions;
            out.push_back(std::move(row));
        }
        return true;
    }

    bool read_signatures(std::vector<model::SignatureRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        return paginate_locked(2048, out, [&](int ps, int off, auto& dest, std::size_t& count) {
            auto listed = client_.ListFunctionSignatures(kAllAddressesMin, kAllAddressesMax, ps, off);
            if (!ok_or_record_error_locked(listed, "ListFunctionSignatures")) return false;
            const auto& rows = listed.value->signatures;
            count = rows.size();
            dest.reserve(dest.size() + count);
            for (const auto& row : rows) {
                model::SignatureRow mapped;
                mapped.sig_id = "func:" + to_hex(to_i64(row.function_entry_address));
                mapped.owner_kind = "function";
                mapped.owner_addr = to_i64(row.function_entry_address);
                mapped.name = row.function_name;
                mapped.prototype = row.prototype;
                mapped.calling_convention = row.calling_convention;
                mapped.is_variadic = row.has_var_args ? 1 : 0;
                mapped.return_type = row.return_type;
                mapped.param_count = static_cast<std::int64_t>(row.parameters.size());
                dest.push_back(std::move(mapped));
            }
            return true;
        });
    }

    bool read_function_params(std::vector<model::FunctionParamRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        return paginate_locked(1024, out, [&](int ps, int off, auto& dest, std::size_t& count) {
            auto listed = client_.ListFunctionSignatures(kAllAddressesMin, kAllAddressesMax, ps, off);
            if (!ok_or_record_error_locked(listed, "ListFunctionSignatures")) return false;
            const auto& rows = listed.value->signatures;
            count = rows.size();
            for (const auto& sig : rows) {
                std::int64_t ordinal = 0;
                for (const auto& param : sig.parameters) {
                    model::FunctionParamRow mapped;
                    mapped.func_addr = to_i64(sig.function_entry_address);
                    mapped.ordinal = ordinal++;
                    mapped.param_name = param.name;
                    mapped.param_type = param.data_type.empty() ? param.formal_data_type : param.data_type;
                    mapped.storage.clear();
                    mapped.is_user_named = param.is_auto_parameter ? 0 : 1;
                    dest.push_back(std::move(mapped));
                }
            }
            return true;
        });
    }

    bool read_function_params_at(
        std::int64_t func_addr,
        std::vector<model::FunctionParamRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        trace_rpc_locked("GetFunctionSignature");
        auto got = client_.GetFunctionSignature(to_u64(func_addr));
        if (!ok_or_record_error_locked(got, "GetFunctionSignature")) return false;
        if (!got.value->signature.has_value()) {
            last_error_.clear();
            return true;
        }
        const auto& sig = *got.value->signature;
        // GetFunctionSignature accepts an interior address and returns the
        // containing function. SQL func_addr equality is entry-address exact.
        if (to_i64(sig.function_entry_address) != func_addr) {
            last_error_.clear();
            return true;
        }
        out.reserve(sig.parameters.size());
        std::int64_t ordinal = 0;
        for (const auto& param : sig.parameters) {
            model::FunctionParamRow mapped;
            mapped.func_addr = to_i64(sig.function_entry_address);
            mapped.ordinal = ordinal++;
            mapped.param_name = param.name;
            mapped.param_type = param.data_type.empty() ? param.formal_data_type : param.data_type;
            mapped.storage.clear();
            mapped.is_user_named = param.is_auto_parameter ? 0 : 1;
            out.push_back(std::move(mapped));
        }
        last_error_.clear();
        return true;
    }

    bool read_types(std::vector<model::TypeRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        return paginate_locked(4096, out, [&](int ps, int off, auto& dest, std::size_t& count) {
            auto listed = client_.ListTypes("", ps, off);
            if (!ok_or_record_error_locked(listed, "ListTypes")) return false;
            const auto& rows = listed.value->types;
            count = rows.size();
            dest.reserve(dest.size() + count);
            for (const auto& row : rows) {
                model::TypeRow mapped;
                mapped.type_id = row.path_name.empty() ? std::to_string(row.type_id) : row.path_name;
                mapped.name = row.display_name.empty() ? row.name : row.display_name;
                mapped.kind = normalize_type_kind(row.kind);
                mapped.size = row.length;
                mapped.declaration = row.display_name.empty() ? row.name : row.display_name;
                dest.push_back(std::move(mapped));
            }
            return true;
        });
    }

    bool read_type_aliases(std::vector<model::TypeAliasRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        return paginate_locked(2048, out, [&](int ps, int off, auto& dest, std::size_t& count) {
            auto listed = client_.ListTypeAliases("", ps, off);
            if (!ok_or_record_error_locked(listed, "ListTypeAliases")) return false;
            const auto& rows = listed.value->aliases;
            count = rows.size();
            dest.reserve(dest.size() + count);
            for (const auto& row : rows) {
                model::TypeAliasRow mapped;
                mapped.type_id = row.path_name.empty() ? std::to_string(row.type_id) : row.path_name;
                mapped.name = row.name;
                mapped.target_type = row.target_type;
                mapped.declaration = row.declaration;
                dest.push_back(std::move(mapped));
            }
            return true;
        });
    }

    bool read_type_unions(std::vector<model::TypeUnionRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        return paginate_locked(2048, out, [&](int ps, int off, auto& dest, std::size_t& count) {
            auto listed = client_.ListTypeUnions("", ps, off);
            if (!ok_or_record_error_locked(listed, "ListTypeUnions")) return false;
            const auto& rows = listed.value->unions;
            count = rows.size();
            dest.reserve(dest.size() + count);
            for (const auto& row : rows) {
                model::TypeUnionRow mapped;
                mapped.type_id = row.path_name.empty() ? std::to_string(row.type_id) : row.path_name;
                mapped.name = row.name;
                mapped.size = to_i64(row.size);
                mapped.declaration = row.declaration;
                dest.push_back(std::move(mapped));
            }
            return true;
        });
    }

    bool read_type_enums(std::vector<model::TypeEnumRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        return paginate_locked(2048, out, [&](int ps, int off, auto& dest, std::size_t& count) {
            auto listed = client_.ListTypeEnums("", ps, off);
            if (!ok_or_record_error_locked(listed, "ListTypeEnums")) return false;
            const auto& rows = listed.value->enums;
            count = rows.size();
            dest.reserve(dest.size() + count);
            for (const auto& row : rows) {
                model::TypeEnumRow mapped;
                mapped.type_id = row.path_name.empty() ? std::to_string(row.type_id) : row.path_name;
                mapped.name = row.name;
                mapped.width = to_i64(row.width);
                mapped.is_signed = row.is_signed ? 1 : 0;
                mapped.declaration = row.declaration;
                dest.push_back(std::move(mapped));
            }
            return true;
        });
    }

    bool read_type_enum_members(std::vector<model::TypeEnumMemberRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        return paginate_locked(4096, out, [&](int ps, int off, auto& dest, std::size_t& count) {
            auto listed = client_.ListTypeEnumMembers("", ps, off);
            if (!ok_or_record_error_locked(listed, "ListTypeEnumMembers")) return false;
            const auto& rows = listed.value->members;
            count = rows.size();
            dest.reserve(dest.size() + count);
            for (const auto& row : rows) {
                model::TypeEnumMemberRow mapped;
                mapped.type_id = row.type_path_name.empty() ? std::to_string(row.type_id) : row.type_path_name;
                mapped.name = row.name;
                mapped.value = row.value;
                mapped.ordinal = to_i64(row.ordinal);
                mapped.comment = row.comment;
                dest.push_back(std::move(mapped));
            }
            return true;
        });
    }

    bool read_type_members(std::vector<model::TypeMemberRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        return paginate_locked(4096, out, [&](int ps, int off, auto& dest, std::size_t& count) {
            auto listed = client_.ListTypeMembers("", ps, off);
            if (!ok_or_record_error_locked(listed, "ListTypeMembers")) return false;
            const auto& rows = listed.value->members;
            count = rows.size();
            dest.reserve(dest.size() + count);
            for (const auto& row : rows) {
                model::TypeMemberRow mapped;
                mapped.parent_type_id = row.parent_type_path_name.empty()
                        ? std::to_string(row.parent_type_id)
                        : row.parent_type_path_name;
                mapped.parent_type_name = row.parent_type_name;
                mapped.member_name = row.name;
                mapped.member_type = row.member_type;
                mapped.offset = row.offset;
                mapped.size = to_i64(row.size);
                mapped.ordinal = to_i64(row.ordinal);
                mapped.comment = row.comment;
                dest.push_back(std::move(mapped));
            }
            return true;
        });
    }

    bool read_pseudocode(std::vector<model::PseudocodeRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        return paginate_locked(kDecompilationPageSize, out, [&](int ps, int off, auto& dest, std::size_t& count) {
            auto listed = client_.ListDecompilations(kAllAddressesMin, kAllAddressesMax, ps, off, decompile_timeout_ms());
            if (!ok_or_record_error_locked(listed, "ListDecompilations")) return false;
            const auto& rows = listed.value->decompilations;
            count = rows.size();
            dest.reserve(dest.size() + count);
            for (const auto& row : rows) {
                auto detail = to_decompilation_detail(row);
                model::PseudocodeRow mapped;
                mapped.func_addr = detail.func_addr;
                mapped.func_name = detail.func_name;
                mapped.text = detail.pseudocode;
                mapped.is_stale = (!detail.completed || detail.is_fallback) ? 1 : 0;
                mapped.prototype = detail.prototype;
                mapped.completed = detail.completed ? 1 : 0;
                mapped.is_fallback = detail.is_fallback ? 1 : 0;
                mapped.error_message = detail.error_message;
                dest.push_back(std::move(mapped));
            }
            return true;
        });
    }

    // Per-function P-code via the DecompilerService/GetPcode RPC — the Ghidra leg of the
    // cross-tool low-IR. maturity selects High (refined SSA) or Raw (per-instruction, non-SSA).
    // One GetPcode per function (filter by func_addr). is_ssa/maturity/stage from the RETURNED rung.
    bool read_pcode_at(std::int64_t address, model::PcodeMaturity maturity,
                       std::vector<model::PcodeOpRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        trace_rpc_locked("GetPcode");
        auto req_mat = maturity == model::PcodeMaturity::Raw
                           ? libghidra::client::PcodeMaturity::Raw
                           : libghidra::client::PcodeMaturity::High;
        auto got = client_.GetPcode(to_u64(address), req_mat, decompile_timeout_ms());
        if (!ok_or_record_error_locked(got, "GetPcode")) return false;
        // Not found, or the function CONTAINING an interior address: func_addr
        // is entry-exact, so neither yields rows.
        if (!got.value->pcode.has_value() ||
            to_i64(got.value->pcode->function_entry_address) != address) {
            last_error_.clear();
            return true;
        }
        const auto& rec = *got.value->pcode;
        if (!rec.completed) {
            last_error_ = rec.error_message.empty()
                ? "GetPcode returned an incomplete result"
                : "GetPcode incomplete: " + rec.error_message;
            xsql::set_vtab_error(last_error_);
            out.clear();
            return false;
        }
        const bool raw = rec.maturity == libghidra::client::PcodeMaturity::Raw;
        out.reserve(rec.ops.size());
        for (const auto& op : rec.ops) {
            model::PcodeOpRow r;
            r.func_addr = address;
            r.seq = static_cast<int>(op.seq);
            r.addr = static_cast<std::int64_t>(op.addr);
            r.has_addr = op.has_address ? 1 : 0;
            r.op = op.op;
            r.has_output = op.has_output ? 1 : 0;
            r.output_kind = op.has_output ? op.output.kind : "";
            r.output_size = op.has_output ? static_cast<int>(op.output.size) : 0;
            r.input_count = static_cast<int>(op.inputs.size());
            r.is_ssa = raw ? 0 : 1;
            r.maturity = raw ? "raw" : "high";
            r.stage = raw ? "raw" : "ssa";
            out.push_back(std::move(r));
        }
        last_error_.clear();
        return true;
    }

    // Per-function P-code value operands (varnodes) via the same GetPcode RPC — output +
    // inputs of every op, projected to the 5-kind model (kind arrives already-modeled).
    bool read_pcode_varnodes_at(std::int64_t address, model::PcodeMaturity maturity,
                                std::vector<model::PcodeVarnodeRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        trace_rpc_locked("GetPcode");
        auto req_mat = maturity == model::PcodeMaturity::Raw
                           ? libghidra::client::PcodeMaturity::Raw
                           : libghidra::client::PcodeMaturity::High;
        auto got = client_.GetPcode(to_u64(address), req_mat, decompile_timeout_ms());
        if (!ok_or_record_error_locked(got, "GetPcode")) return false;
        // Not found, or the function CONTAINING an interior address: func_addr
        // is entry-exact, so neither yields rows.
        if (!got.value->pcode.has_value() ||
            to_i64(got.value->pcode->function_entry_address) != address) {
            last_error_.clear();
            return true;
        }
        const auto& rec = *got.value->pcode;
        if (!rec.completed) {
            last_error_ = rec.error_message.empty()
                ? "GetPcode returned an incomplete result"
                : "GetPcode incomplete: " + rec.error_message;
            xsql::set_vtab_error(last_error_);
            out.clear();
            return false;
        }
        const bool raw = rec.maturity == libghidra::client::PcodeMaturity::Raw;
        const char* mat_name = raw ? "raw" : "high";
        const char* stage_name = raw ? "raw" : "ssa";
        auto emit = [&](int op_seq, int& idx, const char* role, const auto& vn) {
            model::PcodeVarnodeRow r;
            r.func_addr = address;
            r.op_seq = op_seq;
            r.operand_index = idx++;
            r.role = role;
            r.kind = vn.kind;
            r.space = vn.space;
            r.offset = static_cast<std::int64_t>(vn.offset);
            r.size = static_cast<int>(vn.size);
            r.maturity = mat_name;
            r.stage = stage_name;
            out.push_back(std::move(r));
        };
        for (const auto& op : rec.ops) {
            int idx = 0;
            if (op.has_output) emit(static_cast<int>(op.seq), idx, "out", op.output);
            for (const auto& in : op.inputs) emit(static_cast<int>(op.seq), idx, "in", in);
        }
        last_error_.clear();
        return true;
    }

    bool read_instructions(std::vector<model::InstructionRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        // As with functions and data items, cursor by address instead of making
        // the host rescan and skip a growing offset for every page.
        constexpr int page_size = 4096;
        std::uint64_t range_start = kAllAddressesMin;
        for (;;) {
            if (xsql::vtab_interrupted()) {
                out.clear();
                return false;
            }
            auto listed = client_.ListInstructions(
                range_start, kAllAddressesMax, page_size, 0);
            if (!ok_or_record_error_locked(listed, "ListInstructions")) {
                out.clear();
                return false;
            }
            const auto& rows = listed.value->instructions;
            if (rows.empty()) break;
            out.reserve(out.size() + rows.size());
            for (const auto& row : rows) {
                out.push_back(map_instruction(row));
            }
            if (rows.size() < static_cast<std::size_t>(page_size)) break;
            const std::uint64_t last = rows.back().address;
            if (last == kAllAddressesMax) break;
            range_start = last + 1;
        }
        last_error_.clear();
        return true;
    }

    // func_addr is left 0 here; the table layer range-maps `address` into the
    // function set (like instructions). An operand sits at its instruction's
    // start address, so no byte-span low-slack widening is needed for the range.
    bool read_instruction_operands(std::vector<model::InstructionOperandRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        return paginate_locked(4096, out, [&](int ps, int off, auto& dest, std::size_t& count) {
            auto listed = client_.ListInstructionOperands(kAllAddressesMin, kAllAddressesMax, ps, off);
            if (!ok_or_record_error_locked(listed, "ListInstructionOperands")) return false;
            const auto& rows = listed.value->operands;
            count = rows.size();
            dest.reserve(dest.size() + count);
            for (const auto& row : rows) {
                model::InstructionOperandRow mapped;
                mapped.address = to_i64(row.address);
                mapped.operand_index = static_cast<int>(row.operand_index);
                mapped.text = row.text;
                mapped.type_name = row.type_name;
                mapped.ref_type = row.ref_type;
                dest.push_back(std::move(mapped));
            }
            return true;
        });
    }

    bool read_instruction_operands_in_range(
            std::int64_t start_address,
            std::int64_t end_address,
            std::vector<model::InstructionOperandRow>& out) const override {
        out.clear();
        if (end_address < start_address) return true;
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        // The host uses an all-zero range as "all addresses", so [0, 0] must
        // be clamped client-side. address_window also preserves signed SQL
        // address ordering across the uint64 sign seam.
        for (const auto& span : address_window(start_address, end_address).unsigned_spans()) {
            std::vector<model::InstructionOperandRow> page;
            const bool ok = paginate_locked(
                4096, page,
                [&](int ps, int off, auto& dest, std::size_t& count) {
                    auto listed = client_.ListInstructionOperands(
                        span.lo, span.hi, ps, off);
                    if (!ok_or_record_error_locked(
                            listed, "ListInstructionOperands")) {
                        return false;
                    }
                    const auto& rows = listed.value->operands;
                    count = rows.size();
                    dest.reserve(dest.size() + count);
                    for (const auto& row : rows) {
                        const auto row_address = to_i64(row.address);
                        if (row.address < span.lo ||
                            row.address > span.hi ||
                            row_address < start_address ||
                            row_address > end_address) {
                            continue;
                        }
                        model::InstructionOperandRow mapped;
                        mapped.address = row_address;
                        mapped.operand_index =
                            static_cast<int>(row.operand_index);
                        mapped.text = row.text;
                        mapped.type_name = row.type_name;
                        mapped.ref_type = row.ref_type;
                        dest.push_back(std::move(mapped));
                    }
                    return true;
                });
            if (!ok) return false;
            out.insert(
                out.end(),
                std::make_move_iterator(page.begin()),
                std::make_move_iterator(page.end()));
        }
        last_error_.clear();
        return true;
    }

    bool read_instruction_at(std::int64_t address, model::InstructionRow& out) const override {
        out = {};
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        auto got = client_.GetInstruction(to_u64(address));
        if (!ok_or_record_error_locked(got, "GetInstruction")) return false;
        // No instruction starts here (inside one, in data, unmapped): the
        // record is absent -- libghidra's "not found".
        if (!got.value->instruction.has_value()) {
            last_error_.clear();
            return false;
        }
        out = map_instruction(*got.value->instruction);
        last_error_.clear();
        return true;
    }

    bool read_instructions_in_range(
            std::int64_t start_address,
            std::int64_t end_address,
            std::vector<model::InstructionRow>& out) const override {
        out.clear();
        if (end_address < start_address) return true;
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        for (const auto& span : address_window(start_address, end_address).unsigned_spans()) {
            const auto signed_start = to_i64(span.lo);
            const auto signed_end = to_i64(span.hi);
            // The host lists instructions by START address; an instruction can
            // begin up to (max ISA length - 1) bytes below the window and still
            // cover into it, so widen the low RPC bound by 16 (x86 max is 15)
            // and let the span-intersection filter clamp the result.
            const std::uint64_t lo = widen_low(span.lo, kInstructionLowSlackBytes);
            constexpr int page_size = 4096;
            std::uint64_t range_start = lo;
            for (;;) {
                if (xsql::vtab_interrupted()) {
                    out.clear();
                    return false;
                }
                auto listed = client_.ListInstructions(
                    range_start, span.hi, page_size, 0);
                if (!ok_or_record_error_locked(listed, "ListInstructions")) {
                    out.clear();
                    return false;
                }
                const auto& rows = listed.value->instructions;
                if (rows.empty()) break;
                for (const auto& row : rows) {
                    auto mapped = map_instruction(row);
                    if (byte_span_intersects_range(
                            mapped.address, instruction_byte_span(mapped),
                            signed_start, signed_end)) {
                        out.push_back(std::move(mapped));
                    }
                }
                if (rows.size() < static_cast<std::size_t>(page_size)) break;
                const std::uint64_t last = rows.back().address;
                if (last == span.hi || last == kAllAddressesMax) break;
                range_start = last + 1;
            }
        }
        last_error_.clear();
        return true;
    }

    bool read_comments(std::vector<model::CommentRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        // GetComments implements offsets by reopening the listing iterator and
        // collecting every preceding comment. Cursor by address instead so a
        // complete table read traverses each code-unit range only once. Retain
        // an offset only when one address has enough comment kinds to split a
        // page.
        constexpr int page_size = 4096;
        std::uint64_t range_start = kAllAddressesMin;
        int offset_at_start = 0;
        for (;;) {
            if (xsql::vtab_interrupted()) {
                out.clear();
                return false;
            }
            auto listed = client_.GetComments(
                range_start, kAllAddressesMax, page_size, offset_at_start);
            if (!ok_or_record_error_locked(listed, "GetComments")) {
                out.clear();
                return false;
            }
            const auto& rows = listed.value->comments;
            if (rows.empty()) break;
            out.reserve(out.size() + rows.size());
            for (const auto& row : rows) {
                out.push_back(map_comment(row));
            }
            if (rows.size() < static_cast<std::size_t>(page_size)) break;

            const std::uint64_t last = rows.back().address;
            int trailing_at_last = 0;
            for (auto it = rows.rbegin();
                 it != rows.rend() && it->address == last; ++it) {
                ++trailing_at_last;
            }
            if (last == range_start) {
                offset_at_start += trailing_at_last;
            } else {
                range_start = last;
                offset_at_start = trailing_at_last;
            }
        }
        last_error_.clear();
        return true;
    }

    bool read_comments_at(std::int64_t address, std::vector<model::CommentRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) {
            return false;
        }
        // Narrow range: only fetch comments at this exact address.
        auto listed = client_.GetComments(to_u64(address), to_u64(address), 256, 0);
        if (!ok_or_record_error_locked(listed, "GetComments")) {
            out.clear();
            return false;
        }
        for (const auto& row : listed.value->comments) {
            if (to_i64(row.address) == address) {
                out.push_back(map_comment(row));
            }
        }
        last_error_.clear();
        return true;
    }

    bool read_comments_in_range(
        std::int64_t start_address,
        std::int64_t end_address,
        std::vector<model::CommentRow>& out) const override {
        out.clear();
        if (end_address < start_address) {
            return true;
        }
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) {
            return false;
        }
        // Split a sign-seam-crossing window into upper/lower unsigned ranges so
        // the GetComments RPC is not handed lo > hi (which returns nothing); the
        // per-window post-filter also neutralizes the host's 0/0 "all" sentinel.
        for (const auto& span : address_window(start_address, end_address).unsigned_spans()) {
            constexpr int page_size = 4096;
            std::uint64_t range_start = span.lo;
            int offset_at_start = 0;
            for (;;) {
                if (xsql::vtab_interrupted()) {
                    out.clear();
                    return false;
                }
                auto listed = client_.GetComments(
                    range_start, span.hi, page_size, offset_at_start);
                if (!ok_or_record_error_locked(listed, "GetComments")) {
                    out.clear();
                    return false;
                }
                const auto& rows = listed.value->comments;
                if (rows.empty()) break;
                out.reserve(out.size() + rows.size());
                for (const auto& row : rows) {
                    if (row.address >= span.lo &&
                        row.address <= span.hi) {
                        out.push_back(map_comment(row));
                    }
                }
                if (rows.size() < static_cast<std::size_t>(page_size)) break;

                const std::uint64_t last = rows.back().address;
                int trailing_at_last = 0;
                for (auto it = rows.rbegin();
                     it != rows.rend() && it->address == last; ++it) {
                    ++trailing_at_last;
                }
                if (last == range_start) {
                    offset_at_start += trailing_at_last;
                } else {
                    range_start = last;
                    offset_at_start = trailing_at_last;
                }
            }
        }
        return true;
    }

    bool read_breakpoints(std::vector<model::BreakpointRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        return paginate_locked(4096, out, [&](int ps, int off, auto& dest, std::size_t& count) {
            auto listed = client_.ListBreakpoints(kAllAddressesMin, kAllAddressesMax, ps, off, "", "");
            if (!ok_or_record_error_locked(listed, "ListBreakpoints")) return false;
            const auto& rows = listed.value->breakpoints;
            count = rows.size();
            dest.reserve(dest.size() + count);
            for (const auto& row : rows) {
                dest.push_back(map_breakpoint(row));
            }
            return true;
        });
    }

    bool read_breakpoints_at(std::int64_t address, std::vector<model::BreakpointRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        return paginate_locked(64, out, [&](int ps, int off, auto& dest, std::size_t& count) {
            auto listed = client_.ListBreakpoints(to_u64(address), to_u64(address), ps, off, "", "");
            if (!ok_or_record_error_locked(listed, "ListBreakpoints")) return false;
            const auto& rows = listed.value->breakpoints;
            count = rows.size();
            dest.reserve(dest.size() + count);
            for (const auto& row : rows) {
                if (to_i64(row.address) == address) {
                    dest.push_back(map_breakpoint(row));
                }
            }
            return true;
        });
    }

    bool read_bookmarks(std::vector<model::BookmarkRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        return paginate_locked(4096, out, [&](int ps, int off, auto& dest, std::size_t& count) {
            auto listed = client_.ListBookmarks(kAllAddressesMin, kAllAddressesMax, ps, off, "", "");
            if (!ok_or_record_error_locked(listed, "ListBookmarks")) return false;
            const auto& rows = listed.value->bookmarks;
            count = rows.size();
            dest.reserve(dest.size() + count);
            for (const auto& row : rows) {
                dest.push_back(map_bookmark(row));
            }
            return true;
        });
    }

    bool read_bookmarks_at(std::int64_t address, std::vector<model::BookmarkRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        return paginate_locked(64, out, [&](int ps, int off, auto& dest, std::size_t& count) {
            auto listed = client_.ListBookmarks(to_u64(address), to_u64(address), ps, off, "", "");
            if (!ok_or_record_error_locked(listed, "ListBookmarks")) return false;
            const auto& rows = listed.value->bookmarks;
            count = rows.size();
            dest.reserve(dest.size() + count);
            for (const auto& row : rows) {
                if (to_i64(row.address) == address) {
                    dest.push_back(map_bookmark(row));
                }
            }
            return true;
        });
    }

    bool read_function_tags(std::vector<model::FunctionTagRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) {
            return false;
        }
        auto listed = client_.ListFunctionTags();
        if (!ok_or_record_error_locked(listed, "ListFunctionTags")) {
            return false;
        }
        out.reserve(listed.value->tags.size());
        for (const auto& row : listed.value->tags) {
            model::FunctionTagRow mapped;
            mapped.name = row.name;
            mapped.comment = row.comment;
            out.push_back(std::move(mapped));
        }
        last_error_.clear();
        return true;
    }

    bool read_function_tag_mappings(std::vector<model::FunctionTagMappingRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) {
            return false;
        }
        auto listed = client_.ListFunctionTagMappings(0);
        if (!ok_or_record_error_locked(listed, "ListFunctionTagMappings")) {
            return false;
        }
        out.reserve(listed.value->mappings.size());
        for (const auto& row : listed.value->mappings) {
            model::FunctionTagMappingRow mapped;
            mapped.func_addr = to_i64(row.function_entry);
            mapped.tag_name = row.tag_name;
            out.push_back(std::move(mapped));
        }
        last_error_.clear();
        return true;
    }

    bool read_symbols(std::vector<model::SymbolRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        return paginate_locked(4096, out, [&](int ps, int off, auto& dest, std::size_t& count) {
            auto listed = client_.ListSymbols(kAllAddressesMin, kAllAddressesMax, ps, off);
            if (!ok_or_record_error_locked(listed, "ListSymbols")) return false;
            const auto& rows = listed.value->symbols;
            count = rows.size();
            dest.reserve(dest.size() + count);
            for (const auto& row : rows) {
                dest.push_back(map_symbol(row));
            }
            return true;
        });
    }

    bool read_symbols_at(std::int64_t address, std::vector<model::SymbolRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        return paginate_locked(64, out, [&](int ps, int off, auto& dest, std::size_t& count) {
            auto listed = client_.ListSymbols(to_u64(address), to_u64(address), ps, off);
            if (!ok_or_record_error_locked(listed, "ListSymbols")) return false;
            const auto& rows = listed.value->symbols;
            count = rows.size();
            dest.reserve(dest.size() + count);
            for (const auto& row : rows) {
                if (to_i64(row.address) == address) {
                    dest.push_back(map_symbol(row));
                }
            }
            return true;
        });
    }

    // A reference whose destination is a program (memory) address. Ghidra also
    // records references to stack and register variables and to external
    // symbols, whose destinations are offsets in other address spaces (stack 8,
    // EXTERNAL 7) that the integer address columns cannot tell from memory
    // addresses. xrefs keeps memory destinations only, as IDA's do: a call or
    // jump through an import is already a READ of its IAT/GOT slot from the same
    // instruction, and the import itself is in `imports`.
    static bool is_program_xref(const libghidra::client::XrefRecord& row) {
        return row.is_memory;
    }

    static model::XrefRow map_xref(const libghidra::client::XrefRecord& row) {
        model::XrefRow mapped;
        mapped.from_ea = to_i64(row.from_address);
        mapped.to_ea = to_i64(row.to_address);
        mapped.kind = row.ref_type;
        mapped.is_code = row.is_flow ? 1 : 0;
        // Ghidra partitions every RefType into exactly two final families:
        // DataRefType (isData()==true) and FlowType (isFlow()==true); RefType is
        // abstract, so isData() == !isFlow() for every reference. is_code already
        // carries isFlow(), so is_data is simply its complement. (Do NOT derive it
        // from is_memory == Reference.isMemoryReference(): that is address-space
        // dependent, not a data/flow distinction.)
        mapped.is_data = row.is_flow ? 0 : 1;
        return mapped;
    }

    static bool is_call_ref(const std::string& kind) {
        std::string lowered = kind;
        std::transform(lowered.begin(), lowered.end(), lowered.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });
        return lowered.find("call") != std::string::npos;
    }

    bool read_xrefs(std::vector<model::XrefRow>& out) const override {
        out.clear();
        std::vector<libghidra::client::XrefRecord> rows;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (!ensure_session_open_locked()) return false;
            if (!list_all_xrefs_locked(rows)) return false;
        }
        out.reserve(rows.size());
        for (const auto& row : rows) {
            if (is_program_xref(row)) out.push_back(map_xref(row));
        }
        return true;
    }

    // Every reference the host lists, every address space included.
    bool list_all_xrefs_locked(std::vector<libghidra::client::XrefRecord>& out) const {
        out.clear();
        // ListXrefs' host-side offset is also implemented by rescanning from the
        // beginning. Cursor on the source address and use offset only when a page
        // splits the references emitted by one instruction. This changes a full
        // xref materialization from quadratic rescanning to a linear walk.
        constexpr int page_size = 4096;
        std::uint64_t range_start = kAllAddressesMin;
        int offset_at_start = 0;
        for (;;) {
            if (xsql::vtab_interrupted()) {
                out.clear();
                return false;
            }
            auto listed = client_.ListXrefs(
                range_start, kAllAddressesMax, page_size, offset_at_start);
            if (!ok_or_record_error_locked(listed, "ListXrefs")) {
                out.clear();
                return false;
            }
            const auto& rows = listed.value->xrefs;
            if (rows.empty()) break;
            out.insert(out.end(), rows.begin(), rows.end());
            if (rows.size() < static_cast<std::size_t>(page_size)) break;

            const std::uint64_t last = rows.back().from_address;
            int trailing_at_last = 0;
            for (auto it = rows.rbegin();
                 it != rows.rend() && it->from_address == last; ++it) {
                ++trailing_at_last;
            }
            if (last == range_start) {
                offset_at_start += trailing_at_last;
            } else {
                range_start = last;
                offset_at_start = trailing_at_last;
            }
        }
        last_error_.clear();
        return true;
    }

    bool read_xrefs_from(
        std::int64_t from_address,
        std::vector<model::XrefRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        const std::uint64_t address = to_u64(from_address);
        return paginate_locked(4096, out,
            [&](int page_size, int offset, auto& dest, std::size_t& count) {
                auto listed = client_.ListXrefs(
                    address, address, page_size, offset);
                if (!ok_or_record_error_locked(listed, "ListXrefs")) return false;
                const auto& rows = listed.value->xrefs;
                count = rows.size();
                dest.reserve(dest.size() + count);
                for (const auto& row : rows) {
                    if (is_program_xref(row)) dest.push_back(map_xref(row));
                }
                return true;
            });
    }

    bool read_xrefs_to(
        std::int64_t to_address,
        std::vector<model::XrefRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        const std::uint64_t address = to_u64(to_address);
        return paginate_locked(4096, out,
            [&](int page_size, int offset, auto& dest, std::size_t& count) {
                auto listed = client_.ListXrefsTo(address, page_size, offset);
                if (!ok_or_record_error_locked(listed, "ListXrefsTo")) return false;
                const auto& rows = listed.value->xrefs;
                count = rows.size();
                dest.reserve(dest.size() + count);
                for (const auto& row : rows) {
                    if (is_program_xref(row)) dest.push_back(map_xref(row));
                }
                return true;
            });
    }

    bool read_xrefs_from_function(
        std::int64_t function_address,
        std::vector<model::XrefRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) return false;
        return paginate_locked(4096, out,
            [&](int page_size, int offset, auto& dest, std::size_t& count) {
                auto listed = client_.ListXrefsFromFunction(
                    to_u64(function_address), page_size, offset);
                if (!listed.ok() && is_absent_subject(listed)) {
                    count = 0;
                    return true;  // no function there -> no rows
                }
                if (!ok_or_record_error_locked(listed, "ListXrefsFromFunction")) return false;
                const auto& rows = listed.value->xrefs;
                count = rows.size();
                dest.reserve(dest.size() + count);
                for (const auto& row : rows) {
                    if (is_program_xref(row)) dest.push_back(map_xref(row));
                }
                return true;
            });
    }

    bool read_program_info(model::ProgramInfoRow& out) const override {
        out = {};
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) {
            return false;
        }

        libghidra::client::RevisionResponse observed;
        if (!load_program_metadata_locked(observed)) return false;
        auto status = client_.GetStatus();
        if (!ok_or_record_error_locked(status, "GetStatus")) {
            return false;
        }
        out.tool_name = status.value->service_name.empty() ? "libghidra" : status.value->service_name;
        out.analysis_id = std::string("libghidra:") + status.value->host_mode;
        out.is_headless = status.value->host_mode == "headless" ? 1 : 0;
        out.revision = to_i64(observed.modification_number);
        out.program_id = std::to_string(observed.program_id);
        out.binding_id = observed.binding_id;
        out.program_path = observed.program_path;
        out.program_name = opened_program_->program_name;
        out.language_id = opened_program_->language_id;
        out.compiler_spec = opened_program_->compiler_spec;
        out.image_base = to_i64(opened_program_->image_base);
        out.md5 = opened_program_->md5;
        out.sha256 = opened_program_->sha256;
        out.executable_format = opened_program_->executable_format;
        out.entry_point = to_i64(opened_program_->entry_point);
        out.has_entry_point = opened_program_->has_entry_point;
        out.pointer_size_bytes = opened_program_->pointer_size_bytes;
        out.language_size_bits = opened_program_->language_size_bits;
        out.processor = opened_program_->processor;
        out.endianness = opened_program_->endianness;
        if (opened_program_->default_address_space)
            out.default_address_space = map_space(*opened_program_->default_address_space);
        auto after = client_.GetRevision();
        if (!ok_or_record_error_locked(after, "GetRevision")) { out = {}; return false; }
        if (revision_token(observed) != revision_token(*after.value)) {
            opened_program_.reset(); metadata_revision_.reset(); out = {};
            last_error_ = "source_context_changed: source changed during program metadata read";
            return false;
        }
        last_error_.clear();
        return true;
    }

    // Identity fields only: modification_number / file_version move on saves
    // and edits, not on program switches, so they stay out of the key.
    static std::string program_identity_key(const libghidra::client::RevisionResponse& rev) {
        return std::to_string(rev.program_id) + '\x1f' + rev.program_path + '\x1f' + rev.file_id + '\x1f' + rev.binding_id;
    }

    static SourceFreshnessToken revision_token(const libghidra::client::RevisionResponse& rev) {
        return {std::to_string(rev.program_id), to_i64(rev.modification_number), rev.program_path,
                rev.file_id, rev.file_version, rev.file_last_modified_time, rev.binding_id};
    }

    bool load_program_metadata_locked(libghidra::client::RevisionResponse& observed) const {
        auto before = client_.GetRevision();
        if (!ok_or_record_error_locked(before, "GetRevision")) {
            opened_program_.reset(); metadata_revision_.reset(); return false;
        }
        observed = *before.value;
        if (observed.program_id == 0) {
            opened_program_.reset(); metadata_revision_.reset(); program_identity_switched_ = true;
            last_error_ = "not_loaded: no active program for metadata"; return false;
        }
        const auto token = revision_token(observed);
        if (opened_program_ && metadata_revision_ && *metadata_revision_ == token) return true;
        opened_program_.reset(); metadata_revision_.reset();
        libghidra::client::OpenProgramRequest request; // Remote metadata-only describe; never an old launch path.
        auto described = client_.OpenProgram(request);
        if (!ok_or_record_error_locked(described, "OpenProgram describe")) return false;
        if (described.value->program_name.empty()) {
            last_error_ = "not_loaded: active program description unavailable"; return false;
        }
        auto after = client_.GetRevision();
        if (!ok_or_record_error_locked(after, "GetRevision")) return false;
        if (token != revision_token(*after.value)) {
            last_error_ = "source_context_changed: source changed during program description"; return false;
        }
        opened_program_ = *described.value;
        metadata_revision_ = token;
        return true;
    }
    template<class Row>
    bool verify_metadata_revision_locked(const libghidra::client::RevisionResponse& before,
                                         std::vector<Row>& rows) const {
        auto after = client_.GetRevision();
        if (!ok_or_record_error_locked(after, "GetRevision")) { rows.clear(); return false; }
        if (revision_token(before) != revision_token(*after.value)) {
            rows.clear(); opened_program_.reset(); metadata_revision_.reset();
            last_error_ = "source_context_changed: source changed during qualified memory read";
            return false;
        }
        last_error_.clear();
        return true;
    }

    std::string transport_url() const override {
        return options_.base_url;
    }

    bool read_ui_context(model::UiContextSnapshot& out) const override {
        out = {};
        std::lock_guard<std::mutex> lock(mu_);
        auto rpc = client_.GetUiContext();
        if (!rpc.ok()) {
            out.available = false;
            out.source = "headless";
            out.error = rpc.status.message;
            return false;
        }
        const auto& src = *rpc.value;
        out.available = src.available;
        out.source = src.source.empty() ? (src.available ? "gui" : "headless") : src.source;
        out.timestamp_ms = src.timestamp_ms;
        out.sequence = src.sequence;
        out.error = src.error;
        auto map_view = [](const libghidra::client::UiViewInfo& v) {
            model::UiViewSnapshot m;
            m.name = v.name;
            m.title = v.title;
            m.sub_title = v.sub_title;
            m.owner = v.owner;
            m.category = v.category;
            m.is_address = v.is_address;
            m.is_decompiler = v.is_decompiler;
            m.is_chooser_like = v.is_chooser_like;
            m.visible = v.visible;
            m.is_focused = v.is_focused;
            return m;
        };
        auto map_range = [](const libghidra::client::UiRange& r) {
            model::UiRangeSnapshot m;
            m.has_range = r.has_range;
            m.start = r.start;
            m.end = r.end;
            m.range_count = r.range_count;
            m.byte_count = r.byte_count;
            m.preview_lines = r.preview_lines;
            m.text = r.text;
            return m;
        };
        if (src.focused_view) {
            out.focused_view = map_view(*src.focused_view);
        }
        out.open_views.reserve(src.open_views.size());
        for (const auto& v : src.open_views) {
            out.open_views.push_back(map_view(v));
        }
        out.code_context.has_address = src.code_context.has_address;
        out.code_context.addr = src.code_context.addr;
        out.code_context.address_space = src.code_context.address_space;
        out.code_context.location_kind = src.code_context.location_kind;
        out.code_context.source = src.code_context.source;
        if (src.code_context.function) {
            model::UiFunctionSnapshot fn;
            fn.name = src.code_context.function->name;
            fn.start = src.code_context.function->start;
            fn.end = src.code_context.function->end;
            fn.size = src.code_context.function->size;
            out.code_context.function = std::move(fn);
        }
        if (src.code_context.block) {
            model::UiBlockSnapshot blk;
            blk.name = src.code_context.block->name;
            blk.start = src.code_context.block->start;
            blk.end = src.code_context.block->end;
            out.code_context.block = std::move(blk);
        }
        if (src.code_context.decompiler) {
            model::UiDecompilerSnapshot dc;
            dc.line_number = src.code_context.decompiler->line_number;
            dc.char_pos = src.code_context.decompiler->char_pos;
            dc.token_text = src.code_context.decompiler->token_text;
            dc.selected_text = src.code_context.decompiler->selected_text;
            dc.highlighted_text = src.code_context.decompiler->highlighted_text;
            dc.has_function_entry = src.code_context.decompiler->has_function_entry;
            dc.function_entry = src.code_context.decompiler->function_entry;
            out.code_context.decompiler = std::move(dc);
        }
        out.selection = map_range(src.selection);
        out.highlight = map_range(src.highlight);
        if (src.program) {
            model::UiProgramSnapshot p;
            p.project_path = src.program->project_path;
            p.project_name = src.program->project_name;
            p.program_path = src.program->program_path;
            p.program_name = src.program->program_name;
            p.sha256 = src.program->sha256;
            p.has_image_base = src.program->has_image_base;
            p.image_base = src.program->image_base;
            out.program = std::move(p);
        }
        last_error_.clear();
        return true;
    }

    bool navigate_ui(const model::UiNavigationRequest& req,
                     model::UiNavigationResult& out) override {
        out = {};
        std::lock_guard<std::mutex> lock(mu_);
        libghidra::client::NavigateUiRequest wire;
        wire.target_kind = req.target_kind;
        wire.has_addr = req.has_addr;
        wire.addr = req.addr;
        wire.address_space = req.address_space;
        wire.name = req.name;
        wire.view = req.view;
        wire.bring_to_front = req.bring_to_front;
        wire.has_selection = req.has_selection;
        wire.selection_start = req.selection_start;
        wire.selection_end = req.selection_end;
        auto rpc = client_.NavigateUi(wire);
        if (!ok_or_record_error_locked(rpc, "NavigateUi")) {
            out.diagnostic = last_error_;
            return false;
        }
        out.navigated = rpc.value->navigated;
        out.resolved_view = rpc.value->resolved_view;
        out.has_addr = rpc.value->has_addr;
        out.resolved_addr = rpc.value->resolved_addr;
        out.diagnostic = rpc.value->diagnostic;
        last_error_.clear();
        return out.navigated;
    }

    bool read_freshness_token(SourceFreshnessToken& out) const override {
        out = {};
        std::lock_guard<std::mutex> lock(mu_);
        annotation_binding_.reset();
        if (!ensure_session_open_locked()) {
            return false;
        }
        auto rev = client_.GetRevision();
        if (!ok_or_record_error_locked(rev, "GetRevision")) {
            return false;
        }
        // Program identity changed since the last check (host-side program
        // switch): cached program metadata (name, language, hashes, image base,
        // bitness) describes the previous program — refresh it before anyone
        // reads it. Row-level caches are invalidated separately by the engine
        // when this token changes.
        const std::string identity = program_identity_key(*rev.value);
        if (!last_program_identity_.empty() && identity != last_program_identity_) {
            program_identity_switched_ = true;
            opened_program_.reset(); metadata_revision_.reset();
        }
        last_program_identity_ = identity;
        out = revision_token(*rev.value);
        if (!metadata_revision_ || *metadata_revision_ != out) {
            opened_program_.reset(); metadata_revision_.reset();
        }
        if (out.program_id != "0" && !out.program_id.empty() && !out.binding_id.empty())
            annotation_binding_.emplace(out);
        last_error_.clear();
        return true;
    }

    bool read_program_revision(std::int64_t& out) const override {
        out = 0;
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) {
            return false;
        }
        auto rev = client_.GetRevision();
        if (!ok_or_record_error_locked(rev, "GetRevision")) {
            return false;
        }
        out = to_i64(rev.value->modification_number);
        last_error_.clear();
        return true;
    }

    bool read_capabilities(std::vector<model::CapabilityRow>& out) const override {
        out.clear();
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) {
            return false;
        }

        auto caps = client_.GetCapabilities();
        if (!ok_or_record_error_locked(caps, "GetCapabilities")) {
            out.clear();
            return false;
        }

        out.reserve(caps.value->size());
        for (const auto& cap : *caps.value) {
            model::CapabilityRow mapped;
            mapped.area = "libghidra";
            mapped.feature = cap.id;
            mapped.state = cap.status;
            mapped.notes = cap.note;
            mapped.since_rev.clear();
            out.push_back(std::move(mapped));
        }

        auto rev = client_.GetRevision();
        if (rev.ok()) {
            const auto since = std::to_string(rev.value->modification_number);
            for (auto& row : out) {
                row.since_rev = since;
            }
        }
        last_error_.clear();
        return true;
    }

    bool read_live_meta(std::vector<model::LiveMetaRow>& out) const override {
        out.clear();
        last_error_.clear();
        return false;
    }

    bool rename_function(std::int64_t address, const std::string& name) override {
        // Other writable function-name tables use this bool surface. A guarded
        // call must retain its originating acknowledgment just like funcs.name.
        const bool guarded=expected_contexts_.contains(this);
        if(guarded && !MutationReceiptSink::reserve(this,name))return false;
        model::FunctionRenameResult result;
        if(!rename_function_with_result(address,name,result))return false;
        return !guarded || MutationReceiptSink::publish(this,result);
    }
    bool rename_function_with_result(std::int64_t address, const std::string& name,
                                     model::FunctionRenameResult& result) override {
        result = {};
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked(true)) return false;
        trace_rpc_locked("RenameFunction");
        const auto found = expected_contexts_.find(this);
        const auto expected = found == expected_contexts_.end()
            ? std::optional<libghidra::client::ExpectedProgramContext>{}
            : std::optional<libghidra::client::ExpectedProgramContext>{found->second};
        if (expected) {
            const bool entry_set=supports_feature_locked("functions.rename.entry_set.v1");
            if(!entry_set && !last_error_.empty())return false;
            MutationReceiptSink::observe_expected_context(this,expected->binding_id,*expected->modification_number,entry_set);
        }
        auto renamed = client_.RenameFunction(to_u64(address), name, expected);
        if (!ok_or_record_error_locked(renamed, "RenameFunction")) return false;
        if (!renamed.value->renamed) { last_error_ = "RenameFunction: native mutation was not acknowledged"; return false; }
        result.canonical_name = renamed.value->name;
        if (renamed.value->receipt) {
            const auto& receipt = *renamed.value->receipt;
            if (!expected || !receipt.effect_context.modification_number || receipt.effect_context.binding_id.empty() ||
                receipt.effect_context.binding_id != expected->binding_id || receipt.entry_address != to_u64(address) || receipt.address_space_name.empty()) {
                last_error_ = "mutation_acknowledged: invalid native receipt"; return false;
            }
            result.receipt = model::FunctionMutationReceipt{receipt.effect_context.binding_id,
                *receipt.effect_context.modification_number, receipt.subject_symbol_id,
                receipt.entry_address, receipt.address_space_name};
        }
        last_error_.clear(); return true;
    }

    bool rename_symbol(
        std::int64_t address, const std::string& old_name, const std::string& new_name) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        // old_name picks exactly one symbol at the address, so a secondary
        // label is renamed rather than the address's primary symbol.
        auto renamed = client_.RenameSymbol(to_u64(address), new_name, old_name);
        return ok_or_record_error_locked(renamed, "RenameSymbol");
    }

    bool delete_symbol(std::int64_t address, const std::string& name) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto deleted = client_.DeleteSymbol(to_u64(address), name);
        return ok_or_record_error_locked(deleted, "DeleteSymbol");
    }

    bool rename_data_item(std::int64_t address, const std::string& new_name) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto renamed = client_.RenameDataItem(to_u64(address), new_name);
        return ok_or_record_error_locked(renamed, "RenameDataItem");
    }

    bool set_data_item_type(std::int64_t address, const std::string& new_type) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto updated = client_.ApplyDataType(to_u64(address), new_type);
        return ok_or_record_error_locked(updated, "ApplyDataType");
    }

    bool delete_data_item(std::int64_t address) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto deleted = client_.DeleteDataItem(to_u64(address));
        return ok_or_record_error_locked(deleted, "DeleteDataItem");
    }

    bool create_symbol(std::int64_t address, const std::string& name) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        // A new label beside whatever the address has; never a rename.
        auto created = client_.CreateLabel(to_u64(address), name);
        return ok_or_record_error_locked(created, "CreateLabel");
    }

    bool create_data_item(std::int64_t address, const std::string& data_type, const std::string& name) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto applied = client_.ApplyDataType(to_u64(address), data_type);
        if (!ok_or_record_error_locked(applied, "ApplyDataType")) {
            return false;
        }
        if (!name.empty()) {
            auto renamed = client_.RenameDataItem(to_u64(address), name);
            if (!ok_or_record_error_locked(renamed, "RenameDataItem")) {
                return false;
            }
        }
        return true;
    }

    bool write_byte(std::int64_t address, std::uint8_t value) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto written = client_.WriteBytes(to_u64(address), {value});
        return ok_or_record_error_locked(written, "WriteBytes");
    }

    bool set_comment(std::int64_t address, const std::string& comment, bool repeatable) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto set = client_.SetComment(
            to_u64(address),
            repeatable ? libghidra::client::CommentKind::kRepeatable : libghidra::client::CommentKind::kEol,
            comment);
        return ok_or_record_error_locked(set, "SetComment");
    }

    bool delete_comment(std::int64_t address, bool repeatable) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto deleted = client_.DeleteComment(
            to_u64(address),
            repeatable ? libghidra::client::CommentKind::kRepeatable : libghidra::client::CommentKind::kEol);
        return ok_or_record_error_locked(deleted, "DeleteComment");
    }

    bool set_comment_by_kind(std::int64_t address, const std::string& comment, const std::string& kind) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto set = client_.SetComment(to_u64(address), string_to_comment_kind(kind), comment);
        return ok_or_record_error_locked(set, "SetComment");
    }

    bool delete_comment_by_kind(std::int64_t address, const std::string& kind) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto deleted = client_.DeleteComment(to_u64(address), string_to_comment_kind(kind));
        return ok_or_record_error_locked(deleted, "DeleteComment");
    }

    bool set_function_signature(std::int64_t owner_addr, const std::string& prototype) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        trace_rpc_locked("SetFunctionSignature");
        auto updated = client_.SetFunctionSignature(to_u64(owner_addr), prototype);
        return ok_or_record_error_locked(updated, "SetFunctionSignature");
    }

    bool create_memory_block(std::int64_t start_address, std::int64_t end_address,
                             const std::string& name, int perm, bool initialized) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        // end_address is exclusive and modulo 2^64 (0 ends at 0xFFFFFFFFFFFFFFFF).
        const std::uint64_t size = address_span_size(start_address, end_address);
        if (size == 0) {
            last_error_ = "create_memory_block: end_address must be above start_address "
                          "(unsigned)";
            return false;
        }
        trace_rpc_locked("CreateMemoryBlock");
        libghidra::client::CreateMemoryBlockSpec spec;
        spec.name = name;
        spec.start_address = to_u64(start_address);
        spec.size = size;
        spec.is_read = (perm & 4) != 0;
        spec.is_write = (perm & 2) != 0;
        spec.is_execute = (perm & 1) != 0;
        spec.initialized = initialized;
        spec.overlay = false;
        auto res = client_.CreateMemoryBlock(spec);
        return ok_or_record_error_locked(res, "CreateMemoryBlock");
    }

    bool remove_memory_block(std::int64_t address) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        trace_rpc_locked("RemoveMemoryBlock");
        auto res = client_.RemoveMemoryBlock(to_u64(address));
        return ok_or_record_error_locked(res, "RemoveMemoryBlock");
    }

    bool move_memory_block(std::int64_t address, std::int64_t new_start_address) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        trace_rpc_locked("MoveMemoryBlock");
        auto res = client_.MoveMemoryBlock(to_u64(address), to_u64(new_start_address));
        return ok_or_record_error_locked(res, "MoveMemoryBlock");
    }

    bool set_memory_block_attributes(std::int64_t address, const std::optional<std::string>& name,
                                     const std::optional<int>& perm,
                                     const std::optional<std::int64_t>& end_address) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        libghidra::client::SetMemoryBlockAttributesSpec spec;
        spec.address = to_u64(address);
        spec.name = name;
        if (perm.has_value()) {
            // perm bits R=4, W=2, X=1 -> the three independent host flags.
            spec.is_read = (*perm & 4) != 0;
            spec.is_write = (*perm & 2) != 0;
            spec.is_execute = (*perm & 1) != 0;
        }
        if (end_address.has_value()) {
            // ghidrasql models end as EXCLUSIVE and modulo 2^64 (0 is the end of
            // the address space); the host speaks Ghidra's INCLUSIVE end. Guard
            // the empty or backwards range rather than sending a wrapped end.
            if (address_span_size(address, *end_address) == 0) {
                last_error_ = "segments.end_addr must be above start_addr (unsigned; an "
                              "address >= 2^63 is a negative INTEGER)";
                return false;
            }
            spec.end_address = to_u64(*end_address) - 1;
        }
        trace_rpc_locked("SetMemoryBlockAttributes");
        auto res = client_.SetMemoryBlockAttributes(spec);
        return ok_or_record_error_locked(res, "SetMemoryBlockAttributes");
    }

    bool rename_function_param(std::int64_t func_addr, std::int64_t ordinal, const std::string& new_name) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto updated = client_.RenameFunctionParameter(to_u64(func_addr), static_cast<int>(ordinal), new_name);
        return ok_or_record_error_locked(updated, "RenameFunctionParameter");
    }

    bool set_function_param_type(
        std::int64_t func_addr,
        std::int64_t ordinal,
        const std::string& new_type) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto updated = client_.SetFunctionParameterType(to_u64(func_addr), static_cast<int>(ordinal), new_type);
        return ok_or_record_error_locked(updated, "SetFunctionParameterType");
    }

    bool rename_decomp_local(
        std::int64_t func_addr,
        const std::string& local_id,
        const std::string& new_name) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto updated = client_.RenameFunctionLocal(to_u64(func_addr), local_id, new_name);
        return ok_or_record_error_locked(updated, "RenameFunctionLocal");
    }

    bool set_decomp_local_type(
        std::int64_t func_addr,
        const std::string& local_id,
        const std::string& new_type) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto updated = client_.SetFunctionLocalType(to_u64(func_addr), local_id, new_type);
        return ok_or_record_error_locked(updated, "SetFunctionLocalType");
    }

    bool add_breakpoint(
        std::int64_t address,
        int type,
        std::int64_t size,
        const std::string& condition,
        const std::string& group) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto added = client_.AddBreakpoint(
            to_u64(address),
            breakpoint_kind_from_type(type),
            to_u64(size),
            true,
            condition,
            group);
        return ok_or_record_error_locked(added, "AddBreakpoint");
    }

    bool set_breakpoint_enabled(std::int64_t address, bool enabled) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto updated = client_.SetBreakpointEnabled(to_u64(address), enabled);
        return ok_or_record_error_locked(updated, "SetBreakpointEnabled");
    }

    bool set_breakpoint_type(std::int64_t address, int type) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto updated = client_.SetBreakpointKind(to_u64(address), breakpoint_kind_from_type(type));
        return ok_or_record_error_locked(updated, "SetBreakpointKind");
    }

    bool set_breakpoint_size(std::int64_t address, std::int64_t size) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto updated = client_.SetBreakpointSize(to_u64(address), to_u64(size));
        return ok_or_record_error_locked(updated, "SetBreakpointSize");
    }

    bool set_breakpoint_condition(std::int64_t address, const std::string& condition) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto updated = client_.SetBreakpointCondition(to_u64(address), condition);
        return ok_or_record_error_locked(updated, "SetBreakpointCondition");
    }

    bool set_breakpoint_group(std::int64_t address, const std::string& group) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto updated = client_.SetBreakpointGroup(to_u64(address), group);
        return ok_or_record_error_locked(updated, "SetBreakpointGroup");
    }

    bool delete_breakpoint(std::int64_t address) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto deleted = client_.DeleteBreakpoint(to_u64(address));
        return ok_or_record_error_locked(deleted, "DeleteBreakpoint");
    }

    bool add_bookmark(
        std::int64_t address,
        const std::string& type,
        const std::string& category,
        const std::string& comment) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto added = client_.AddBookmark(to_u64(address), type, category, comment);
        return ok_or_record_error_locked(added, "AddBookmark");
    }

    bool set_bookmark_type(
        std::int64_t address,
        const std::string& old_type,
        const std::string& old_category,
        const std::string& new_type) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        libghidra::client::BookmarkRecord existing;
        if (!find_bookmark_locked(to_u64(address), old_type, old_category, existing)) {
            return false;
        }
        auto deleted = client_.DeleteBookmark(to_u64(address), old_type, old_category);
        if (!ok_or_record_error_locked(deleted, "DeleteBookmark")) {
            return false;
        }
        auto added = client_.AddBookmark(to_u64(address), new_type, old_category, existing.comment);
        return ok_or_record_error_locked(added, "AddBookmark");
    }

    bool set_bookmark_category(
        std::int64_t address,
        const std::string& type,
        const std::string& old_category,
        const std::string& new_category) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        libghidra::client::BookmarkRecord existing;
        if (!find_bookmark_locked(to_u64(address), type, old_category, existing)) {
            return false;
        }
        auto deleted = client_.DeleteBookmark(to_u64(address), type, old_category);
        if (!ok_or_record_error_locked(deleted, "DeleteBookmark")) {
            return false;
        }
        auto added = client_.AddBookmark(to_u64(address), type, new_category, existing.comment);
        return ok_or_record_error_locked(added, "AddBookmark");
    }

    bool set_bookmark_comment(
        std::int64_t address,
        const std::string& type,
        const std::string& category,
        const std::string& comment) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        libghidra::client::BookmarkRecord existing;
        if (!find_bookmark_locked(to_u64(address), type, category, existing)) {
            return false;
        }
        auto deleted = client_.DeleteBookmark(to_u64(address), type, category);
        if (!ok_or_record_error_locked(deleted, "DeleteBookmark")) {
            return false;
        }
        auto added = client_.AddBookmark(to_u64(address), type, category, comment);
        return ok_or_record_error_locked(added, "AddBookmark");
    }

    bool delete_bookmark(
        std::int64_t address,
        const std::string& type,
        const std::string& category) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto deleted = client_.DeleteBookmark(to_u64(address), type, category);
        return ok_or_record_error_locked(deleted, "DeleteBookmark");
    }

    // -- Perf benchmarks ------------------------------------------------------

    bool add_perf_benchmark(const model::PerfBenchmarkRow& row) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto added = client_.AddPerfBenchmark(to_perf_record(row));
        return ok_or_record_error_locked(added, "AddPerfBenchmark");
    }

    // One host-side transaction per DELETE. The old list/clear/re-add
    // read-modify-write could permanently lose every surviving row if a
    // re-add failed mid-flight — never fall back to it.
    bool delete_perf_benchmark(const std::string& bench_id) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto deleted = client_.DeletePerfBenchmark(bench_id);
        return ok_or_record_error_locked(deleted, "DeletePerfBenchmark");
    }

    // -- Program options and analysis jobs ------------------------------------

    bool set_program_option(const std::string& scope, const std::string& key,
                            const std::string& value) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto applied = client_.SetProgramOption(scope, key, value);
        return ok_or_record_error_locked(applied, "SetProgramOption");
    }

    bool start_analysis(const std::string& mode, model::AnalysisPassRow& out) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto started = client_.StartAnalysis(mode);
        if (!ok_or_record_error_locked(started, "StartAnalysis")) {
            return false;
        }
        out = to_analysis_pass_row(started.value->job);
        last_error_.clear();
        return true;
    }

    bool cancel_analysis(std::int64_t pass_id) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto cancelled = client_.CancelAnalysis(static_cast<std::uint64_t>(pass_id));
        return ok_or_record_error_locked(cancelled, "CancelAnalysis");
    }

    // -- Function tags --------------------------------------------------------

    bool create_function_tag(
        const std::string& name,
        const std::string& comment) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto created = client_.CreateFunctionTag(name, comment);
        return ok_or_record_error_locked(created, "CreateFunctionTag");
    }

    bool delete_function_tag(const std::string& name) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto deleted = client_.DeleteFunctionTag(name);
        return ok_or_record_error_locked(deleted, "DeleteFunctionTag");
    }

    bool tag_function(
        std::int64_t func_addr,
        const std::string& tag_name) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto tagged = client_.TagFunction(to_u64(func_addr), tag_name);
        return ok_or_record_error_locked(tagged, "TagFunction");
    }

    bool untag_function(
        std::int64_t func_addr,
        const std::string& tag_name) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto untagged = client_.UntagFunction(to_u64(func_addr), tag_name);
        return ok_or_record_error_locked(untagged, "UntagFunction");
    }

    bool rename_type(const std::string& type_id, const std::string& new_name) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto updated = client_.RenameType(type_id, new_name);
        return ok_or_record_error_locked(updated, "RenameType");
    }

    bool create_type(
        const std::string& name,
        const std::string& kind,
        std::int64_t size,
        const std::string& declaration) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        (void)declaration;
        const std::string normalized_kind = kind.empty() ? "struct" : kind;
        auto created = client_.CreateType(name, normalized_kind, to_u64(size));
        return ok_or_record_error_locked(created, "CreateType");
    }

    bool delete_type(const std::string& type_id) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto deleted = client_.DeleteType(type_id);
        return ok_or_record_error_locked(deleted, "DeleteType");
    }

    bool create_type_alias(
        const std::string& name,
        const std::string& target_type) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto created = client_.CreateTypeAlias(name, target_type);
        return ok_or_record_error_locked(created, "CreateTypeAlias");
    }

    bool delete_type_alias(const std::string& type_id) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto deleted = client_.DeleteTypeAlias(type_id);
        return ok_or_record_error_locked(deleted, "DeleteTypeAlias");
    }

    bool set_type_alias_target(
        const std::string& type_id,
        const std::string& target_type) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto updated = client_.SetTypeAliasTarget(type_id, target_type);
        return ok_or_record_error_locked(updated, "SetTypeAliasTarget");
    }

    bool create_type_enum(
        const std::string& name,
        std::int64_t width,
        bool is_signed) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto created = client_.CreateTypeEnum(name, to_u64(width), is_signed);
        return ok_or_record_error_locked(created, "CreateTypeEnum");
    }

    bool delete_type_enum(const std::string& type_id) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto deleted = client_.DeleteTypeEnum(type_id);
        return ok_or_record_error_locked(deleted, "DeleteTypeEnum");
    }

    bool add_type_enum_member(
        const std::string& type_id,
        const std::string& name,
        std::int64_t value) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto created = client_.AddTypeEnumMember(type_id, name, value);
        return ok_or_record_error_locked(created, "AddTypeEnumMember");
    }

    bool delete_type_enum_member(
        const std::string& type_id,
        std::int64_t ordinal) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto deleted = client_.DeleteTypeEnumMember(type_id, to_u64(ordinal));
        return ok_or_record_error_locked(deleted, "DeleteTypeEnumMember");
    }

    bool rename_type_member(
        const std::string& parent_type_id,
        std::int64_t ordinal,
        const std::string& new_name) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto updated = client_.RenameTypeMember(parent_type_id, to_u64(ordinal), new_name);
        return ok_or_record_error_locked(updated, "RenameTypeMember");
    }

    bool add_type_member(
        const std::string& parent_type_id,
        const std::string& member_name,
        const std::string& member_type,
        std::int64_t size) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto created = client_.AddTypeMember(parent_type_id, member_name, member_type, to_u64(size));
        return ok_or_record_error_locked(created, "AddTypeMember");
    }

    bool delete_type_member(
        const std::string& parent_type_id,
        std::int64_t ordinal) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto deleted = client_.DeleteTypeMember(parent_type_id, to_u64(ordinal));
        return ok_or_record_error_locked(deleted, "DeleteTypeMember");
    }

    bool set_type_member_type(
        const std::string& parent_type_id,
        std::int64_t ordinal,
        const std::string& new_type) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto updated = client_.SetTypeMemberType(parent_type_id, to_u64(ordinal), new_type);
        return ok_or_record_error_locked(updated, "SetTypeMemberType");
    }

    bool set_type_member_comment(
        const std::string& parent_type_id,
        std::int64_t ordinal,
        const std::string& comment) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto updated = client_.SetTypeMemberComment(parent_type_id, to_u64(ordinal), comment);
        return ok_or_record_error_locked(updated, "SetTypeMemberComment");
    }

    bool rename_type_enum_member(
        const std::string& type_id,
        std::int64_t ordinal,
        const std::string& new_name) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto updated = client_.RenameTypeEnumMember(type_id, to_u64(ordinal), new_name);
        return ok_or_record_error_locked(updated, "RenameTypeEnumMember");
    }

    bool set_type_enum_member_value(
        const std::string& type_id,
        std::int64_t ordinal,
        std::int64_t new_value) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto updated = client_.SetTypeEnumMemberValue(type_id, to_u64(ordinal), new_value);
        return ok_or_record_error_locked(updated, "SetTypeEnumMemberValue");
    }

    bool set_type_enum_member_comment(
        const std::string& type_id,
        std::int64_t ordinal,
        const std::string& comment) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto updated = client_.SetTypeEnumMemberComment(type_id, to_u64(ordinal), comment);
        return ok_or_record_error_locked(updated, "SetTypeEnumMemberComment");
    }

    bool create_type_union(
        const std::string& name,
        std::int64_t size,
        const std::string& declaration) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        (void)declaration;
        auto created = client_.CreateType(name, "union", to_u64(size));
        return ok_or_record_error_locked(created, "CreateType");
    }

    bool delete_type_union(const std::string& type_id) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto deleted = client_.DeleteType(type_id);
        return ok_or_record_error_locked(deleted, "DeleteType");
    }

    bool save_database() override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto saved = client_.SaveProgram();
        return ok_or_record_error_locked(saved, "SaveProgram");
    }

    bool discard_changes() override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return false;
        }
        auto discarded = client_.DiscardProgram();
        return ok_or_record_error_locked(discarded, "DiscardProgram");
    }

    bool refresh() override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) {
            return false;
        }
        auto rev = client_.GetRevision();
        return ok_or_record_error_locked(rev, "GetRevision");
    }

    int parse_declarations(const std::string& source_text) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_writable_session_open_locked()) {
            return -1;
        }
        auto parsed = client_.ParseDeclarations(source_text);
        // All or nothing: a syntax error is parse_error and creates no type.
        if (!ok_or_record_error_locked(parsed, "ParseDeclarations")) {
            return -1;
        }
        return parsed.value->types_created;
    }

    std::string decompile(std::int64_t address) const override {
        auto detail = decompile_detail(address);
        return detail.has_value() ? detail->pseudocode : std::string{};
    }

    std::optional<model::DecompilationDetail> decompile_detail(std::int64_t address) const override {
        std::lock_guard<std::mutex> lock(mu_);
        if (!ensure_session_open_locked()) {
            return std::nullopt;
        }
        auto decomp = client_.GetDecompilation(to_u64(address), decompile_timeout_ms());
        if (!ok_or_record_error_locked(decomp, "GetDecompilation")) {
            return std::nullopt;
        }
        // No function contains the address: not found, which is no rows, not
        // an error. A record always names its function's real entry (which
        // may be 0), so it is used as is.
        if (!decomp.value->decompilation.has_value()) {
            last_error_.clear();
            return std::nullopt;
        }
        auto detail = to_decompilation_detail(*decomp.value->decompilation);
        last_error_.clear();
        return detail;
    }

    bool has_authoritative_decompile_detail() const override {
        return true;
    }

private:
    static std::string to_decomp_local_role(libghidra::client::DecompileLocalKind kind) {
        switch (kind) {
            case libghidra::client::DecompileLocalKind::kParam:
                return "param";
            case libghidra::client::DecompileLocalKind::kTemp:
                return "temp";
            case libghidra::client::DecompileLocalKind::kLocal:
            case libghidra::client::DecompileLocalKind::kUnspecified:
            default:
                return "local";
        }
    }

    static std::string decomp_token_kind_name(libghidra::client::DecompileTokenKind kind) {
        switch (kind) {
            case libghidra::client::DecompileTokenKind::kKeyword: return "keyword";
            case libghidra::client::DecompileTokenKind::kComment: return "comment";
            case libghidra::client::DecompileTokenKind::kType: return "type";
            case libghidra::client::DecompileTokenKind::kFunction: return "function";
            case libghidra::client::DecompileTokenKind::kVariable: return "variable";
            case libghidra::client::DecompileTokenKind::kConst: return "const";
            case libghidra::client::DecompileTokenKind::kParameter: return "parameter";
            case libghidra::client::DecompileTokenKind::kGlobal: return "global";
            case libghidra::client::DecompileTokenKind::kDefault: return "default";
            case libghidra::client::DecompileTokenKind::kError: return "error";
            case libghidra::client::DecompileTokenKind::kSpecial: return "special";
            default: return "unknown";
        }
    }

    static model::DecompilationDetail to_decompilation_detail(
        const libghidra::client::DecompilationRecord& row)
    {
        model::DecompilationDetail detail;
        detail.func_addr = to_i64(row.function_entry_address);
        detail.func_name = row.function_name;
        detail.prototype = row.prototype;
        detail.pseudocode = row.pseudocode;
        detail.completed = row.completed;
        detail.is_fallback = row.is_fallback;
        detail.error_message = row.error_message;
        detail.locals.reserve(row.locals.size());
        for (const auto& local : row.locals) {
            model::DecompLvarRow mapped;
            mapped.func_addr = detail.func_addr;
            mapped.local_id = local.local_id;
            mapped.name = local.name.empty() ? local.local_id : local.name;
            mapped.type = local.data_type;
            mapped.storage = local.storage;
            mapped.role = to_decomp_local_role(local.kind);
            mapped.func_name = detail.func_name;
            detail.locals.push_back(std::move(mapped));
        }
        detail.tokens.reserve(row.tokens.size());
        std::int64_t token_idx = 0;
        for (const auto& t : row.tokens) {
            model::DecompTokenRow mapped;
            mapped.func_addr = detail.func_addr;
            mapped.token_index = token_idx++;
            mapped.text = t.text;
            mapped.kind = decomp_token_kind_name(t.kind);
            mapped.line = t.line_number;
            mapped.column = t.column_offset;
            mapped.var_name = t.var_name;
            mapped.var_type = t.var_type;
            mapped.var_storage = t.var_storage;
            detail.tokens.push_back(std::move(mapped));
        }
        return detail;
    }

    // True when the host reported "there is no such function", which for a SQL
    // equality filter is an EMPTY RESULT, not an error.
    //
    // libghidra distinguishes "no function starts at this address" from "this
    // function has no references" -- a useful distinction for a direct RPC
    // caller. But these RPCs also back `WHERE src_func_addr = X`, and a SQL
    // filter whose value matches nothing must return zero rows; failing the
    // statement instead would make any query over a non-entry address an error,
    // which is ordinary usage (an address from a join, a user-supplied constant,
    // a doc example). So the code is translated to "no rows" at this boundary
    // and left intact at the RPC layer.
    template <typename T>
    static bool is_absent_subject(const libghidra::client::StatusOr<T>& status_or) {
        return status_or.status.code == "not_found";
    }

    template <typename T>
    bool ok_or_record_error_locked(const libghidra::client::StatusOr<T>& status_or, const char* op) const {
        if (status_or.ok()) {
            return true;
        }
        std::ostringstream out;
        out << op << " failed";
        if (!status_or.status.code.empty()) {
            out << " [" << status_or.status.code << "]";
        }
        if (!status_or.status.message.empty()) {
            out << ": " << status_or.status.message;
        }
        last_error_ = out.str();
        xsql::set_vtab_error(last_error_);
        return false;
    }

    // Paginated read helper. `fetch_page` is called with (page_size, offset) and
    // must return true on success, writing items into `out` and setting `count`
    // to the number of items fetched.
    template <typename ModelRow, typename FetchPage>
    bool paginate_locked(int page_size, std::vector<ModelRow>& out, FetchPage&& fetch_page) const {
        int offset = 0;
        for (;;) {
            if (xsql::vtab_interrupted()) {
                out.clear();
                return false;
            }
            std::size_t count = 0;
            if (!fetch_page(page_size, offset, out, count)) {
                out.clear();
                return false;
            }
            if (count == 0) break;
            if (count < static_cast<std::size_t>(page_size)) break;
            offset += static_cast<int>(count);
        }
        last_error_.clear();
        return true;
    }

    bool should_open_program_locked() const {
        return options_.auto_open_program || !options_.project_path.empty() ||
               !options_.project_name.empty() || !options_.program_path.empty();
    }
    bool annotation_bound_locked() const noexcept {
        return !options_.read_only && session_initialized_ && annotation_binding_ &&
            !annotation_binding_->program_id.empty() && annotation_binding_->program_id != "0" &&
            !annotation_binding_->binding_id.empty();
    }
    libghidra::client::Status annotation_readiness_locked() const {
        auto capabilities = client_.GetCapabilities();
        if (!capabilities.ok()) return std::move(capabilities.status);
        const libghidra::client::Capability* match = nullptr;
        for (const auto& capability : *capabilities.value) {
            if (capability.id != function_annotation::kNativeCapability) continue;
            if (match) return libghidra::client::Status::Error("not_supported", "ambiguous guarded NoReturn capability");
            match = &capability;
        }
        if (!match) return libghidra::client::Status::Error("not_supported", "guarded NoReturn capability absent");
        if (match->status == "degraded")
            return libghidra::client::Status::Error("access_conflict", match->note);
        if (match->status != "ready")
            return libghidra::client::Status::Error("not_supported", match->note);
        return libghidra::client::Status::Ok();
    }

    bool should_open_project_locked() const {
        return !options_.project_path.empty() || !options_.project_name.empty();
    }

    bool ensure_project_open_locked() const {
        if (opened_project_) {
            return true;
        }
        if (should_open_program_locked() && !options_.program_path.empty()) {
            return ensure_session_open_locked();
        }
        if (!should_open_project_locked()) {
            return true;
        }
        libghidra::client::OpenProjectRequest req;
        req.project_path = options_.project_path;
        req.project_name = options_.project_name;
        req.create = false;
        req.read_only = options_.read_only;
        auto opened = client_.OpenProject(req);
        if (!ok_or_record_error_locked(opened, "OpenProject")) {
            return false;
        }
        opened_project_ = true;
        last_error_.clear();
        return true;
    }

    bool ensure_writable_session_open_locked(bool guarded_operation = false) const {
        if (!guarded_operation && expected_contexts_.find(this) != expected_contexts_.end()) {
            last_error_ = "not_supported: operation does not support expected source context";
            xsql::set_vtab_error(last_error_); return false;
        }
        if (options_.read_only) {
            last_error_ = "SQL source is read-only";
            xsql::set_vtab_error(last_error_);
            return false;
        }
        return ensure_session_open_locked();
    }

    bool ensure_session_open_locked() const {
        if (session_initialized_) return true;
        if (!should_open_program_locked()) {
            session_initialized_ = true;
            return true;
        }
        libghidra::client::OpenProgramRequest req;
        if (program_identity_switched_) {
            // A host-side switch has been observed and the cached describe was
            // lost (e.g. a failed re-describe). Re-opening the launch-time
            // program_path here would actively switch the host BACK to the old
            // program as a side effect of a read — issue the blank metadata-only
            // describe of whatever is currently active instead.
        } else {
            req.project_path = options_.project_path;
            req.project_name = options_.project_name;
            req.program_path = options_.program_path;
            req.read_only = options_.read_only;
        }
        auto opened = client_.OpenProgram(req);
        if (!ok_or_record_error_locked(opened, "OpenProgram")) {
            return false;
        }
        opened_program_ = *opened.value;
        session_initialized_ = true;
        opened_project_ = true;
        last_error_.clear();
        return true;
    }

    bool find_bookmark_locked(
        std::uint64_t address,
        const std::string& type,
        const std::string& category,
        libghidra::client::BookmarkRecord& out) const {
        constexpr int kPageSize = 256;
        int offset = 0;
        for (;;) {
            auto listed = client_.ListBookmarks(address, address, kPageSize, offset, type, category);
            if (!ok_or_record_error_locked(listed, "ListBookmarks")) {
                return false;
            }
            const auto& rows = listed.value->bookmarks;
            if (rows.empty()) {
                break;
            }
            for (const auto& row : rows) {
                if (row.address == address && row.type == type && row.category == category) {
                    out = row;
                    last_error_.clear();
                    return true;
                }
            }
            if (rows.size() < static_cast<std::size_t>(kPageSize)) {
                break;
            }
            offset += static_cast<int>(rows.size());
        }
        last_error_ =
            "bookmark not found at " + to_hex(to_i64(address)) + " (" + type + "/" + category + ")";
        return false;
    }

    // Straddle slack for the *_in_range low RPC bound. The host lists items by
    // START address with INCLUSIVE u64 bounds, so an item beginning below a
    // window but covering into it needs the low bound widened:
    //   * instructions: 16 bytes is a hard bound (longest x86 encoding is 15).
    //   * strings/data items: sizes are unbounded, so 4096 is a documented
    //     heuristic — an item LARGER than the slack that starts more than the
    //     slack below the window is missed and its in-window bytes fall back to
    //     'raw'/'data-less' attribution (their VALUES stay correct; values come
    //     from ReadBytes paging, never from the item listing).
    static constexpr std::uint64_t kInstructionLowSlackBytes = 16;
    static constexpr std::uint64_t kItemLowSlackBytes = 4096;

    // The host RPCs take INCLUSIVE unsigned bounds, while model addresses are
    // ordered by SIGNED value (the SQL convention: an address >= 2^63 is a
    // negative INTEGER). A signed window's unsigned spans, in SQL order, come
    // from xsql::Int64KeyRange::unsigned_spans(): one span, or two for a window
    // crossing zero (e.g. an unconstrained scan), the part >= 2^63 first.
    static xsql::Int64KeyRange address_window(std::int64_t start, std::int64_t end) {
        xsql::Int64KeyRange range;
        range.constrain(xsql::ConstraintOp::Ge, start);
        range.constrain(xsql::ConstraintOp::Le, end);
        return range;
    }

    static std::uint64_t widen_low(std::uint64_t lo, std::uint64_t slack) {
        return lo >= slack ? lo - slack : 0;
    }

    // Addresses cross the SQL boundary as the same 64-bit pattern (SQLite has
    // no unsigned type), matching the idasql/bnsql convention: an address in
    // the upper half (>= 2^63, e.g. an ARM64 kernel VA) surfaces as a negative
    // INTEGER but round-trips exactly. Saturating/clamping here would collapse
    // every high address onto one value and break joins and point lookups.
    static std::int64_t to_i64(std::uint64_t value) {
        return static_cast<std::int64_t>(value);
    }

    static std::uint64_t to_u64(std::int64_t value) {
        return static_cast<std::uint64_t>(value);
    }

    static libghidra::client::PerfBenchmarkRecord to_perf_record(
        const model::PerfBenchmarkRow& row) {
        libghidra::client::PerfBenchmarkRecord rec;
        rec.bench_id = row.bench_id;
        rec.query_family = row.query_family;
        rec.dataset_profile = row.dataset_profile;
        rec.cold_ms_p50 = row.cold_ms_p50;
        rec.cold_ms_p95 = row.cold_ms_p95;
        rec.warm_ms_p50 = row.warm_ms_p50;
        rec.warm_ms_p95 = row.warm_ms_p95;
        rec.throughput_qps = row.throughput_qps;
        rec.regression_pct = row.regression_pct;
        rec.status = row.status;
        return rec;
    }

    static std::string to_hex(std::int64_t value) {
        std::ostringstream out;
        out << "0x" << std::hex << std::uppercase << static_cast<unsigned long long>(to_u64(value));
        return out.str();
    }

    static model::FunctionRow map_function(const libghidra::client::FunctionRecord& row) {
        model::FunctionRow mapped;
        mapped.address = to_i64(row.entry_address);
        mapped.name = row.name;
        mapped.size = to_i64(row.size);
        // Wire end_address is INCLUSIVE (the function body's maxAddress); the
        // model is EXCLUSIVE. Prefer end_address + 1 over addr + size: Ghidra
        // function bodies can be non-contiguous, so size may undercount the
        // span. The == 0 sentinel means "not provided" (fall back to the span).
        mapped.end_ea = row.end_address != 0 ? to_i64(row.end_address + 1) : (mapped.address + mapped.size);
        mapped.flags = row.is_thunk ? 1 : 0;
        mapped.namespace_name = row.namespace_name;
        mapped.signature = row.prototype;
        mapped.param_count = static_cast<std::int64_t>(row.parameter_count);
        mapped.no_return = row.no_return;
        mapped.signature_source = row.signature_source;
        return mapped;
    }

    static model::SymbolRow map_symbol(const libghidra::client::SymbolRecord& row) {
        model::SymbolRow mapped;
        mapped.address = to_i64(row.address);
        mapped.name = row.name;
        mapped.symbol_kind = row.type;
        mapped.namespace_name = row.namespace_name;
        mapped.is_primary = row.is_primary ? 1 : 0;
        mapped.is_external = row.is_external ? 1 : 0;
        mapped.is_external_entry_point = row.is_external_entry_point ? 1 : 0;
        mapped.import_slot = to_i64(row.import_slot_address);
        mapped.native_symbol_id = std::to_string(row.symbol_id);
        if (!row.source.empty()) mapped.name_source = row.source;
        if (!row.full_name.empty()) mapped.full_name = row.full_name;
        return mapped;
    }

    static model::AddressSpaceInfo map_space(const libghidra::client::AddressSpaceDescriptor& space) {
        return {space.name, space.kind, space.address_size_bits, space.addressable_unit_size_bytes,
                space.min_offset, space.max_offset, space.is_overlay, space.physical_space_name};
    }

    static model::StringRow map_string(const libghidra::client::DefinedStringRecord& row) {
        model::StringRow mapped;
        mapped.address = to_i64(row.address);
        mapped.content = row.value;
        mapped.length = static_cast<std::int64_t>(row.length);
        mapped.type = row.data_type;
        mapped.encoding = row.encoding;
        return mapped;
    }

    static model::DataItemRow map_data_item(const libghidra::client::DataItemRecord& row) {
        model::DataItemRow mapped;
        mapped.address = to_i64(row.address);
        mapped.name = row.name;
        mapped.data_type = row.data_type;
        mapped.size = to_i64(row.size);
        mapped.value_repr = row.value_repr;
        mapped.segment_name.clear();

        std::string lowered = mapped.data_type;
        std::transform(lowered.begin(), lowered.end(), lowered.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });
        mapped.is_string =
            lowered.find("string") != std::string::npos || lowered.find("char") != std::string::npos ? 1 : 0;
        mapped.is_initialized = 0;
        return mapped;
    }

    static model::InstructionRow map_instruction(const libghidra::client::InstructionRecord& row) {
        model::InstructionRow mapped;
        mapped.address = to_i64(row.address);
        mapped.mnemonic = row.mnemonic;
        mapped.operands = row.operand_text;
        mapped.disasm = row.disassembly;
        mapped.size = static_cast<int>(row.length);
        mapped.bytes.clear();
        return mapped;
    }

    static std::string comment_kind_to_string(libghidra::client::CommentKind kind) {
        switch (kind) {
            case libghidra::client::CommentKind::kEol:
                return "eol";
            case libghidra::client::CommentKind::kPre:
                return "pre";
            case libghidra::client::CommentKind::kPost:
                return "post";
            case libghidra::client::CommentKind::kPlate:
                return "plate";
            case libghidra::client::CommentKind::kRepeatable:
                return "repeatable";
            case libghidra::client::CommentKind::kUnspecified:
            default:
                return "unspecified";
        }
    }

    static model::CommentRow map_comment(const libghidra::client::CommentRecord& row) {
        model::CommentRow mapped;
        mapped.address = to_i64(row.address);
        mapped.comment = row.text;
        mapped.repeatable = row.kind == libghidra::client::CommentKind::kRepeatable ? 1 : 0;
        mapped.source = comment_kind_to_string(row.kind);
        return mapped;
    }

    static libghidra::client::CommentKind string_to_comment_kind(const std::string& kind) {
        std::string normalized = kind;
        std::transform(normalized.begin(), normalized.end(), normalized.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });
        if (normalized == "eol") return libghidra::client::CommentKind::kEol;
        if (normalized == "pre") return libghidra::client::CommentKind::kPre;
        if (normalized == "post") return libghidra::client::CommentKind::kPost;
        if (normalized == "plate") return libghidra::client::CommentKind::kPlate;
        if (normalized == "repeatable") return libghidra::client::CommentKind::kRepeatable;
        return libghidra::client::CommentKind::kEol;
    }

    static int breakpoint_type_from_kind(const std::string& kind) {
        std::string normalized = kind;
        std::transform(normalized.begin(), normalized.end(), normalized.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });
        if (normalized == "hardware" || normalized == "read" || normalized == "write" || normalized == "access") {
            return 1;
        }
        return 0;
    }

    static model::BreakpointRow map_breakpoint(const libghidra::client::BreakpointRecord& row) {
        model::BreakpointRow mapped;
        mapped.address = to_i64(row.address);
        mapped.enabled = row.enabled ? 1 : 0;
        mapped.type = breakpoint_type_from_kind(row.kind);
        mapped.size = to_i64(row.size);
        mapped.flags = 0;
        mapped.pass_count = 0;
        mapped.condition = row.condition;
        mapped.group = row.group;
        mapped.loc_type = 0;
        return mapped;
    }

    static model::BookmarkRow map_bookmark(const libghidra::client::BookmarkRecord& row) {
        model::BookmarkRow mapped;
        mapped.address = to_i64(row.address);
        mapped.type = row.type;
        mapped.category = row.category;
        mapped.comment = row.comment;
        return mapped;
    }

    static std::string normalize_type_kind(const std::string& kind) {
        std::string normalized = kind;
        std::transform(normalized.begin(), normalized.end(), normalized.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });
        if (normalized == "struct") {
            return "struct";
        }
        if (normalized == "union") {
            return "union";
        }
        if (normalized == "enum") {
            return "enum";
        }
        if (normalized == "typedef") {
            return "typedef";
        }
        if (normalized == "builtin") {
            return "primitive";
        }
        // Align Ghidra's kind tokens to the short tokens ghidrasql's derived flag
        // columns test. The Java side emits "POINTER"/"FUNCTION_DEF"; without these
        // mappings the kind passed through as "pointer"/"function_def", so
        // types.is_ptr (tests "ptr") and types.is_func (tests "func"/"function")
        // could never be 1 for a generic pointer builtin or a FunctionDefinition.
        if (normalized == "pointer") {
            return "ptr";
        }
        if (normalized == "function_def") {
            return "func";
        }
        return normalized.empty() ? "other" : normalized;
    }

    static std::string breakpoint_kind_from_type(int type) {
        return type == 0 ? "SOFTWARE" : "HARDWARE";
    }

    static bool rpc_trace_enabled() {
        const char* value = std::getenv("GHIDRASQL_RPC_TRACE");
        return value != nullptr && value[0] != '\0' && std::string(value) != "0";
    }

    void trace_rpc_locked(const char* op) const {
        if (!rpc_trace_enabled()) {
            return;
        }
        std::cerr << "[ghidrasql] libghidra RPC " << op << '\n';
    }

    int derive_bitness_locked() const {
        if (opened_program_ && opened_program_->language_size_bits
            && *opened_program_->language_size_bits <= static_cast<std::uint32_t>(std::numeric_limits<int>::max()))
            return static_cast<int>(*opened_program_->language_size_bits);
        return 0;
    }

    LibGhidraSourceOptions options_;
    mutable std::mutex mu_;
    mutable std::string last_error_;
    mutable std::optional<libghidra::client::OpenProgramResponse> opened_program_;
    mutable std::optional<SourceFreshnessToken> metadata_revision_;
    mutable std::optional<SourceFreshnessToken> annotation_binding_;
    mutable bool session_initialized_ = false;
    // Program identity observed at the last freshness check; a change means the
    // host switched programs and opened_program_ must be re-described.
    mutable std::string last_program_identity_;
    // Latched once any host-side program switch is observed: from then on the
    // launch-time options_.program_path describes a *previous* program and must
    // never be used as a fallback (a stale path next to fresh name/hashes).
    mutable bool program_identity_switched_ = false;
    mutable bool opened_project_ = false;
    // The imports by EXTERNAL-space offset (external_targets_locked), with the
    // program identity and modification number they were read at.
    mutable std::shared_ptr<const ExternalTargets> external_targets_;
    mutable std::string external_targets_key_;
    mutable libghidra::client::HttpClient client_;
};
#endif

std::shared_ptr<Source> create_libghidra_live_source(const LibGhidraSourceOptions& options) {
#ifdef GHIDRASQL_HAS_LIBGHIDRA
    return std::make_shared<LibGhidraSource>(options);
#else
    (void)options;
    return {};
#endif
}

}  // namespace ghidrasql
