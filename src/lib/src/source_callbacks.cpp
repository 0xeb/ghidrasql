// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#include <ghidrasql/source.hpp>
#include "internal/function_annotation_request.hpp"
#include "internal/function_facts_wire.hpp"
#include <algorithm>

namespace ghidrasql {
namespace {

class CallbackLiveSource final : public Source {
public:
    explicit CallbackLiveSource(SourceCallbacks callbacks)
        : callbacks_(std::move(callbacks))
    {}

    bool read_project_files(std::vector<model::ProjectFileRow>& out) const override {
        return read_rows(callbacks_.read_project_files, out);
    }

    bool read_functions(std::vector<model::FunctionRow>& out) const override {
        return read_rows(callbacks_.read_functions, out);
    }
    bool supports_function_scan() const override {
        return static_cast<bool>(callbacks_.read_function_page);
    }
    bool supports_function_index() const override {
        return callbacks_.consistent_freshness &&
            (callbacks_.read_function_page || callbacks_.read_function_entry_page) && callbacks_.read_freshness_token;
    }
    bool supports_function_entry_pages() const override {
        return static_cast<bool>(callbacks_.read_function_entry_page);
    }
    bool read_function_entry_page(std::uint64_t start, std::uint64_t end, std::size_t limit,
                                 FunctionEntryPage& out) const override {
        out = {};
        return callbacks_.read_function_entry_page && callbacks_.read_function_entry_page(start, end, limit, out);
    }
    bool supports_feature(const std::string& feature) const override {
        return std::find(callbacks_.features.begin(), callbacks_.features.end(), feature) != callbacks_.features.end();
    }
    bool read_primary_symbol_at(std::int64_t address, std::vector<model::SymbolRow>& out) const override {
        out.clear();
        return callbacks_.read_primary_symbol_at && callbacks_.read_primary_symbol_at(address, out);
    }
    bool read_memory_block_at(std::int64_t address, const std::optional<std::string>& space,
                              std::vector<model::MemoryBlockRow>& out) const override {
        out.clear();
        return callbacks_.read_memory_block_at && callbacks_.read_memory_block_at(address, space, out);
    }
    bool read_function_page(std::uint64_t start, std::uint64_t end, std::size_t limit,
                            std::vector<model::FunctionRow>& out) const override {
        out.clear();
        return callbacks_.read_function_page && callbacks_.read_function_page(start, end, limit, out);
    }

    bool read_function_at(std::int64_t address, model::FunctionRow& out) const override {
        if (callbacks_.read_function_at) {
            return callbacks_.read_function_at(address, out);
        }
        return Source::read_function_at(address, out);
    }

    bool read_segments(std::vector<model::SegmentRow>& out) const override {
        return read_rows(callbacks_.read_segments, out);
    }

    bool read_symbols(std::vector<model::SymbolRow>& out) const override {
        return read_rows(callbacks_.read_symbols, out);
    }

    bool read_symbols_at(std::int64_t address, std::vector<model::SymbolRow>& out) const override {
        if (callbacks_.read_symbols_at) {
            return callbacks_.read_symbols_at(address, out);
        }
        return Source::read_symbols_at(address, out);
    }

    bool read_imports(std::vector<model::ImportRow>& out) const override {
        return read_rows(callbacks_.read_imports, out);
    }

    bool read_exports(std::vector<model::ExportRow>& out) const override {
        return read_rows(callbacks_.read_exports, out);
    }

    bool read_strings(std::vector<model::StringRow>& out) const override {
        return read_rows(callbacks_.read_strings, out);
    }

    bool read_strings_at(std::int64_t address, std::vector<model::StringRow>& out) const override {
        if (callbacks_.read_strings_at) {
            return callbacks_.read_strings_at(address, out);
        }
        return Source::read_strings_at(address, out);
    }

    bool read_strings_in_range(
        std::int64_t start_address,
        std::int64_t end_address,
        std::vector<model::StringRow>& out) const override
    {
        if (callbacks_.read_strings_in_range) {
            return callbacks_.read_strings_in_range(start_address, end_address, out);
        }
        return Source::read_strings_in_range(start_address, end_address, out);
    }

    bool read_bytes(std::int64_t address, std::int64_t length,
                    std::vector<std::uint8_t>& out) const override {
        if (callbacks_.read_bytes) {
            return callbacks_.read_bytes(address, length, out);
        }
        return Source::read_bytes(address, length, out);
    }

    bool read_xrefs(std::vector<model::XrefRow>& out) const override {
        return read_rows(callbacks_.read_xrefs, out);
    }

    bool read_xrefs_to(
        std::int64_t to_address, std::vector<model::XrefRow>& out) const override {
        if (callbacks_.read_xrefs_to) {
            return callbacks_.read_xrefs_to(to_address, out);
        }
        return Source::read_xrefs_to(to_address, out);
    }

    bool read_xrefs_from_function(
        std::int64_t function_address,
        std::vector<model::XrefRow>& out) const override {
        if (callbacks_.read_xrefs_from_function) {
            return callbacks_.read_xrefs_from_function(function_address, out);
        }
        return Source::read_xrefs_from_function(function_address, out);
    }

    bool read_function_calls(std::vector<model::FunctionCallRow>& out) const override {
        return read_rows(callbacks_.read_function_calls, out);
    }

    bool read_leaf_functions(std::vector<model::FunctionRow>& out) const override {
        if (callbacks_.read_leaf_functions) {
            return callbacks_.read_leaf_functions(out);
        }
        return Source::read_leaf_functions(out);
    }

    bool read_call_edges(std::vector<model::CallEdgeRow>& out) const override {
        return read_rows(callbacks_.read_call_edges, out);
    }

    bool read_call_edges_at(
        std::int64_t call_site,
        std::vector<model::CallEdgeRow>& out) const override {
        if (callbacks_.read_call_edges_at) {
            return callbacks_.read_call_edges_at(call_site, out);
        }
        return Source::read_call_edges_at(call_site, out);
    }

    bool read_call_edges_from(
        std::int64_t function_address,
        std::vector<model::CallEdgeRow>& out) const override {
        if (callbacks_.read_call_edges_from) {
            return callbacks_.read_call_edges_from(function_address, out);
        }
        return Source::read_call_edges_from(function_address, out);
    }

    bool read_call_edges_to(
        std::int64_t function_address,
        std::vector<model::CallEdgeRow>& out) const override {
        if (callbacks_.read_call_edges_to) {
            return callbacks_.read_call_edges_to(function_address, out);
        }
        return Source::read_call_edges_to(function_address, out);
    }

    bool read_call_edges_to_addr(
        std::int64_t address,
        std::vector<model::CallEdgeRow>& out) const override {
        if (callbacks_.read_call_edges_to_addr) {
            return callbacks_.read_call_edges_to_addr(address, out);
        }
        return Source::read_call_edges_to_addr(address, out);
    }

    bool read_memory_blocks(std::vector<model::MemoryBlockRow>& out) const override {
        return read_rows(callbacks_.read_memory_blocks, out);
    }

    bool read_data_items(std::vector<model::DataItemRow>& out) const override {
        return read_rows(callbacks_.read_data_items, out);
    }

    bool read_data_items_at(std::int64_t address, std::vector<model::DataItemRow>& out) const override {
        if (callbacks_.read_data_items_at) {
            return callbacks_.read_data_items_at(address, out);
        }
        return Source::read_data_items_at(address, out);
    }

    bool read_data_items_in_range(
        std::int64_t start_address,
        std::int64_t end_address,
        std::vector<model::DataItemRow>& out) const override
    {
        if (callbacks_.read_data_items_in_range) {
            return callbacks_.read_data_items_in_range(start_address, end_address, out);
        }
        return Source::read_data_items_in_range(start_address, end_address, out);
    }

    bool read_blocks(std::vector<model::BlockRow>& out) const override {
        return read_rows(callbacks_.read_blocks, out);
    }

    bool read_cfg_edges(std::vector<model::CfgEdgeRow>& out) const override {
        return read_rows(callbacks_.read_cfg_edges, out);
    }

    bool read_switch_tables(std::vector<model::SwitchTableRow>& out) const override {
        return read_rows(callbacks_.read_switch_tables, out);
    }

    bool read_dominators(std::vector<model::DominatorRow>& out) const override {
        return read_rows(callbacks_.read_dominators, out);
    }

    bool read_post_dominators(std::vector<model::PostDominatorRow>& out) const override {
        return read_rows(callbacks_.read_post_dominators, out);
    }

    bool read_loops(std::vector<model::LoopRow>& out) const override {
        return read_rows(callbacks_.read_loops, out);
    }

    bool read_stack_frames(std::vector<model::FunctionFrameRow>& out) const override {
        return read_rows(callbacks_.read_stack_frames, out);
    }

    bool read_stack_frames_in_range(
        std::int64_t start_address,
        std::int64_t end_address,
        std::vector<model::FunctionFrameRow>& out) const override
    {
        if (callbacks_.read_stack_frames_in_range) {
            return callbacks_.read_stack_frames_in_range(start_address, end_address, out);
        }
        return Source::read_stack_frames_in_range(start_address, end_address, out);
    }

    bool read_stack_vars(std::vector<model::StackVarRow>& out) const override {
        return read_rows(callbacks_.read_stack_vars, out);
    }

    bool read_stack_vars_in_range(
        std::int64_t start_address,
        std::int64_t end_address,
        std::vector<model::StackVarRow>& out) const override
    {
        if (callbacks_.read_stack_vars_in_range) {
            return callbacks_.read_stack_vars_in_range(start_address, end_address, out);
        }
        return Source::read_stack_vars_in_range(start_address, end_address, out);
    }

    bool read_function_params(std::vector<model::FunctionParamRow>& out) const override {
        return read_rows(callbacks_.read_function_params, out);
    }

    bool read_instructions(std::vector<model::InstructionRow>& out) const override {
        return read_rows(callbacks_.read_instructions, out);
    }

    bool read_instruction_at(std::int64_t address, model::InstructionRow& out) const override {
        if (callbacks_.read_instruction_at) {
            return callbacks_.read_instruction_at(address, out);
        }
        return Source::read_instruction_at(address, out);
    }

    bool read_instructions_in_range(
        std::int64_t start_address,
        std::int64_t end_address,
        std::vector<model::InstructionRow>& out) const override
    {
        if (callbacks_.read_instructions_in_range) {
            return callbacks_.read_instructions_in_range(start_address, end_address, out);
        }
        return Source::read_instructions_in_range(start_address, end_address, out);
    }

    bool read_instruction_operands(std::vector<model::InstructionOperandRow>& out) const override {
        return read_rows(callbacks_.read_instruction_operands, out);
    }

    bool read_instruction_operands_in_range(
        std::int64_t start_address,
        std::int64_t end_address,
        std::vector<model::InstructionOperandRow>& out) const override
    {
        if (callbacks_.read_instruction_operands_in_range) {
            return callbacks_.read_instruction_operands_in_range(start_address, end_address, out);
        }
        return Source::read_instruction_operands_in_range(start_address, end_address, out);
    }

    bool read_comments(std::vector<model::CommentRow>& out) const override {
        return read_rows(callbacks_.read_comments, out);
    }

    bool read_comments_at(std::int64_t address, std::vector<model::CommentRow>& out) const override {
        if (callbacks_.read_comments_at) {
            return callbacks_.read_comments_at(address, out);
        }
        return Source::read_comments_at(address, out);
    }

    bool read_comments_in_range(
        std::int64_t start_address,
        std::int64_t end_address,
        std::vector<model::CommentRow>& out) const override
    {
        if (callbacks_.read_comments_in_range) {
            return callbacks_.read_comments_in_range(start_address, end_address, out);
        }
        return Source::read_comments_in_range(start_address, end_address, out);
    }

    bool read_types(std::vector<model::TypeRow>& out) const override {
        return read_rows(callbacks_.read_types, out);
    }
    bool read_type_members(std::vector<model::TypeMemberRow>& out) const override {
        return read_rows(callbacks_.read_type_members, out);
    }
    bool read_type_enums(std::vector<model::TypeEnumRow>& out) const override {
        return read_rows(callbacks_.read_type_enums, out);
    }
    bool read_type_enum_members(std::vector<model::TypeEnumMemberRow>& out) const override {
        return read_rows(callbacks_.read_type_enum_members, out);
    }
    bool read_type_unions(std::vector<model::TypeUnionRow>& out) const override {
        return read_rows(callbacks_.read_type_unions, out);
    }
    bool read_type_aliases(std::vector<model::TypeAliasRow>& out) const override {
        return read_rows(callbacks_.read_type_aliases, out);
    }
    bool read_signatures(std::vector<model::SignatureRow>& out) const override {
        return read_rows(callbacks_.read_signatures, out);
    }

    bool read_breakpoints(std::vector<model::BreakpointRow>& out) const override {
        return read_rows(callbacks_.read_breakpoints, out);
    }

    bool read_breakpoints_at(std::int64_t address, std::vector<model::BreakpointRow>& out) const override {
        if (callbacks_.read_breakpoints_at) {
            return callbacks_.read_breakpoints_at(address, out);
        }
        return Source::read_breakpoints_at(address, out);
    }

    bool read_bookmarks(std::vector<model::BookmarkRow>& out) const override {
        return read_rows(callbacks_.read_bookmarks, out);
    }

    bool read_bookmarks_at(std::int64_t address, std::vector<model::BookmarkRow>& out) const override {
        if (callbacks_.read_bookmarks_at) {
            return callbacks_.read_bookmarks_at(address, out);
        }
        return Source::read_bookmarks_at(address, out);
    }

    bool read_program_info(model::ProgramInfoRow& out) const override {
        if (!callbacks_.read_program_info) {
            out = {};
            return false;
        }
        return callbacks_.read_program_info(out);
    }

    bool read_freshness_token(SourceFreshnessToken& out) const override {
        if (!callbacks_.read_freshness_token) {
            out = {};
            return false;
        }
        return callbacks_.read_freshness_token(out);
    }

    bool read_program_revision(std::int64_t& out) const override {
        if (!callbacks_.read_program_revision) {
            out = 0;
            return false;
        }
        return callbacks_.read_program_revision(out);
    }

    bool supports_function_facts() const override {
        return callbacks_.read_function_facts && callbacks_.consistent_freshness &&
            callbacks_.read_freshness_token && supports_feature(function_facts::kNativeCapability);
    }

    bool read_function_facts(const function_facts::Request& request,
                             function_facts::Result& result) const override {
        result = {};
        const auto fail = [&](const char* code, const char* message) {
            result.source_error_code = code;
            result.source_error_message = message;
            return false;
        };
        if (!supports_function_facts()) return Source::read_function_facts(request, result);
        try {
            function_facts::detail::validate(request);
        } catch (const std::invalid_argument&) {
            return fail("invalid_argument", "Invalid scalar function facts request");
        } catch (const function_facts::detail::Json::exception&) {
            return fail("invalid_argument", "Invalid scalar function facts text");
        }
        SourceFreshnessToken actual;
        if (!read_freshness_token(actual)) return fail("source_unavailable", "Source freshness is unavailable");
        result.source_before = actual;
        if (actual != request.source_scope.expected_source)
            return fail("context_mismatch", "Original Source context no longer matches");
        result.status = function_facts::Status::Unknown;
        callbacks_.read_function_facts(request, result);
        // SDK status/report remain original even if validation or a later poll
        // fails. No failed/partial read becomes a successful SQL snapshot.
        if (result.status != function_facts::Status::Success ||
            !result.source_error_code.empty() || !result.source_error_message.empty()) return false;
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
        if (!read_freshness_token(actual)) return fail("source_unavailable", "Source freshness after read is unavailable");
        result.source_after = actual;
        if (actual != request.source_scope.expected_source)
            return fail("context_mismatch", "Source context changed around scalar facts read");
        return true;
    }

    bool read_pseudocode(std::vector<model::PseudocodeRow>& out) const override {
        return read_rows(callbacks_.read_pseudocode, out);
    }

    bool read_decomp_lvars(std::vector<model::DecompLvarRow>& out) const override {
        return read_rows(callbacks_.read_decomp_lvars, out);
    }

    bool read_decomp_comments(std::vector<model::DecompCommentRow>& out) const override {
        return read_rows(callbacks_.read_decomp_comments, out);
    }

    bool read_decomp_tokens(std::vector<model::DecompTokenRow>& out) const override {
        return read_rows(callbacks_.read_decomp_tokens, out);
    }

    bool read_capabilities(std::vector<model::CapabilityRow>& out) const override {
        return read_rows(callbacks_.read_capabilities, out);
    }

    bool read_parity_findings(std::vector<model::ParityFindingRow>& out) const override {
        return read_rows(callbacks_.read_parity_findings, out);
    }

    bool read_perf_benchmarks(std::vector<model::PerfBenchmarkRow>& out) const override {
        return read_rows(callbacks_.read_perf_benchmarks, out);
    }

    bool read_program_options(std::vector<model::ProgramOptionRow>& out) const override {
        return read_rows(callbacks_.read_program_options, out);
    }

    bool read_analysis_passes(std::vector<model::AnalysisPassRow>& out) const override {
        return read_rows(callbacks_.read_analysis_passes, out);
    }

    bool read_transactions(std::vector<model::TransactionRow>& out) const override {
        return read_rows(callbacks_.read_transactions, out);
    }

    bool read_live_meta(std::vector<model::LiveMetaRow>& out) const override {
        return read_rows(callbacks_.read_live_meta, out);
    }

    bool read_ui_context(model::UiContextSnapshot& out) const override {
        out = {};
        if (!callbacks_.read_ui_context) {
            out.available = false;
            out.source = "headless";
            return false;
        }
        return callbacks_.read_ui_context(out);
    }

    bool navigate_ui(const model::UiNavigationRequest& request,
                     model::UiNavigationResult& out) override {
        out = {};
        if (!callbacks_.navigate_ui) {
            out.diagnostic = "UI navigation requires a live Ghidra GUI host";
            return false;
        }
        return callbacks_.navigate_ui(request, out);
    }

    bool supports_function_no_return() const override {
        return (callbacks_.set_function_no_return || callbacks_.set_prepared_function_no_return) && callbacks_.consistent_freshness &&
            callbacks_.read_freshness_token && supports_feature(function_annotation::kNativeCapability);
    }

    bool supports_prepared_function_no_return() const override {
        return callbacks_.set_prepared_function_no_return && callbacks_.consistent_freshness &&
            callbacks_.read_freshness_token &&
            std::find(callbacks_.features.begin(), callbacks_.features.end(),
                      function_annotation::kNativeCapability) != callbacks_.features.end();
    }

    void set_function_no_return(const function_annotation::Request& request,
                                function_annotation::Result& result,
                                function_annotation::ExecutionObserver* observer = nullptr) override {
        // All validation/allocation here precedes the callback. Once entered,
        // preserve its original result, including known evidence on exception.
        result = {};
        if ((observer && !supports_prepared_function_no_return()) || !supports_function_no_return()) {
            Source::set_function_no_return(request, result);
            return;
        }
        try {
            function_annotation::detail::validate(request);
        } catch (const std::invalid_argument&) {
            result.code = "invalid_argument";
            result.message = "Invalid guarded NoReturn request";
            return;
        } catch (const function_annotation::detail::Json::exception&) {
            result.code = "invalid_argument";
            result.message = "Invalid guarded NoReturn text";
            return;
        }
        SourceFreshnessToken actual;
        if (!read_freshness_token(actual)) {
            result.code = "source_unavailable";
            result.message = "Source freshness is unavailable";
            return;
        }
        if (actual != request.source_scope.expected_source) {
            result.code = "context_mismatch";
            result.message = "Original Source context no longer matches";
            return;
        }
        // This is an admission precheck. The callback must still enforce the
        // original native E/profile/exact ID/prior under native synchronization.
        // Do not refresh E, retry, read back or overwrite the callback's receipt.
        result.status = function_annotation::Status::Unknown;
        if (observer) callbacks_.set_prepared_function_no_return(request, result, *observer);
        else if (callbacks_.set_function_no_return) callbacks_.set_function_no_return(request, result);
        else {
            struct DirectObserver final : function_annotation::ExecutionObserver {
                bool before_sdk() noexcept override { return true; }
            } direct;
            callbacks_.set_prepared_function_no_return(request, result, direct);
        }
    }

    bool rename_function(std::int64_t address, const std::string& new_name) override {
        return call_write(callbacks_.rename_function, address, new_name);
    }

    bool rename_symbol(
        std::int64_t address, const std::string& old_name, const std::string& new_name) override {
        return call_write(callbacks_.rename_symbol, address, old_name, new_name);
    }

    bool delete_symbol(std::int64_t address, const std::string& name) override {
        return call_write(callbacks_.delete_symbol, address, name);
    }

    bool rename_data_item(std::int64_t address, const std::string& new_name) override {
        return call_write(callbacks_.rename_data_item, address, new_name);
    }

    bool set_data_item_type(std::int64_t address, const std::string& new_type) override {
        return call_write(callbacks_.set_data_item_type, address, new_type);
    }

    bool delete_data_item(std::int64_t address) override {
        return call_write(callbacks_.delete_data_item, address);
    }

    bool set_comment(std::int64_t address, const std::string& comment, bool repeatable) override {
        return call_write(callbacks_.set_comment, address, comment, repeatable);
    }

    bool delete_comment(std::int64_t address, bool repeatable) override {
        return call_write(callbacks_.delete_comment, address, repeatable);
    }

    bool set_comment_by_kind(std::int64_t address, const std::string& comment, const std::string& kind) override {
        return call_write(callbacks_.set_comment_by_kind, address, comment, kind);
    }

    bool delete_comment_by_kind(std::int64_t address, const std::string& kind) override {
        return call_write(callbacks_.delete_comment_by_kind, address, kind);
    }

    bool rename_decomp_local(
        std::int64_t func_addr,
        const std::string& local_id,
        const std::string& new_name) override
    {
        return call_write(callbacks_.rename_decomp_local, func_addr, local_id, new_name);
    }

    bool set_decomp_local_type(
        std::int64_t func_addr,
        const std::string& local_id,
        const std::string& new_type) override
    {
        return call_write(callbacks_.set_decomp_local_type, func_addr, local_id, new_type);
    }

    bool rename_function_param(
        std::int64_t func_addr,
        std::int64_t ordinal,
        const std::string& new_name) override
    {
        return call_write(callbacks_.rename_function_param, func_addr, ordinal, new_name);
    }

    bool set_function_param_type(
        std::int64_t func_addr,
        std::int64_t ordinal,
        const std::string& new_type) override
    {
        return call_write(callbacks_.set_function_param_type, func_addr, ordinal, new_type);
    }

    bool add_breakpoint(
        std::int64_t address,
        int type,
        std::int64_t size,
        const std::string& condition,
        const std::string& group) override
    {
        return call_write(callbacks_.add_breakpoint, address, type, size, condition, group);
    }

    bool set_breakpoint_enabled(std::int64_t address, bool enabled) override {
        return call_write(callbacks_.set_breakpoint_enabled, address, enabled);
    }

    bool set_breakpoint_type(std::int64_t address, int type) override {
        return call_write(callbacks_.set_breakpoint_type, address, type);
    }

    bool set_breakpoint_size(std::int64_t address, std::int64_t size) override {
        return call_write(callbacks_.set_breakpoint_size, address, size);
    }

    bool set_breakpoint_condition(std::int64_t address, const std::string& condition) override {
        return call_write(callbacks_.set_breakpoint_condition, address, condition);
    }

    bool set_breakpoint_group(std::int64_t address, const std::string& group) override {
        return call_write(callbacks_.set_breakpoint_group, address, group);
    }

    bool delete_breakpoint(std::int64_t address) override {
        return call_write(callbacks_.delete_breakpoint, address);
    }

    bool add_bookmark(
        std::int64_t address,
        const std::string& type,
        const std::string& category,
        const std::string& comment) override
    {
        return call_write(callbacks_.add_bookmark, address, type, category, comment);
    }

    bool set_bookmark_type(
        std::int64_t address,
        const std::string& old_type,
        const std::string& old_category,
        const std::string& new_type) override
    {
        return call_write(callbacks_.set_bookmark_type, address, old_type, old_category, new_type);
    }

    bool set_bookmark_category(
        std::int64_t address,
        const std::string& type,
        const std::string& old_category,
        const std::string& new_category) override
    {
        return call_write(callbacks_.set_bookmark_category, address, type, old_category, new_category);
    }

    bool set_bookmark_comment(
        std::int64_t address,
        const std::string& type,
        const std::string& category,
        const std::string& comment) override
    {
        return call_write(callbacks_.set_bookmark_comment, address, type, category, comment);
    }

    bool delete_bookmark(
        std::int64_t address,
        const std::string& type,
        const std::string& category) override
    {
        return call_write(callbacks_.delete_bookmark, address, type, category);
    }

    bool add_perf_benchmark(const model::PerfBenchmarkRow& row) override {
        return call_write(callbacks_.add_perf_benchmark, row);
    }

    bool delete_perf_benchmark(const std::string& bench_id) override {
        return call_write(callbacks_.delete_perf_benchmark, bench_id);
    }

    bool set_program_option(const std::string& scope, const std::string& key,
                            const std::string& value) override {
        return call_write(callbacks_.set_program_option, scope, key, value);
    }

    bool start_analysis(const std::string& mode, model::AnalysisPassRow& out) override {
        return call_write(callbacks_.start_analysis, mode, out);
    }

    bool cancel_analysis(std::int64_t pass_id) override {
        return call_write(callbacks_.cancel_analysis, pass_id);
    }

    bool rename_type(const std::string& type_id, const std::string& new_name) override {
        return call_write(callbacks_.rename_type, type_id, new_name);
    }

    bool create_type(
        const std::string& name,
        const std::string& kind,
        std::int64_t size,
        const std::string& declaration) override
    {
        return call_write(callbacks_.create_type, name, kind, size, declaration);
    }

    bool delete_type(const std::string& type_id) override {
        return call_write(callbacks_.delete_type, type_id);
    }

    bool create_type_alias(
        const std::string& name,
        const std::string& target_type) override
    {
        return call_write(callbacks_.create_type_alias, name, target_type);
    }

    bool delete_type_alias(const std::string& type_id) override {
        return call_write(callbacks_.delete_type_alias, type_id);
    }

    bool set_type_alias_target(
        const std::string& type_id,
        const std::string& target_type) override
    {
        return call_write(callbacks_.set_type_alias_target, type_id, target_type);
    }

    bool create_type_enum(
        const std::string& name,
        std::int64_t width,
        bool is_signed) override
    {
        return call_write(callbacks_.create_type_enum, name, width, is_signed);
    }

    bool delete_type_enum(const std::string& type_id) override {
        return call_write(callbacks_.delete_type_enum, type_id);
    }

    bool add_type_enum_member(
        const std::string& type_id,
        const std::string& name,
        std::int64_t value) override
    {
        return call_write(callbacks_.add_type_enum_member, type_id, name, value);
    }

    bool delete_type_enum_member(
        const std::string& type_id,
        std::int64_t ordinal) override
    {
        return call_write(callbacks_.delete_type_enum_member, type_id, ordinal);
    }

    bool rename_type_member(
        const std::string& parent_type_id,
        std::int64_t ordinal,
        const std::string& new_name) override
    {
        return call_write(callbacks_.rename_type_member, parent_type_id, ordinal, new_name);
    }

    bool add_type_member(
        const std::string& parent_type_id,
        const std::string& member_name,
        const std::string& member_type,
        std::int64_t size) override
    {
        return call_write(callbacks_.add_type_member, parent_type_id, member_name, member_type, size);
    }

    bool delete_type_member(
        const std::string& parent_type_id,
        std::int64_t ordinal) override
    {
        return call_write(callbacks_.delete_type_member, parent_type_id, ordinal);
    }

    bool set_type_member_type(
        const std::string& parent_type_id,
        std::int64_t ordinal,
        const std::string& new_type) override
    {
        return call_write(callbacks_.set_type_member_type, parent_type_id, ordinal, new_type);
    }

    bool rename_type_enum_member(
        const std::string& type_id,
        std::int64_t ordinal,
        const std::string& new_name) override
    {
        return call_write(callbacks_.rename_type_enum_member, type_id, ordinal, new_name);
    }

    bool set_type_enum_member_value(
        const std::string& type_id,
        std::int64_t ordinal,
        std::int64_t new_value) override
    {
        return call_write(callbacks_.set_type_enum_member_value, type_id, ordinal, new_value);
    }

    bool set_type_member_comment(
        const std::string& parent_type_id,
        std::int64_t ordinal,
        const std::string& comment) override
    {
        return call_write(callbacks_.set_type_member_comment, parent_type_id, ordinal, comment);
    }

    bool set_type_enum_member_comment(
        const std::string& type_id,
        std::int64_t ordinal,
        const std::string& comment) override
    {
        return call_write(callbacks_.set_type_enum_member_comment, type_id, ordinal, comment);
    }

    bool create_type_union(
        const std::string& name,
        std::int64_t size,
        const std::string& declaration) override
    {
        return call_write(callbacks_.create_type_union, name, size, declaration);
    }

    bool delete_type_union(const std::string& type_id) override {
        return call_write(callbacks_.delete_type_union, type_id);
    }

    bool set_function_signature(
        std::int64_t owner_addr,
        const std::string& prototype) override
    {
        return call_write(callbacks_.set_function_signature, owner_addr, prototype);
    }

    bool create_symbol(std::int64_t address, const std::string& name) override {
        return call_write(callbacks_.create_symbol, address, name);
    }

    bool create_memory_block(std::int64_t start_address, std::int64_t end_address,
                             const std::string& name, int perm, bool initialized) override {
        return call_write(callbacks_.create_memory_block, start_address, end_address, name, perm, initialized);
    }

    bool remove_memory_block(std::int64_t address) override {
        return call_write(callbacks_.remove_memory_block, address);
    }

    bool set_memory_block_attributes(std::int64_t address, const std::optional<std::string>& name,
                                     const std::optional<int>& perm,
                                     const std::optional<std::int64_t>& end_address) override {
        return call_write(callbacks_.set_memory_block_attributes, address, name, perm, end_address);
    }

    bool move_memory_block(std::int64_t address, std::int64_t new_start_address) override {
        return call_write(callbacks_.move_memory_block, address, new_start_address);
    }

    bool create_data_item(std::int64_t address, const std::string& data_type, const std::string& name) override {
        return call_write(callbacks_.create_data_item, address, data_type, name);
    }

    bool write_byte(std::int64_t address, std::uint8_t value) override {
        return call_write(callbacks_.write_byte, address, value);
    }

    bool save_database() override {
        if (callbacks_.save_database) {
            return callbacks_.save_database();
        }
        return false;
    }

    bool discard_changes() override {
        if (!callbacks_.discard_changes) {
            return false;
        }
        if (!callbacks_.discard_changes()) {
            return false;
        }
        return refresh();
    }

    bool refresh() override {
        if (!callbacks_.refresh) {
            return true;
        }
        return callbacks_.refresh();
    }

    int parse_declarations(const std::string& source_text) override {
        if (callbacks_.parse_declarations) {
            return callbacks_.parse_declarations(source_text);
        }
        return -1;
    }

    std::string decompile(std::int64_t address) const override {
        if (callbacks_.decompile) {
            return callbacks_.decompile(address);
        }
        return {};
    }

    std::optional<model::DecompilationDetail> decompile_detail(std::int64_t address) const override {
        if (callbacks_.decompile_detail) {
            return callbacks_.decompile_detail(address);
        }
        return Source::decompile_detail(address);
    }

    bool has_authoritative_decompile_detail() const override {
        return static_cast<bool>(callbacks_.decompile_detail);
    }

private:
    template <typename Row>
    bool read_rows(
        const std::function<bool(std::vector<Row>&)>& callback,
        std::vector<Row>& out) const
    {
        if (!callback) {
            out.clear();
            return false;
        }
        return callback(out);
    }

    template <typename Fn, typename... Args>
    bool call_write(const Fn& fn, Args&&... args) {
        if (!fn) {
            return false;
        }
        return fn(std::forward<Args>(args)...);
    }

    SourceCallbacks callbacks_;
};

}  // namespace

std::shared_ptr<Source> create_callback_live_source(SourceCallbacks callbacks) {
    return std::make_shared<CallbackLiveSource>(std::move(callbacks));
}

}  // namespace ghidrasql
