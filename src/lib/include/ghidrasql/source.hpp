// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace ghidrasql::model {

struct AddressSpaceInfo {
    std::string name;
    std::string kind;
    std::uint32_t address_size_bits = 0;
    std::uint32_t addressable_unit_size_bytes = 0;
    std::uint64_t min_offset = 0;
    std::uint64_t max_offset = 0;
    bool is_overlay = false;
    std::optional<std::string> physical_space_name;
};

struct ProgramInfoRow {
    std::string tool_name = "ghidra";
    std::string program_name;
    std::string program_path;
    std::string language_id;
    std::string compiler_spec;
    std::string analysis_id;
    std::string md5;
    std::string sha256;
    std::int64_t image_base = 0;
    int is_headless = 1;
    std::int64_t revision = 0;
    // Executable container format from the loader (empty when unreported).
    std::string executable_format;
    // Entry point; valid only when has_entry_point (0 is a valid address).
    std::int64_t entry_point = 0;
    bool has_entry_point = false;
    std::string program_id;
    std::string binding_id;
    std::optional<AddressSpaceInfo> default_address_space;
    std::optional<std::uint32_t> pointer_size_bytes;
    std::optional<std::uint32_t> language_size_bits;
    std::optional<std::string> processor;
    std::optional<std::string> endianness;
};

// One `binary` table fact: the canonical key/value/type row shape shared
// across the tool family (idasql/bnsql/ghidrasql/r2sql).
struct BinaryFactRow {
    std::string key;
    std::string value;
    std::string type;  // "string", "hex", "bool", "int"
};

struct ProjectFileRow {
    std::string path;
    std::string name;
    std::string folder_path;
    std::string content_type;
    std::string domain_object_class;
    int is_folder = 0;
    int is_program = 0;
};

struct FunctionRow {
    std::int64_t address = 0;
    std::string name;
    std::int64_t size = 0;
    std::int64_t end_ea = 0;
    std::int64_t flags = 0;
    std::string namespace_name;
    std::string signature;
    // Ghidra's authoritative Function.getParameterCount() (excludes the varargs
    // "..."). funcs.arg_count reads this instead of splitting the prototype string.
    std::int64_t param_count = 0;
    std::optional<bool> no_return;
    std::optional<std::string> signature_source;
};

// Historical native after-write observation, not a current-state locator.
struct FunctionMutationReceipt {
    std::string binding_id;
    std::uint64_t modification_number = 0, subject_symbol_id = 0, entry_address = 0;
    std::string address_space_name;
};
struct FunctionRenameResult {
    std::string canonical_name;
    std::optional<FunctionMutationReceipt> receipt;
};

struct SegmentRow {
    std::int64_t start_ea = 0;
    std::int64_t end_ea = 0;
    std::string name;
    std::string segment_class;
    int perm = 0;
    int bitness = 0;
    std::optional<AddressSpaceInfo> address_space;
};

struct MemoryBlockRow {
    std::int64_t start_ea = 0;
    std::int64_t end_ea = 0;
    std::string name;
    std::string block_class;
    int perm = 0;
    int bitness = 0;
    std::int64_t size = 0;
    int is_read = 0;
    int is_write = 0;
    int is_exec = 0;
    // 1 = the block carries initialized (readable) bytes; 0 = uninitialized
    // (.bss / freshly created). Drives the memory_bytes derivation: initialized
    // blocks are read via paged read_bytes, uninitialized ones emit NULL-value
    // rows from this metadata alone.
    int is_initialized = 1;
    std::optional<AddressSpaceInfo> address_space;
};

struct MemoryByteRow {
    std::int64_t address = 0;
    // Byte value 0-255. Meaningful only when is_initialized == 1; for an
    // uninitialized byte the SQL `value` column reports NULL (the "byte is
    // unknown" state, distinct from an initialized byte that happens to be 0).
    int value = 0;
    std::string segment_name;
    std::int64_t func_addr = 0;
    std::string source_kind;
    std::int64_t item_addr = 0;
    std::int64_t item_offset = 0;
    int is_printable = 0;
    std::string ascii;
    // 1 = the byte is a mapped, initialized byte with a known value; 0 = the byte
    // is mapped but uninitialized (e.g. a .bss/created block) — `value` is NULL,
    // is_printable is 0 and `ascii` is empty. Named like data_items.is_initialized.
    int is_initialized = 1;
};

struct SymbolRow {
    std::int64_t address = 0;
    std::string name;
    std::string symbol_kind;
    std::string namespace_name;
    int is_primary = 1;
    int is_external = 0;
    // Ghidra Symbol.isExternalEntryPoint(): true for program entry/export
    // symbols. Source metadata for deriving `entries`, not a public `names`
    // column.
    int is_external_entry_point = 0;
    // External symbols only: the memory address of the pointer the program
    // reaches the symbol through (PE IAT slot, ELF GOT entry), 0 when none.
    // An external symbol's `address` is an EXTERNAL-space offset that no
    // memory address equals; this is the address SQL reports for an import.
    std::int64_t import_slot = 0;
    std::optional<std::string> native_symbol_id;
    std::optional<std::string> name_source;
    std::optional<std::string> full_name;
};

struct ImportRow {
    std::int64_t address = 0;
    std::string name;
    std::string module;
};

struct ExportRow {
    std::int64_t address = 0;
    std::string name;
    std::string module;
};

struct StringRow {
    std::int64_t address = 0;
    std::int64_t length = 0;
    std::string type;
    std::string encoding;
    std::string content;
};

struct StringRefRow {
    std::int64_t string_addr = 0;
    std::string string_value;
    std::int64_t string_length = 0;
    std::int64_t ref_addr = 0;
    std::int64_t func_addr = 0;
    std::string func_name;
};

struct XrefRow {
    std::int64_t from_ea = 0;
    std::int64_t to_ea = 0;
    std::string kind;
    int is_code = 0;
    int is_data = 0;
};

struct CallEdgeRow {
    std::int64_t src_func_addr = 0;
    std::string src_func_name;
    std::int64_t call_site = 0;
    std::int64_t dst_addr = 0;
    std::int64_t dst_func_addr = 0;
    std::string dst_func_name;
    std::string kind;
};

struct FunctionCallRow {
    std::int64_t src_func_addr = 0;
    std::string src_func_name;
    std::int64_t dst_func_addr = 0;
    std::string dst_func_name;
    std::int64_t edge_count = 0;
};

struct BlockRow {
    std::int64_t func_addr = 0;
    std::int64_t start_ea = 0;
    std::int64_t end_ea = 0;
    int in_degree = 0;
    int out_degree = 0;
};

struct InstructionRow {
    std::int64_t address = 0;
    std::string mnemonic;
    std::string operands;
    std::string disasm;
    int size = 0;
    std::string bytes;
    // Start address of the containing function (canonical `func_addr`), or 0 when
    // the instruction falls outside any known function body. Derived in C++ by
    // range-mapping `address` against the function set (see assign_instruction_func_addrs).
    std::int64_t func_addr = 0;
};

struct InstructionOperandRow {
    std::int64_t address = 0;    // instruction address (canonical `addr`)
    std::int64_t func_addr = 0;  // containing function, derived in C++ by range-mapping `address`
    int operand_index = 0;       // 0-based operand position
    std::string text;            // rendered per-operand representation
    std::string type_name;       // register / immediate / memory / address / ...
    std::string ref_type;        // RefType (READ / WRITE / READ_WRITE / DATA / ...)
};

struct CommentRow {
    std::int64_t address = 0;
    std::string comment;
    int repeatable = 0;
    std::string source;
};

struct DataItemRow {
    std::int64_t address = 0;
    std::string name;
    std::string data_type;
    std::int64_t size = 0;
    std::string value_repr;
    std::string segment_name;
    int is_string = 0;
    int is_initialized = 1;
};

struct FunctionLocalRow {
    std::int64_t func_addr = 0;
    std::string local_id;
    std::string name;
    std::string local_type;
    std::string storage;
    std::int64_t stack_offset = 0;
    std::int64_t size = 0;
};

struct StackVarRow {
    std::int64_t func_addr = 0;
    std::string var_id;
    std::string name;
    std::string var_type;
    std::int64_t stack_offset = 0;
    std::int64_t size = 0;
    int is_param = 0;
};

struct RegisterVarRow {
    std::int64_t func_addr = 0;
    std::string var_id;
    std::string name;
    std::string var_type;
    std::string reg_name;
    std::int64_t size = 0;
    int is_param = 0;
};

struct FunctionChunkRow {
    std::int64_t func_addr = 0;
    std::string chunk_id;
    std::int64_t start_ea = 0;
    std::int64_t end_ea = 0;
    std::string chunk_kind;
    int is_primary = 0;
};

struct TailCallRow {
    std::int64_t src_func_addr = 0;
    std::int64_t call_site = 0;
    std::int64_t dst_addr = 0;
    std::int64_t dst_func_addr = 0;
    std::string tail_kind;
};

// One of the program's real Ghidra options. option_scope is the Ghidra options
// category ("Analyzers", "Program Information", ...). value_type is the Ghidra
// OptionType in lower case without _TYPE (boolean, int, long, double, float,
// string, enum, file, ...). allowed_values lists an ENUM's constants (empty
// otherwise). Only settable rows (scalar/enum "Analyzers" options) accept UPDATE.
struct ProgramOptionRow {
    std::string option_key;
    std::string option_value;
    std::string value_type;
    std::string option_scope;
    std::string description;
    std::string default_value;
    int settable = 0;
    std::vector<std::string> allowed_values;
};

// One background auto-analysis job of the current program. state is running |
// done | error | cancelled; ended_unix_ms is 0 while running.
struct AnalysisPassRow {
    std::int64_t pass_id = 0;
    std::string mode;
    std::string state;
    std::int64_t started_unix_ms = 0;
    std::int64_t ended_unix_ms = 0;
    std::int64_t elapsed_ms = 0;
    std::string message;
};

// One entry of the program's transaction history. tx_kind is "undo" (committed;
// tx_position 1 is the most recent), "redo" (undone; 1 is the next to redo) or
// "open" (the transaction in progress, tx_position 0).
struct TransactionRow {
    std::int64_t tx_position = 0;
    std::string tx_name;
    std::string tx_kind;
    std::vector<std::string> open_subtransactions;
};

struct ProjectPropertyRow {
    std::string property_key;
    std::string property_value;
    std::string property_scope;
};

struct RelocationRow {
    std::int64_t address = 0;
    std::int64_t target_addr = 0;
    std::string reloc_type;
    std::int64_t width = 0;
    std::string symbol_name;
};

struct ConstantRow {
    std::int64_t address = 0;
    std::int64_t func_addr = 0;
    std::int64_t value = 0;
    std::int64_t width = 0;
    std::string repr;
    std::string source_kind;
};

struct EquateRow {
    std::string equate_id;
    std::string name;
    std::int64_t value = 0;
    std::int64_t width = 0;
    std::string domain;
};

struct TypeRow {
    std::string type_id;
    std::string name;
    std::string kind;
    std::int64_t size = 0;
    std::string declaration;
};

struct TypeMemberRow {
    std::string parent_type_id;
    std::string parent_type_name;
    std::string member_name;
    std::string member_type;
    std::int64_t offset = 0;
    std::int64_t size = 0;
    std::int64_t ordinal = 0;
    std::string comment;
};

struct TypeEnumRow {
    std::string type_id;
    std::string name;
    std::int64_t width = 0;
    int is_signed = 0;
    std::string declaration;
};

struct TypeEnumMemberRow {
    std::string type_id;
    std::string name;
    std::int64_t value = 0;
    std::int64_t ordinal = 0;
    std::string comment;
};

struct TypeUnionRow {
    std::string type_id;
    std::string name;
    std::int64_t size = 0;
    std::string declaration;
};

struct TypeAliasRow {
    std::string type_id;
    std::string name;
    std::string target_type;
    std::string declaration;
};

struct SignatureRow {
    std::string sig_id;
    std::string owner_kind;
    std::int64_t owner_addr = 0;
    std::string name;
    std::string prototype;
    std::string calling_convention;
    int is_variadic = 0;
    std::string return_type;
    std::int64_t param_count = 0;
};

struct FunctionParamRow {
    std::int64_t func_addr = 0;
    std::int64_t ordinal = 0;
    std::string param_name;
    std::string param_type;
    std::string storage;
    int is_user_named = 0;
};

struct FunctionFrameRow {
    std::int64_t func_addr = 0;
    std::int64_t frame_size = 0;
    std::int64_t arg_size = 0;
    std::int64_t local_size = 0;
    std::int64_t saved_reg_size = 0;
    std::string stack_base_reg;
    // Tri-state: 1 = has FP, 0 = no FP, -1 = unknown (surfaced as SQL NULL).
    int has_frame_pointer = -1;
    // When false, saved_reg_size is unknown and surfaces as SQL NULL. An empty
    // stack_base_reg likewise surfaces as NULL. The decompiler-free listing-layer
    // read (read_stack_frames) fills frame_size/local_size/arg_size honestly but
    // leaves saved_reg_size unknown; the decompiler fallback also leaves these
    // unknown rather than fabricating 16/"rbp"/1.
    bool saved_reg_size_known = false;
};

struct TextIndexRow {
    std::string doc_id;
    std::string domain;
    std::int64_t address = 0;
    std::int64_t func_addr = 0;
    std::string text;
    std::string norm_text;
};

struct SearchIndexRow {
    std::string term;
    std::string domain;
    std::string doc_id;
    std::int64_t address = 0;
    std::int64_t func_addr = 0;
    std::int64_t hit_count = 0;
    double rank = 0.0;
};

struct XrefIndexRow {
    std::int64_t from_ea = 0;
    std::int64_t to_ea = 0;
    std::int64_t src_func_addr = 0;
    std::int64_t dst_func_addr = 0;
    std::string kind;
    int is_code = 0;
    int is_data = 0;
};

struct CfgEdgeRow {
    std::int64_t func_addr = 0;
    std::int64_t src_start_ea = 0;
    std::int64_t dst_start_ea = 0;
    std::string edge_kind;
};

struct LoopRow {
    std::int64_t func_addr = 0;
    std::int64_t header_ea = 0;
    std::int64_t latch_ea = 0;
    std::int64_t start_ea = 0;
    std::int64_t end_ea = 0;
    int depth = 1;
    std::string loop_kind;
    std::int64_t block_count = 0;
};

struct SwitchTableRow {
    std::int64_t func_addr = 0;
    std::int64_t instr_ea = 0;
    std::int64_t table_ea = 0;
    std::int64_t min_case = 0;
    std::int64_t max_case = 0;
    std::int64_t case_count = 0;
    std::int64_t default_ea = 0;
};

struct DominatorRow {
    std::int64_t func_addr = 0;
    std::int64_t node_ea = 0;
    std::int64_t idom_ea = 0;
    int depth = 0;
    int is_entry = 0;
};

struct PostDominatorRow {
    std::int64_t func_addr = 0;
    std::int64_t node_ea = 0;
    std::int64_t ipdom_ea = 0;
    int depth = 0;
    int is_exit = 0;
};

struct FunctionMetricRow {
    std::int64_t func_addr = 0;
    std::string func_name;
    std::int64_t size = 0;
    std::int64_t instruction_count = 0;
    std::int64_t block_count = 0;
    std::int64_t edge_count = 0;
    std::int64_t cyclomatic_complexity = 1;
    std::int64_t call_in_count = 0;
    std::int64_t call_out_count = 0;
    std::int64_t string_ref_count = 0;
    std::int64_t token_count = 0;
};

struct PseudocodeRow {
    std::int64_t func_addr = 0;
    std::string func_name;
    std::string text;
    int is_stale = 0;
    std::string prototype;
    int completed = 1;
    int is_fallback = 0;
    std::string error_message;
};

// One high-P-code (SSA) op — the Ghidra leg of the cross-tool low-level IR. `op` is the
// raw PcodeOp mnemonic (COPY, INT_ADD, MULTIEQUAL, ...); the canonical op naming happens
// in the unified ir_ops. Per-function (filter by func_addr).
// P-code maturity rung (engine-agnostic; the libghidra source maps it to the RPC enum).
enum class PcodeMaturity { High, Raw };

struct PcodeOpRow {
    std::int64_t func_addr = 0;
    int seq = 0;
    std::int64_t addr = 0;      // source machine address (valid when has_addr != 0)
    int has_addr = 0;
    std::string op;
    int has_output = 0;
    std::string output_kind;    // canonical operand kind (empty when no output)
    int output_size = 0;
    int input_count = 0;
    int is_ssa = 1;             // 1 for high (SSA) p-code, 0 for raw
    std::string maturity;       // returned rung: "high" | "raw"
    std::string stage;          // canonical stage: "ssa" (high) | "raw"
};

// One row per P-code VALUE operand (varnode) — output + inputs of every op. The
// canonical `kind` (reg/imm/mem/result/var) arrives already-modeled from the GetPcode RPC.
struct PcodeVarnodeRow {
    std::int64_t func_addr = 0;
    int op_seq = 0;             // owning op's seq (joins pcode_ops.seq)
    int operand_index = 0;      // varnode order within the op (output first, then inputs)
    std::string role;           // "out" (output varnode) | "in" (input varnode)
    std::string kind;           // reg | imm | mem | result | var
    std::string space;          // address space (register / const / ram / unique / stack)
    std::int64_t offset = 0;
    int size = 0;
    std::string maturity;
    std::string stage;
};

struct DecompLvarRow {
    std::int64_t func_addr = 0;
    std::string local_id;
    std::string name;
    std::string type;
    std::string storage;
    std::string role;
    std::string func_name;
};

struct DecompTokenRow {
    std::int64_t func_addr = 0;
    std::int64_t token_index = 0;
    std::string text;
    std::string kind;         // keyword/variable/type/function/parameter/global/const/comment/default/error/special
    int line = 0;
    int column = 0;
    std::string var_name;     // non-empty for variable/parameter tokens
    std::string var_type;
    std::string var_storage;
};

struct DecompilationDetail {
    std::int64_t func_addr = 0;
    std::string func_name;
    std::string prototype;
    std::string pseudocode;
    bool completed = false;
    bool is_fallback = false;
    std::string error_message;
    std::vector<DecompLvarRow> locals;
    std::vector<DecompTokenRow> tokens;
};

struct DecompCommentRow {
    std::int64_t func_addr = 0;
    std::int64_t address = 0;
    std::string comment;
    std::string source;
};

struct BreakpointRow {
    std::int64_t address = 0;
    int enabled = 1;
    int type = 0;
    std::int64_t size = 1;
    std::int64_t flags = 0;
    int pass_count = 0;
    std::string condition;
    std::string group;
    int loc_type = 0;
};

struct BookmarkRow {
    std::int64_t address = 0;
    std::string type;
    std::string category;
    std::string comment;
};

struct FunctionTagRow {
    std::string name;
    std::string comment;
};

struct FunctionTagMappingRow {
    std::int64_t func_addr = 0;
    std::string tag_name;
};

struct CapabilityRow {
    std::string area;
    std::string feature;
    std::string state;
    std::string notes;
    std::string since_rev;
};

struct ParityFindingRow {
    std::string finding_id;
    std::string source_suite;
    std::string source_test;
    std::string category;
    std::string severity;
    std::string status;
    std::string owner;
    std::string notes;
};

struct PerfBenchmarkRow {
    std::string bench_id;
    std::string query_family;
    std::string dataset_profile;
    double cold_ms_p50 = 0.0;
    double cold_ms_p95 = 0.0;
    double warm_ms_p50 = 0.0;
    double warm_ms_p95 = 0.0;
    double throughput_qps = 0.0;
    double regression_pct = 0.0;
    std::string status;
};

struct LiveMetaRow {
    std::string live_id;
    std::string source_mode;
    std::string program_id;
    std::int64_t revision = 0;
    std::string created_at;
    std::string row_counts_json;
    std::string lineage;
};

struct UiViewSnapshot {
    std::string name;
    std::string title;
    std::string sub_title;
    std::string owner;
    std::string category;
    bool is_address = false;
    bool is_decompiler = false;
    bool is_chooser_like = false;
    bool visible = false;
    bool is_focused = false;
};

struct UiFunctionSnapshot {
    std::string name;
    std::uint64_t start = 0;
    std::uint64_t end = 0;
    std::uint64_t size = 0;
};

struct UiBlockSnapshot {
    std::string name;
    std::uint64_t start = 0;
    std::uint64_t end = 0;
};

struct UiDecompilerSnapshot {
    std::int32_t line_number = 0;
    std::int32_t char_pos = 0;
    std::string token_text;
    std::string selected_text;
    std::string highlighted_text;
    bool has_function_entry = false;
    std::uint64_t function_entry = 0;
};

struct UiCodeContextSnapshot {
    bool has_address = false;
    std::uint64_t addr = 0;
    std::string address_space;
    std::string location_kind;
    std::string source;
    std::optional<UiFunctionSnapshot> function;
    std::optional<UiBlockSnapshot> block;
    std::optional<UiDecompilerSnapshot> decompiler;
};

struct UiRangeSnapshot {
    bool has_range = false;
    std::uint64_t start = 0;
    std::uint64_t end = 0;
    std::uint64_t range_count = 0;
    std::uint64_t byte_count = 0;
    std::vector<std::string> preview_lines;
    std::string text;
};

struct UiProgramSnapshot {
    std::string project_path;
    std::string project_name;
    std::string program_path;
    std::string program_name;
    std::string sha256;
    bool has_image_base = false;
    std::uint64_t image_base = 0;
};

struct UiContextSnapshot {
    bool available = false;
    std::string source = "headless";
    std::int64_t timestamp_ms = 0;
    std::uint64_t sequence = 0;
    std::string error;
    std::optional<UiViewSnapshot> focused_view;
    std::vector<UiViewSnapshot> open_views;
    UiCodeContextSnapshot code_context;
    UiRangeSnapshot selection;
    UiRangeSnapshot highlight;
    std::optional<UiProgramSnapshot> program;
};

struct UiNavigationRequest {
    std::string target_kind;
    bool has_addr = false;
    std::uint64_t addr = 0;
    std::string address_space;
    std::string name;
    std::string view;
    bool bring_to_front = false;
    bool has_selection = false;
    std::uint64_t selection_start = 0;
    std::uint64_t selection_end = 0;
};

struct UiNavigationResult {
    bool navigated = false;
    std::string resolved_view;
    bool has_addr = false;
    std::uint64_t resolved_addr = 0;
    std::string diagnostic;
};

}  // namespace ghidrasql::model

namespace ghidrasql {

namespace function_annotation {
struct Request;
struct Result;
class ExecutionObserver;
enum class ObservationKind;
}
namespace function_facts {
struct Request;
struct Result;
}

struct SourceFreshnessToken {
    std::string program_id;
    std::int64_t modification_number = 0;
    std::string program_path;
    std::string file_id;
    std::int64_t file_version = 0;
    std::int64_t file_last_modified_time = 0;
    std::string binding_id;

    bool operator==(const SourceFreshnessToken& other) const {
        return program_id == other.program_id &&
            modification_number == other.modification_number &&
            program_path == other.program_path &&
            file_id == other.file_id &&
            file_version == other.file_version &&
            file_last_modified_time == other.file_last_modified_time && binding_id == other.binding_id;
    }

    bool operator!=(const SourceFreshnessToken& other) const {
        return !(*this == other);
    }
};

// Metadata transport support is separate from a qualified, nonempty scope.
enum class FunctionEntryProducer {
    unqualified,
    native_default_space_entries_v1
};
struct FunctionEntryRow {
    model::FunctionRow function;
    std::optional<std::string> entry_address_space_name;
};
struct FunctionEntryPage {
    FunctionEntryProducer producer = FunctionEntryProducer::unqualified;
    std::vector<FunctionEntryRow> rows;
};
// Retained once per index. Qualifies entry identity, not body/byte operations.
struct FunctionEntryScope {
    SourceFreshnessToken expected_source;
    std::string address_space_name;
    FunctionEntryProducer producer = FunctionEntryProducer::unqualified;
};

class Source;

struct LibGhidraSourceOptions {
    std::string base_url = "http://127.0.0.1:18080";
    std::string auth_token;
    bool auto_open_program = false;
    std::string project_path;
    std::string project_name;
    std::string program_path;
    // Reject program mutations and save/discard even when attaching without auto-open.
    bool read_only = false;
    // HTTP read timeout for libghidra RPCs (per-call wall-clock budget).
    // 0 = use libghidra's default (120s). Tune lower (e.g. 30000) when
    // you'd rather have a wedged RPC fail fast and free the worker than
    // wait the full 2-minute default.
    int read_timeout_ms = 0;
};

struct SourceCallbacks {
    std::vector<std::string> features;
    std::function<bool(std::int64_t, std::vector<model::SymbolRow>&)> read_primary_symbol_at;
    std::function<bool(std::int64_t, const std::optional<std::string>&, std::vector<model::MemoryBlockRow>&)> read_memory_block_at;
    std::function<bool(std::vector<model::ProjectFileRow>&)> read_project_files;
    std::function<bool(std::vector<model::FunctionRow>&)> read_functions;
    std::function<bool(std::uint64_t, std::uint64_t, std::size_t,
                       std::vector<model::FunctionRow>&)> read_function_page;
    std::function<bool(std::uint64_t, std::uint64_t, std::size_t,
                       FunctionEntryPage&)> read_function_entry_page;
    std::function<bool(std::vector<model::FunctionRow>&)> read_leaf_functions;
    std::function<bool(std::int64_t, model::FunctionRow&)> read_function_at;
    std::function<bool(std::vector<model::SegmentRow>&)> read_segments;
    std::function<bool(std::vector<model::SymbolRow>&)> read_symbols;
    std::function<bool(std::int64_t, std::vector<model::SymbolRow>&)> read_symbols_at;
    std::function<bool(std::vector<model::ImportRow>&)> read_imports;
    std::function<bool(std::vector<model::ExportRow>&)> read_exports;
    std::function<bool(std::vector<model::StringRow>&)> read_strings;
    std::function<bool(std::int64_t, std::vector<model::StringRow>&)> read_strings_at;
    // Windowed string read: (start_address, end_address, out). end_address is
    // INCLUSIVE (matching read_comments_in_range); returns every string whose
    // covered byte span intersects [start_address, end_address]. Optional; when
    // unset the callback source falls back to the base filter-the-bulk-read
    // default. Used by the streaming memory_bytes derivation.
    std::function<bool(std::int64_t, std::int64_t, std::vector<model::StringRow>&)> read_strings_in_range;
    // Raw memory bytes at [address, address+length). Optional; when unset the
    // callback source falls back to the base (unsupported) behavior. The
    // memory_bytes derivation uses it to materialize initialized data / filler
    // bytes and to read string bytes exactly. Must return false for
    // unmapped/uninitialized ranges (so uninitialized bytes stay NULL-valued).
    std::function<bool(std::int64_t, std::int64_t, std::vector<std::uint8_t>&)> read_bytes;
    std::function<bool(std::vector<model::XrefRow>&)> read_xrefs;
    std::function<bool(std::int64_t, std::vector<model::XrefRow>&)> read_xrefs_to;
    std::function<bool(std::int64_t, std::vector<model::XrefRow>&)>
        read_xrefs_from_function;
    std::function<bool(std::vector<model::FunctionCallRow>&)> read_function_calls;
    std::function<bool(std::vector<model::CallEdgeRow>&)> read_call_edges;
    std::function<bool(std::int64_t, std::vector<model::CallEdgeRow>&)> read_call_edges_at;
    std::function<bool(std::int64_t, std::vector<model::CallEdgeRow>&)> read_call_edges_from;
    std::function<bool(std::int64_t, std::vector<model::CallEdgeRow>&)> read_call_edges_to;
    std::function<bool(std::int64_t, std::vector<model::CallEdgeRow>&)> read_call_edges_to_addr;
    std::function<bool(std::vector<model::MemoryBlockRow>&)> read_memory_blocks;
    std::function<bool(std::vector<model::DataItemRow>&)> read_data_items;
    std::function<bool(std::int64_t, std::vector<model::DataItemRow>&)> read_data_items_at;
    // Windowed data-item read; end_address INCLUSIVE, span-intersection
    // semantics (see read_strings_in_range).
    std::function<bool(std::int64_t, std::int64_t, std::vector<model::DataItemRow>&)> read_data_items_in_range;
    std::function<bool(std::vector<model::BlockRow>&)> read_blocks;
    std::function<bool(std::vector<model::CfgEdgeRow>&)> read_cfg_edges;
    std::function<bool(std::vector<model::SwitchTableRow>&)> read_switch_tables;
    std::function<bool(std::vector<model::DominatorRow>&)> read_dominators;
    std::function<bool(std::vector<model::PostDominatorRow>&)> read_post_dominators;
    std::function<bool(std::vector<model::LoopRow>&)> read_loops;
    // Decompiler-free stack-frame layout from the listing-layer StackFrame.
    std::function<bool(std::vector<model::FunctionFrameRow>&)> read_stack_frames;
    std::function<bool(std::int64_t, std::int64_t, std::vector<model::FunctionFrameRow>&)>
        read_stack_frames_in_range;
    // Decompiler-free stack variables (embedded in each frame's StackFrame).
    std::function<bool(std::vector<model::StackVarRow>&)> read_stack_vars;
    std::function<bool(std::int64_t, std::int64_t, std::vector<model::StackVarRow>&)>
        read_stack_vars_in_range;
    std::function<bool(std::vector<model::FunctionParamRow>&)> read_function_params;
    std::function<bool(std::vector<model::InstructionRow>&)> read_instructions;
    std::function<bool(std::int64_t, model::InstructionRow&)> read_instruction_at;
    // Windowed instruction read; end_address INCLUSIVE, span-intersection
    // semantics (see read_strings_in_range).
    std::function<bool(std::int64_t, std::int64_t, std::vector<model::InstructionRow>&)> read_instructions_in_range;
    std::function<bool(std::vector<model::InstructionOperandRow>&)> read_instruction_operands;
    std::function<bool(std::int64_t, std::int64_t, std::vector<model::InstructionOperandRow>&)> read_instruction_operands_in_range;
    std::function<bool(std::vector<model::CommentRow>&)> read_comments;
    std::function<bool(std::int64_t, std::vector<model::CommentRow>&)> read_comments_at;
    std::function<bool(std::int64_t, std::int64_t, std::vector<model::CommentRow>&)> read_comments_in_range;
    std::function<bool(std::vector<model::TypeRow>&)> read_types;
    std::function<bool(std::vector<model::TypeMemberRow>&)> read_type_members;
    std::function<bool(std::vector<model::TypeEnumRow>&)> read_type_enums;
    std::function<bool(std::vector<model::TypeEnumMemberRow>&)> read_type_enum_members;
    std::function<bool(std::vector<model::TypeUnionRow>&)> read_type_unions;
    std::function<bool(std::vector<model::TypeAliasRow>&)> read_type_aliases;
    std::function<bool(std::vector<model::SignatureRow>&)> read_signatures;
    std::function<bool(std::vector<model::BreakpointRow>&)> read_breakpoints;
    std::function<bool(std::int64_t, std::vector<model::BreakpointRow>&)> read_breakpoints_at;
    std::function<bool(std::vector<model::BookmarkRow>&)> read_bookmarks;
    std::function<bool(std::int64_t, std::vector<model::BookmarkRow>&)> read_bookmarks_at;
    std::function<bool(std::vector<model::FunctionTagRow>&)> read_function_tags;
    std::function<bool(std::vector<model::FunctionTagMappingRow>&)> read_function_tag_mappings;
    std::function<bool(model::ProgramInfoRow&)> read_program_info;
    std::function<bool(SourceFreshnessToken&)> read_freshness_token;
    // Opt in only when token reads synchronize with ordinary source writers.
    bool consistent_freshness = false;
    // Scalar p1 reader: per-call native discovery/identity/coverage admission is
    // mandatory. SDK evidence survives local Source mismatch or an exception.
    std::function<void(const function_facts::Request&, function_facts::Result&)>
        read_function_facts;
    std::function<bool(std::int64_t&)> read_program_revision;
    std::function<bool(std::vector<model::PseudocodeRow>&)> read_pseudocode;
    std::function<bool(std::vector<model::DecompLvarRow>&)> read_decomp_lvars;
    std::function<bool(std::vector<model::DecompCommentRow>&)> read_decomp_comments;
    std::function<bool(std::vector<model::DecompTokenRow>&)> read_decomp_tokens;
    std::function<bool(std::vector<model::CapabilityRow>&)> read_capabilities;
    std::function<bool(std::vector<model::ParityFindingRow>&)> read_parity_findings;
    std::function<bool(std::vector<model::PerfBenchmarkRow>&)> read_perf_benchmarks;
    std::function<bool(std::vector<model::ProgramOptionRow>&)> read_program_options;
    std::function<bool(std::vector<model::AnalysisPassRow>&)> read_analysis_passes;
    std::function<bool(std::vector<model::TransactionRow>&)> read_transactions;
    std::function<bool(std::vector<model::LiveMetaRow>&)> read_live_meta;
    std::function<bool(std::int64_t, const std::string&)> rename_function;
    // The callback must atomically enforce the original native context, exact
    // subject, profile and optional guards. A preceding freshness read alone
    // does not provide that guarantee. Static feature membership is not live
    // READY: the callback must enforce per-call SDK discovery/admission too.
    // Set Result's SDK invocation marker
    // immediately before the typed SDK call and preserve its evidence on throw.
    // No SQL write capability is implied.
    std::function<void(const function_annotation::Request&, function_annotation::Result&)>
        set_function_no_return;
    // Separate opt-in: legacy two-argument dispatchers cannot qualify prepared
    // SQL forwarding. Availability is local metadata and must perform no I/O.
    std::function<void(const function_annotation::Request&, function_annotation::Result&,
                       function_annotation::ExecutionObserver&)> set_prepared_function_no_return;
    // (address, old_name, new_name): renames exactly the symbol named old_name.
    std::function<bool(std::int64_t, const std::string&, const std::string&)> rename_symbol;
    std::function<bool(std::int64_t, const std::string&)> delete_symbol;
    std::function<bool(std::int64_t, const std::string&)> rename_data_item;
    std::function<bool(std::int64_t, const std::string&)> set_data_item_type;
    std::function<bool(std::int64_t)> delete_data_item;
    std::function<bool(std::int64_t, const std::string&, bool)> set_comment;
    std::function<bool(std::int64_t, bool)> delete_comment;
    std::function<bool(std::int64_t, const std::string&, const std::string&)> set_comment_by_kind;
    std::function<bool(std::int64_t, const std::string&)> delete_comment_by_kind;
    std::function<bool(std::int64_t, const std::string&, const std::string&)> rename_decomp_local;
    std::function<bool(std::int64_t, const std::string&, const std::string&)> set_decomp_local_type;
    std::function<bool(std::int64_t, std::int64_t, const std::string&)> rename_function_param;
    std::function<bool(std::int64_t, std::int64_t, const std::string&)> set_function_param_type;
    std::function<bool(std::int64_t, int, std::int64_t, const std::string&, const std::string&)> add_breakpoint;
    std::function<bool(std::int64_t, bool)> set_breakpoint_enabled;
    std::function<bool(std::int64_t, int)> set_breakpoint_type;
    std::function<bool(std::int64_t, std::int64_t)> set_breakpoint_size;
    std::function<bool(std::int64_t, const std::string&)> set_breakpoint_condition;
    std::function<bool(std::int64_t, const std::string&)> set_breakpoint_group;
    std::function<bool(std::int64_t)> delete_breakpoint;
    std::function<bool(std::int64_t, const std::string&, const std::string&, const std::string&)> add_bookmark;
    std::function<bool(std::int64_t, const std::string&, const std::string&, const std::string&)> set_bookmark_type;
    std::function<bool(std::int64_t, const std::string&, const std::string&, const std::string&)> set_bookmark_category;
    std::function<bool(std::int64_t, const std::string&, const std::string&, const std::string&)> set_bookmark_comment;
    std::function<bool(std::int64_t, const std::string&, const std::string&)> delete_bookmark;
    std::function<bool(const model::PerfBenchmarkRow&)> add_perf_benchmark;
    std::function<bool(const std::string&)> delete_perf_benchmark;
    std::function<bool(const std::string&, const std::string&, const std::string&)> set_program_option;
    std::function<bool(const std::string&, model::AnalysisPassRow&)> start_analysis;
    std::function<bool(std::int64_t)> cancel_analysis;
    std::function<bool(const std::string&, const std::string&)> create_function_tag;
    std::function<bool(const std::string&)> delete_function_tag;
    std::function<bool(std::int64_t, const std::string&)> tag_function;
    std::function<bool(std::int64_t, const std::string&)> untag_function;
    std::function<bool(const std::string&, const std::string&)> rename_type;
    std::function<bool(const std::string&, const std::string&, std::int64_t, const std::string&)> create_type;
    std::function<bool(const std::string&)> delete_type;
    std::function<bool(const std::string&, const std::string&)> create_type_alias;
    std::function<bool(const std::string&)> delete_type_alias;
    std::function<bool(const std::string&, const std::string&)> set_type_alias_target;
    std::function<bool(const std::string&, std::int64_t, bool)> create_type_enum;
    std::function<bool(const std::string&)> delete_type_enum;
    std::function<bool(const std::string&, const std::string&, std::int64_t)> add_type_enum_member;
    std::function<bool(const std::string&, std::int64_t)> delete_type_enum_member;
    std::function<bool(const std::string&, std::int64_t, const std::string&)> rename_type_member;
    std::function<bool(const std::string&, const std::string&, const std::string&, std::int64_t)> add_type_member;
    std::function<bool(const std::string&, std::int64_t)> delete_type_member;
    std::function<bool(const std::string&, std::int64_t, const std::string&)> set_type_member_type;
    std::function<bool(const std::string&, std::int64_t, const std::string&)> rename_type_enum_member;
    std::function<bool(const std::string&, std::int64_t, std::int64_t)> set_type_enum_member_value;
    std::function<bool(const std::string&, std::int64_t, const std::string&)> set_type_member_comment;
    std::function<bool(const std::string&, std::int64_t, const std::string&)> set_type_enum_member_comment;
    std::function<bool(const std::string&, std::int64_t, const std::string&)> create_type_union;
    std::function<bool(const std::string&)> delete_type_union;
    std::function<bool(std::int64_t, const std::string&)> set_function_signature;
    std::function<bool(std::int64_t, const std::string&)> create_symbol;
    std::function<bool(std::int64_t, const std::string&, const std::string&)> create_data_item;
    std::function<bool(std::int64_t, std::uint8_t)> write_byte;
    std::function<bool(std::int64_t, std::int64_t, const std::string&, int, bool)> create_memory_block;
    std::function<bool(std::int64_t)> remove_memory_block;
    std::function<bool(std::int64_t, std::int64_t)> move_memory_block;
    std::function<bool(std::int64_t, const std::optional<std::string>&, const std::optional<int>&,
                       const std::optional<std::int64_t>&)>
        set_memory_block_attributes;
    std::function<bool()> save_database;
    std::function<bool()> discard_changes;
    std::function<bool()> refresh;
    std::function<int(const std::string&)> parse_declarations;
    std::function<std::string(std::int64_t)> decompile;
    std::function<std::optional<model::DecompilationDetail>(std::int64_t)> decompile_detail;
    std::function<bool(model::UiContextSnapshot&)> read_ui_context;
    std::function<bool(const model::UiNavigationRequest&, model::UiNavigationResult&)> navigate_ui;
};

std::shared_ptr<Source> create_libghidra_live_source(const LibGhidraSourceOptions& options);
std::shared_ptr<Source> create_callback_live_source(SourceCallbacks callbacks);

// Map a single address to the start address of its containing function, using
// Ghidra getFunctionContaining semantics: the function `f` with the greatest
// `f.address <= addr` whose body still covers `addr` (`addr < f.address + size`,
// where the body end is `end_ea` when present, else `address + size`). Returns 0
// when no known function contains the address. `funcs` need not be sorted.
std::int64_t containing_func_addr(
    const std::vector<model::FunctionRow>& funcs, std::int64_t addr);

// Populate `func_addr` on every instruction by range-mapping its address against
// `funcs`. Sorts an internal copy once (O(n log n + m log n)); the input vectors
// are otherwise untouched. Instructions outside any function get func_addr = 0.
void assign_instruction_func_addrs(
    const std::vector<model::FunctionRow>& funcs,
    std::vector<model::InstructionRow>& instructions);

// Same range-mapping for operand rows (each operand sits at its instruction's addr).
void assign_operand_func_addrs(
    const std::vector<model::FunctionRow>& funcs,
    std::vector<model::InstructionOperandRow>& operands);

// Byte spans used by the *_in_range readers (and the memory_bytes derivation)
// to decide whether an item's covered bytes intersect an address window.
// Always >= 1 (an item covers at least its own start address).
//   instruction: max(size, decoded-hex byte count)
//   string:      length when > 0, else the decoded content size
//   data item:   size when > 0
std::int64_t instruction_byte_span(const model::InstructionRow& row);
std::int64_t string_byte_span(const model::StringRow& row);
std::int64_t data_item_byte_span(const model::DataItemRow& row);

// Addresses are unsigned 64-bit values carried in int64 (bit-cast), and SQL
// orders them signed: an address at or above 2^63 is a negative INTEGER and
// sorts before every address below it. Memory is contiguous in unsigned terms,
// so a run of addresses that holds both 2^63 - 1 and 2^63 (a block or function
// straddling the seam) is TWO runs in SQL order: [INT64_MIN, last] first, then
// [start, INT64_MAX].
struct AddressRun {
    std::int64_t first = 0;  // inclusive; first <= last as signed values
    std::int64_t last = 0;
};

// The unsigned run [start, start + size - 1] as 1-2 AddressRuns in ascending
// SQL order; returns how many were written to `out` (0 when size is 0). A run
// that would pass 0xFFFFFFFFFFFFFFFF ends there.
std::size_t address_runs(std::int64_t start, std::uint64_t size, AddressRun out[2]);

// Bytes in [start, end_excl) where the exclusive end is taken modulo 2^64, the
// way block and function ends are reported: a block through
// 0xFFFFFFFFFFFFFFFF ends at 2^64, which is 0. Returns 0 when end_excl equals
// start or lies below it in unsigned terms.
std::uint64_t address_span_size(std::int64_t start, std::int64_t end_excl);

// Bytes a function body spans from its entry (>= 1): end_ea - address when the
// end lies above the entry in unsigned terms (a body ending at 2^64 has
// end_ea 0), else max(size, 1) for sources that report no end.
std::uint64_t function_extent(const model::FunctionRow& fn);

// True when the `span` bytes starting at `item_start` intersect the INCLUSIVE
// signed-int64 address window [start_address, end_address]. The item's bytes
// are taken in unsigned terms (see address_runs), so an item straddling 2^63
// intersects windows on both sides of the seam.
bool byte_span_intersects_range(
    std::int64_t item_start,
    std::int64_t span,
    std::int64_t start_address,
    std::int64_t end_address);

class Source {
public:
    virtual ~Source() = default;

    // Last error message from a failed write operation (empty if none).
    virtual std::string last_error() const;
    // Statement-scoped context is owned by the calling thread. Unsupported
    // sources reject a present token, and clearing must always succeed.
    virtual bool set_expected_source(const std::optional<std::string>& context) {
        return !context;
    }
    virtual bool supports_expected_source() const { return false; }
    virtual bool may_produce_function_receipts() const { return supports_feature("functions.rename.receipt.v1"); }

    // Request out-of-band cancellation of an operation currently blocked in
    // this source. Live transports may override this; fixture and callback
    // sources report that downstream cancellation is unavailable.
    virtual bool request_cancel() const;

    // Direct live row readers. Default implementation returns false (no data).
    virtual bool read_project_files(std::vector<model::ProjectFileRow>& out) const;
    virtual bool read_functions(std::vector<model::FunctionRow>& out) const;
    virtual bool supports_function_scan() const { return false; }
    virtual bool supports_function_index() const { return false; }
    virtual bool supports_function_entry_pages() const { return false; }
    virtual bool read_function_entry_page(std::uint64_t, std::uint64_t, std::size_t,
                                         FunctionEntryPage& out) const {
        out = {}; return false;
    }
    virtual bool supports_feature(const std::string&) const { return false; }
    virtual bool read_primary_symbol_at(std::int64_t, std::vector<model::SymbolRow>& out) const {
        out.clear(); return false;
    }
    virtual bool read_memory_block_at(std::int64_t, const std::optional<std::string>&,
                                     std::vector<model::MemoryBlockRow>& out) const {
        out.clear(); return false;
    }
    // Inclusive unsigned entry bounds, ascending entries, at most limit rows.
    // Unsupported sources have no bulk materialization fallback.
    virtual bool read_function_page(std::uint64_t, std::uint64_t, std::size_t,
                                   std::vector<model::FunctionRow>& out) const {
        out.clear(); return false;
    }
    // Functions with no outgoing call-like references. Live backends should
    // classify these inside the native analysis host instead of transferring
    // and aggregating the entire xref graph in SQL.
    virtual bool read_leaf_functions(std::vector<model::FunctionRow>& out) const;
    virtual bool read_function_at(std::int64_t address, model::FunctionRow& out) const;
    virtual bool read_segments(std::vector<model::SegmentRow>& out) const;
    virtual bool read_symbols(std::vector<model::SymbolRow>& out) const;
    virtual bool read_symbols_at(std::int64_t address, std::vector<model::SymbolRow>& out) const;
    virtual bool read_imports(std::vector<model::ImportRow>& out) const;
    virtual bool read_exports(std::vector<model::ExportRow>& out) const;
    virtual bool read_strings(std::vector<model::StringRow>& out) const;
    virtual bool read_strings_at(std::int64_t address, std::vector<model::StringRow>& out) const;
    // Windowed string read. end_address is INCLUSIVE (the read_comments_in_range
    // convention) and the result contains every string whose covered byte span
    // (string_byte_span) INTERSECTS [start_address, end_address] — not just
    // strings that START inside it, so a window landing mid-string still sees
    // its covering item. Default falls back to filtering the bulk read, so
    // fixture/callback sources keep working unchanged.
    virtual bool read_strings_in_range(
        std::int64_t start_address,
        std::int64_t end_address,
        std::vector<model::StringRow>& out) const;
    // Raw memory bytes at [address, address+length). Used by the memory_bytes
    // derivation so string bytes reflect the ACTUAL memory (survives a byte
    // patch to a non-ASCII value) instead of the UTF-8-transcoded string
    // content. Default returns false (unsupported) so derivations fall back.
    virtual bool read_bytes(std::int64_t address, std::int64_t length,
                            std::vector<std::uint8_t>& out) const;
    virtual bool read_xrefs(std::vector<model::XrefRow>& out) const;
    // References emitted at one exact source address. Live backends should
    // override this with a bounded source query; the default filters read_xrefs
    // so callback/fixture sources remain source-compatible.
    virtual bool read_xrefs_from(
        std::int64_t from_address,
        std::vector<model::XrefRow>& out) const;
    // References targeting one exact destination address. Live Ghidra-backed
    // sources should use ReferenceManager.getReferencesTo rather than scanning
    // every source reference. The default filters the bulk read for fixture
    // and callback compatibility.
    virtual bool read_xrefs_to(
        std::int64_t to_address, std::vector<model::XrefRow>& out) const;
    // Every reference emitted by one exact function entry. Live sources should
    // bound the listing to that function and reject body holes/nested owners.
    virtual bool read_xrefs_from_function(
        std::int64_t function_address,
        std::vector<model::XrefRow>& out) const;
    virtual bool read_function_calls(std::vector<model::FunctionCallRow>& out) const;
    virtual bool read_call_edges(std::vector<model::CallEdgeRow>& out) const;
    // Calls emitted at one exact instruction address. Live backends should
    // resolve the containing function and inspect only that function's xrefs;
    // the default filters the bulk reader for fixture compatibility.
    virtual bool read_call_edges_at(
        std::int64_t call_site,
        std::vector<model::CallEdgeRow>& out) const;
    // Calls emitted by one exact function entry. Live backends should use the
    // function body/range rather than materialising every reference in the
    // program. The default filters the bulk reader for fixture compatibility.
    virtual bool read_call_edges_from(
        std::int64_t function_address,
        std::vector<model::CallEdgeRow>& out) const;
    // Calls targeting one exact function entry. Live backends should inspect
    // only references whose destinations lie in that function body. The
    // default filters the bulk reader for fixture compatibility.
    virtual bool read_call_edges_to(
        std::int64_t function_address,
        std::vector<model::CallEdgeRow>& out) const;
    // Calls targeting one exact RAW destination address, whether or not that
    // address is a function entry. This is the unresolved-destination
    // counterpart to read_call_edges_to: imports, PLT/thunk stubs and
    // unresolved indirect targets have dst_func_addr == 0, so they are
    // identified only by dst_addr and read_call_edges_to (which requires a
    // function at the address) cannot serve them. Live backends should use the
    // bounded incoming-reference lookup for the address. The default filters
    // the bulk reader for fixture compatibility.
    virtual bool read_call_edges_to_addr(
        std::int64_t address,
        std::vector<model::CallEdgeRow>& out) const;
    virtual bool read_memory_blocks(std::vector<model::MemoryBlockRow>& out) const;
    virtual bool read_data_items(std::vector<model::DataItemRow>& out) const;
    virtual bool read_data_items_at(std::int64_t address, std::vector<model::DataItemRow>& out) const;
    // Windowed data-item read; end_address INCLUSIVE, span-intersection
    // semantics (see read_strings_in_range).
    virtual bool read_data_items_in_range(
        std::int64_t start_address,
        std::int64_t end_address,
        std::vector<model::DataItemRow>& out) const;
    virtual bool read_blocks(std::vector<model::BlockRow>& out) const;
    virtual bool read_cfg_edges(std::vector<model::CfgEdgeRow>& out) const;
    virtual bool read_switch_tables(std::vector<model::SwitchTableRow>& out) const;
    virtual bool read_dominators(std::vector<model::DominatorRow>& out) const;
    virtual bool read_post_dominators(std::vector<model::PostDominatorRow>& out) const;
    virtual bool read_loops(std::vector<model::LoopRow>& out) const;
    // Decompiler-free stack-frame layout (listing-layer StackFrame). Defaults to
    // false so sources without a StackFrame path fall back to derivation.
    virtual bool read_stack_frames(std::vector<model::FunctionFrameRow>& out) const;
    virtual bool read_stack_frames_in_range(
        std::int64_t start_address,
        std::int64_t end_address,
        std::vector<model::FunctionFrameRow>& out) const;
    // Decompiler-free stack variables (embedded in each frame's StackFrame).
    virtual bool read_stack_vars(std::vector<model::StackVarRow>& out) const;
    virtual bool read_stack_vars_in_range(
        std::int64_t start_address,
        std::int64_t end_address,
        std::vector<model::StackVarRow>& out) const;
    virtual bool read_function_params(std::vector<model::FunctionParamRow>& out) const;
    // Parameters belonging to one exact function. Live backends should
    // override this with a point lookup; the default filters the bulk read so
    // fixture and callback sources remain source-compatible.
    virtual bool read_function_params_at(std::int64_t func_addr, std::vector<model::FunctionParamRow>& out) const;
    virtual bool read_instructions(std::vector<model::InstructionRow>& out) const;
    virtual bool read_instruction_at(std::int64_t address, model::InstructionRow& out) const;
    // Windowed instruction read; end_address INCLUSIVE, span-intersection
    // semantics (see read_strings_in_range).
    virtual bool read_instructions_in_range(
        std::int64_t start_address,
        std::int64_t end_address,
        std::vector<model::InstructionRow>& out) const;
    virtual bool read_instruction_operands(std::vector<model::InstructionOperandRow>& out) const;
    // Windowed operand read; end_address INCLUSIVE (see read_instructions_in_range).
    virtual bool read_instruction_operands_in_range(
        std::int64_t start_address,
        std::int64_t end_address,
        std::vector<model::InstructionOperandRow>& out) const;
    virtual bool read_comments(std::vector<model::CommentRow>& out) const;
    virtual bool read_comments_at(std::int64_t address, std::vector<model::CommentRow>& out) const;
    virtual bool read_comments_in_range(
        std::int64_t start_address,
        std::int64_t end_address,
        std::vector<model::CommentRow>& out) const;
    virtual bool read_types(std::vector<model::TypeRow>& out) const;
    virtual bool read_type_members(std::vector<model::TypeMemberRow>& out) const;
    virtual bool read_type_enums(std::vector<model::TypeEnumRow>& out) const;
    virtual bool read_type_enum_members(std::vector<model::TypeEnumMemberRow>& out) const;
    virtual bool read_type_unions(std::vector<model::TypeUnionRow>& out) const;
    virtual bool read_type_aliases(std::vector<model::TypeAliasRow>& out) const;
    virtual bool read_signatures(std::vector<model::SignatureRow>& out) const;
    virtual bool read_breakpoints(std::vector<model::BreakpointRow>& out) const;
    virtual bool read_breakpoints_at(std::int64_t address, std::vector<model::BreakpointRow>& out) const;
    virtual bool read_bookmarks(std::vector<model::BookmarkRow>& out) const;
    virtual bool read_bookmarks_at(std::int64_t address, std::vector<model::BookmarkRow>& out) const;
    virtual bool read_function_tags(std::vector<model::FunctionTagRow>& out) const;
    virtual bool read_function_tag_mappings(std::vector<model::FunctionTagMappingRow>& out) const;
    virtual bool read_program_info(model::ProgramInfoRow& out) const;
    virtual bool read_freshness_token(SourceFreshnessToken& out) const;
    virtual bool supports_function_facts() const { return false; }
    // False can still carry original SDK success/report with a later Source
    // mismatch. Only true admits a native report with matching Source polls;
    // it does not make those polls a combined locked snapshot or future guard.
    virtual bool read_function_facts(const function_facts::Request& request,
                                     function_facts::Result& result) const;
    virtual bool read_program_revision(std::int64_t& out) const;
    virtual bool read_pseudocode(std::vector<model::PseudocodeRow>& out) const;
    // Per-function P-code at the requested maturity (High=refined SSA, Raw=per-instruction).
    // Default returns false (no P-code surface).
    virtual bool read_pcode_at(std::int64_t address, model::PcodeMaturity maturity,
                               std::vector<model::PcodeOpRow>& out) const;
    // Per-function P-code value operands (varnodes) at the requested maturity.
    virtual bool read_pcode_varnodes_at(std::int64_t address, model::PcodeMaturity maturity,
                                        std::vector<model::PcodeVarnodeRow>& out) const;
    virtual bool read_decomp_lvars(std::vector<model::DecompLvarRow>& out) const;
    virtual bool read_decomp_comments(std::vector<model::DecompCommentRow>& out) const;
    virtual bool read_decomp_tokens(std::vector<model::DecompTokenRow>& out) const;
    virtual bool read_capabilities(std::vector<model::CapabilityRow>& out) const;
    virtual bool read_parity_findings(std::vector<model::ParityFindingRow>& out) const;
    virtual bool read_perf_benchmarks(std::vector<model::PerfBenchmarkRow>& out) const;
    // The program's real Ghidra options, every category.
    virtual bool read_program_options(std::vector<model::ProgramOptionRow>& out) const;
    // Analysis jobs of the current program, oldest first.
    virtual bool read_analysis_passes(std::vector<model::AnalysisPassRow>& out) const;
    // Undo/redo history and the open transaction, if any.
    virtual bool read_transactions(std::vector<model::TransactionRow>& out) const;
    virtual bool read_live_meta(std::vector<model::LiveMetaRow>& out) const;
    virtual bool read_ui_context(model::UiContextSnapshot& out) const;
    virtual bool navigate_ui(const model::UiNavigationRequest& request,
                             model::UiNavigationResult& out);
    // Base RPC URL when backed by a live LibGhidraHost transport (empty otherwise).
    virtual std::string transport_url() const;

    // Optional write callbacks.
    virtual bool supports_function_no_return() const { return false; }
    // Pure bound-session eligibility. Must not initialize/open a configured
    // target or call freshness, discovery or other provider helpers.
    virtual bool supports_prepared_function_no_return() const { return false; }
    // Metadata only; never performs discovery, opens a target or grants writes.
    virtual function_annotation::ObservationKind function_annotation_observation_kind() const noexcept;
    virtual void set_function_no_return(const function_annotation::Request& request,
                                        function_annotation::Result& result,
                                        function_annotation::ExecutionObserver* observer = nullptr);
    virtual bool rename_function(std::int64_t address, const std::string& new_name);
    // Legacy sources have no stronger receipt claim. Their canonical readback
    // preserves existing behavior; native overrides use the mutation response.
    virtual bool rename_function_with_result(std::int64_t address, const std::string& name,
                                             model::FunctionRenameResult& result) {
        result = {};
        if (!rename_function(address, name)) return false;
        model::FunctionRow row;
        if (!read_function_at(address, row) || row.address != address) return false;
        result.canonical_name = row.name;
        return true;
    }
    // Renames exactly the symbol `old_name` at `address` (primary or not).
    virtual bool rename_symbol(
        std::int64_t address, const std::string& old_name, const std::string& new_name);
    virtual bool delete_symbol(std::int64_t address, const std::string& name);
    virtual bool rename_data_item(std::int64_t address, const std::string& new_name);
    virtual bool set_data_item_type(std::int64_t address, const std::string& new_type);
    virtual bool delete_data_item(std::int64_t address);
    virtual bool set_comment(std::int64_t address, const std::string& comment, bool repeatable);
    virtual bool delete_comment(std::int64_t address, bool repeatable);
    virtual bool set_comment_by_kind(std::int64_t address, const std::string& comment, const std::string& kind);
    virtual bool delete_comment_by_kind(std::int64_t address, const std::string& kind);
    virtual bool rename_decomp_local(
        std::int64_t func_addr,
        const std::string& local_id,
        const std::string& new_name);
    virtual bool set_decomp_local_type(
        std::int64_t func_addr,
        const std::string& local_id,
        const std::string& new_type);
    virtual bool rename_function_param(
        std::int64_t func_addr,
        std::int64_t ordinal,
        const std::string& new_name);
    virtual bool set_function_param_type(
        std::int64_t func_addr,
        std::int64_t ordinal,
        const std::string& new_type);
    virtual bool add_breakpoint(
        std::int64_t address,
        int type,
        std::int64_t size,
        const std::string& condition,
        const std::string& group);
    virtual bool set_breakpoint_enabled(std::int64_t address, bool enabled);
    virtual bool set_breakpoint_type(std::int64_t address, int type);
    virtual bool set_breakpoint_size(std::int64_t address, std::int64_t size);
    virtual bool set_breakpoint_condition(std::int64_t address, const std::string& condition);
    virtual bool set_breakpoint_group(std::int64_t address, const std::string& group);
    virtual bool delete_breakpoint(std::int64_t address);
    virtual bool add_bookmark(
        std::int64_t address,
        const std::string& type,
        const std::string& category,
        const std::string& comment);
    virtual bool set_bookmark_type(
        std::int64_t address,
        const std::string& old_type,
        const std::string& old_category,
        const std::string& new_type);
    virtual bool set_bookmark_category(
        std::int64_t address,
        const std::string& type,
        const std::string& old_category,
        const std::string& new_category);
    virtual bool set_bookmark_comment(
        std::int64_t address,
        const std::string& type,
        const std::string& category,
        const std::string& comment);
    virtual bool delete_bookmark(
        std::int64_t address,
        const std::string& type,
        const std::string& category);
    virtual bool add_perf_benchmark(const model::PerfBenchmarkRow& row);
    virtual bool delete_perf_benchmark(const std::string& bench_id);
    // Typed write of one option; the host rejects values the type cannot take.
    virtual bool set_program_option(
        const std::string& scope,
        const std::string& key,
        const std::string& value);
    // Start a background analysis job ("changed" or "all"). ASYNCHRONOUS: returns as
    // soon as the job exists; `out` receives it. While it runs the job owns the
    // program and other reads fail with analysis_running.
    virtual bool start_analysis(const std::string& mode, model::AnalysisPassRow& out);
    // Cancel a running job (pass_id 0 = whichever is running).
    virtual bool cancel_analysis(std::int64_t pass_id);
    virtual bool create_function_tag(
        const std::string& name,
        const std::string& comment);
    virtual bool delete_function_tag(const std::string& name);
    virtual bool tag_function(
        std::int64_t func_addr,
        const std::string& tag_name);
    virtual bool untag_function(
        std::int64_t func_addr,
        const std::string& tag_name);
    virtual bool rename_type(const std::string& type_id, const std::string& new_name);
    virtual bool create_type(
        const std::string& name,
        const std::string& kind,
        std::int64_t size,
        const std::string& declaration);
    virtual bool delete_type(const std::string& type_id);
    virtual bool create_type_alias(
        const std::string& name,
        const std::string& target_type);
    virtual bool delete_type_alias(const std::string& type_id);
    virtual bool set_type_alias_target(
        const std::string& type_id,
        const std::string& target_type);
    virtual bool create_type_enum(
        const std::string& name,
        std::int64_t width,
        bool is_signed);
    virtual bool delete_type_enum(const std::string& type_id);
    virtual bool add_type_enum_member(
        const std::string& type_id,
        const std::string& name,
        std::int64_t value);
    virtual bool delete_type_enum_member(
        const std::string& type_id,
        std::int64_t ordinal);
    virtual bool rename_type_member(
        const std::string& parent_type_id,
        std::int64_t ordinal,
        const std::string& new_name);
    virtual bool add_type_member(
        const std::string& parent_type_id,
        const std::string& member_name,
        const std::string& member_type,
        std::int64_t size);
    virtual bool delete_type_member(
        const std::string& parent_type_id,
        std::int64_t ordinal);
    virtual bool set_type_member_type(
        const std::string& parent_type_id,
        std::int64_t ordinal,
        const std::string& new_type);
    virtual bool set_type_member_comment(
        const std::string& parent_type_id,
        std::int64_t ordinal,
        const std::string& comment);
    virtual bool rename_type_enum_member(
        const std::string& type_id,
        std::int64_t ordinal,
        const std::string& new_name);
    virtual bool set_type_enum_member_value(
        const std::string& type_id,
        std::int64_t ordinal,
        std::int64_t new_value);
    virtual bool set_type_enum_member_comment(
        const std::string& type_id,
        std::int64_t ordinal,
        const std::string& comment);
    virtual bool create_type_union(
        const std::string& name,
        std::int64_t size,
        const std::string& declaration);
    virtual bool delete_type_union(const std::string& type_id);
    virtual bool set_function_signature(
        std::int64_t owner_addr,
        const std::string& prototype);
    virtual bool create_symbol(std::int64_t address, const std::string& name);
    virtual bool create_data_item(std::int64_t address, const std::string& data_type, const std::string& name);
    virtual bool write_byte(std::int64_t address, std::uint8_t value);
    // Writable memory map (segments / memory_blocks). perm bits: R=4, W=2, X=1.
    virtual bool create_memory_block(std::int64_t start_address, std::int64_t end_address,
                                     const std::string& name, int perm, bool initialized);
    virtual bool remove_memory_block(std::int64_t address);
    virtual bool move_memory_block(std::int64_t address, std::int64_t new_start_address);
    // Mutate an existing block. Each optional left unset is untouched, so UPDATE of one
    // column cannot clobber the others. end_address is EXCLUSIVE here (the ghidrasql
    // model); the libghidra source converts to Ghidra's inclusive end at the wire.
    virtual bool set_memory_block_attributes(std::int64_t address,
                                             const std::optional<std::string>& name,
                                             const std::optional<int>& perm,
                                             const std::optional<std::int64_t>& end_address);
    virtual bool save_database();
    virtual bool discard_changes();
    virtual bool refresh();

    // Bulk type import.
    virtual int parse_declarations(const std::string& source_text);

    // Optional analysis callbacks.
    virtual std::string decompile(std::int64_t address) const;
    virtual std::optional<model::DecompilationDetail> decompile_detail(std::int64_t address) const;
    virtual bool has_authoritative_decompile_detail() const;
};

}  // namespace ghidrasql
