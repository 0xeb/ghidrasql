// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#include <ghidrasql/ghidrasql.hpp>
#include <xsql/detail/statement_sql.hpp>
#include <ghidrasql/source.hpp>

#include "internal/entities.hpp"
#include "internal/functions.hpp"
#include "internal/function_index.hpp"
#include "internal/metadata_tables.hpp"
#include "internal/mutation_receipts.hpp"
#include "internal/function_facts_collector.hpp"
#include "internal/function_annotation_bridge.hpp"
#include "internal/state_kv.hpp"
#include <ghidrasql/deep_link.hpp>

#include <xsql/database.hpp>
#include <xsql/json.hpp>
#include <xsql/query_script.hpp>
#include <xsql/runtime_settings.hpp>
#include <xsql/script.hpp>

#include <algorithm>
#include <cctype>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace ghidrasql {

const std::string& Row::operator[](size_t i) const {
    return values[i];
}

size_t Row::size() const {
    return values.size();
}

size_t QueryResult::row_count() const {
    return rows.size();
}

bool QueryResult::empty() const {
    return rows.empty();
}

class QueryEngine::Impl {
public:
    explicit Impl(std::shared_ptr<Source> source = nullptr, QueryEngineOptions options = {})
        : source_(std::move(source)), options_(options) {
        // Runtime settings for this engine instance. ghidrasql historically
        // applied a per-query timeout only when it was explicitly > 0 (default 0 ==
        // "no timeout / use the transport default"); the shared core defaults
        // query_timeout_ms to 60000, so seed it back to 0 to preserve behavior.
        // The stack cap is stated explicitly (matches idasql/bnsql's 64).
        settings_ = std::make_shared<xsql::runtime::RuntimeSettingsCore>(
            xsql::runtime::RuntimeSettingsCoreOptions{64});
        settings_->set_query_timeout_ms(0);
        settings_->register_bool_setting("enable_deep_link_navigation", false, "ghidrasql");
        if (!source_) {
            error_ = "QueryEngine created without a data source";
            return;
        }
        if (options_.function_annotation_forwarding) {
            if (!source_->supports_prepared_function_no_return()) {
                error_ = "not_supported: prepared annotation forwarding requires an already bound source";
                return;
            }
            authority_ = std::make_shared<SourceAuthority>();
            annotation_bridge_ = std::make_unique<FunctionAnnotationBridge>(source_, authority_);
        }
        init();
    }

    Impl(const Impl&) = delete;
    Impl& operator=(const Impl&) = delete;
    Impl(Impl&&) = delete;
    Impl& operator=(Impl&&) = delete;
    ~Impl() = default;

    QueryResult query(const std::string& sql) {
        return query(sql, nullptr);
    }

    QueryResult query(
        const std::string& sql,
        const xsql::QueryOptions* request_options) {
        std::lock_guard lock(operation_mutex_);
        if (options_.function_annotation_forwarding && !annotation_bridge_) return make_pragma_error(error_);
        // Multi-statement input must run per-statement: sqlite3_prepare consumes
        // only the FIRST statement (silently dropping the rest), and the
        // single-pragma fast path below mis-parses a block that merely BEGINS with
        // `PRAGMA ghidrasql.*`. Split first; route a >1-statement block through the
        // shared per-statement path (execute_one_in_batch under a BatchScope -- the
        // same seam as execute_script()/run_script(), so pragma-leading and
        // pragma-interleaved blocks are handled statement-by-statement, each with
        // its own readonly detection + batch-refresh). Return the LAST statement's
        // result; abort on the first failure.
        std::vector<std::string> statements;
        std::string split_error;
        if (xsql::collect_statements(sql, statements, split_error) &&
            statements.size() > 1) {
            if (!db_.is_open()) {
                error_ = "database is not open";
                QueryResult result;
                result.error = error_;
                return result;
            }
            BatchScope batch_scope(*this);
            QueryResult last;
            for (const auto& stmt : statements) {
                last = execute_one_in_batch(stmt, request_options);
                if (!last.success) {
                    error_ = last.error;
                    return last;
                }
            }
            if (pending_batch_refresh_) {
                flush_batch_refresh();
            }
            error_.clear();
            return last;
        }

        // Single-statement fast path: a lone runtime pragma handled directly, else
        // one prepared SQL statement.
        QueryResult pragma_result;
        if (try_handle_runtime_pragma(sql.c_str(), pragma_result)) {
            error_ = pragma_result.success ? "" : pragma_result.error;
            return pragma_result;
        }
        if (authority_ && !writer_profile_sql_allowed(sql))
            return make_pragma_error("not_supported: native mutations outside the guarded annotation profile are disabled");
        if (!sidecar_managed_statement(sql)) refresh_if_needed();
        return execute_sql(sql, request_options);
    }

    bool execute(const std::string& sql) {
        return query(sql).success;
    }

    bool execute_script(
        const std::string& script,
        std::vector<QueryResult>& results,
        std::string& error)
    {
        std::lock_guard lock(operation_mutex_);
        results.clear();
        error.clear();
        if (options_.function_annotation_forwarding && !annotation_bridge_) { error = error_; return false; }

        if (!db_.is_open()) {
            error_ = "database is not open";
            error = error_;
            return false;
        }

        std::vector<std::string> statements;
        if (!xsql::collect_statements(script, statements, error)) {
            error_ = error;
            return false;
        }
        if (statements.empty()) {
            error_.clear();
            return true;
        }

        BatchScope batch_scope(*this);

        for (const auto& stmt : statements) {
            QueryResult result = execute_one_in_batch(stmt);
            results.push_back(result);
            if (!result.success) {
                error = result.error;
                return false;
            }
        }

        if (pending_batch_refresh_) {
            flush_batch_refresh();
        }

        error_.clear();
        return true;
    }

    // Canonical script path for HTTP /query and MCP. Runs the whole script under
    // one BatchScope with the same read-only/revision/cache-refresh logic as
    // execute_script() -- so a `UPDATE ...; SELECT ...` script never reads stale
    // cached data from the later statement -- while preserving ScriptOptions
    // (continue_on_error / include_sql) and the canonical envelope built by
    // xsql::run_script(). Per-statement work is shared with execute_script() via
    // execute_one_in_batch() so the two paths cannot drift.
    xsql::ScriptResult run_script(const std::string& script,
                                  const xsql::ScriptOptions& options)
    {
        std::lock_guard lock(operation_mutex_);
        if (options_.function_annotation_forwarding && !annotation_bridge_) {
            xsql::ScriptResult rejected; rejected.parse_error = error_; return rejected;
        }
        if (annotation_bridge_ && FunctionAnnotationBridge::references(script))
            return annotation_bridge_->run(script, options, [&] { return run_script_ordinary(script, options); });
        return run_script_ordinary(script, options);
    }

    xsql::ScriptResult run_script_ordinary(const std::string& script,
                                  const xsql::ScriptOptions& options)
    {
        if (!db_.is_open()) {
            xsql::ScriptResult out;
            out.success = false;
            out.parse_error = "database is not open";
            error_ = out.parse_error;
            return out;
        }
        BatchScope batch_scope(*this);
        struct ContextScope {
            Source* source;
            bool &active;
            bool previous;
            ~ContextScope() { if (source) source->set_expected_source(std::nullopt); active=previous; }
        } context_scope{source_.get(),explicit_source_guard_,explicit_source_guard_};
        explicit_source_guard_=options.expected_source.has_value();
        if (options.expected_source && !source_->set_expected_source(options.expected_source)) {
            xsql::ScriptResult out;
            out.parse_error = source_->last_error().empty()
                ? "context_not_supported: source context unavailable" : source_->last_error();
            return out;
        }
        xsql::QueryOptions query_options;
        query_options.timeout_ms = options.timeout_ms;
        query_options.should_cancel = options.should_cancel;
        xsql::ScriptResult out = xsql::run_script(script, options,
            [this, &query_options, &options](const std::string& stmt, xsql::ScriptStatementResult& sr) {
                QueryResult r = execute_one_in_batch(stmt, &query_options,
                    options.parameters ? &*options.parameters : nullptr);
                sr.success = r.success;
                sr.error = r.error;
                sr.elapsed_ms = static_cast<double>(r.elapsed_ms);
                sr.timed_out = r.timed_out;
                sr.partial = r.partial;
                sr.warnings = r.warnings;
                sr.extensions = std::move(r.extensions);
                sr.columns = r.columns;
                sr.rows.reserve(r.rows.size());
                for (const auto& row : r.rows) {
                    sr.rows.push_back(row.values);
                    sr.cell_null.push_back(row.nulls);
                }
            });
        if (pending_batch_refresh_) {
            flush_batch_refresh();
        }
        if (out.success) {
            error_.clear();
        }
        return out;
    }

    std::string scalar(const std::string& sql) {
        auto result = query(sql);
        if (!result.success || result.rows.empty() || result.rows.front().values.empty()) {
            return {};
        }
        return result.rows.front().values.front();
    }

    std::vector<std::string> list_tables() {
        std::lock_guard lock(operation_mutex_);
        if (options_.function_annotation_forwarding && !annotation_bridge_) return {};
        refresh_if_needed();
        std::vector<std::string> out;
        auto r = db_.query(
            "SELECT name FROM sqlite_master "
            "WHERE type IN ('table','view') "
            "ORDER BY type DESC, name");
        if (!r.ok()) {
            return out;
        }
        for (const auto& row : r.rows) {
            if (!row.values.empty()) {
                out.push_back(row.values[0]);
            }
        }
        return out;
    }

    std::string schema_for(const std::string& table) {
        std::lock_guard lock(operation_mutex_);
        if (options_.function_annotation_forwarding && !annotation_bridge_) return error_;
        refresh_if_needed();
        if (!is_safe_identifier(table)) {
            return "invalid table name";
        }

        auto sql = db_.query(
            "SELECT sql FROM sqlite_master WHERE name = '" + table + "' LIMIT 1");
        if (sql.ok() && !sql.empty() && !sql.rows[0].values.empty()) {
            return sql.rows[0].values[0];
        }

        auto pragma = db_.query("PRAGMA table_info(" + table + ")");
        if (!pragma.ok() || pragma.empty()) {
            return "no schema found for " + table;
        }

        std::string text = "CREATE TABLE " + table + "(\n";
        for (const auto& row : pragma.rows) {
            if (row.values.size() >= 3) {
                text += "  " + row.values[1] + " " + row.values[2] + ",\n";
            }
        }
        if (text.size() >= 2 && text[text.size() - 2] == ',') {
            text.erase(text.size() - 2, 1);
        }
        text += ");";
        return text;
    }

    std::string info() {
        std::lock_guard lock(operation_mutex_);
        if (options_.function_annotation_forwarding && !annotation_bridge_) return error_;
        refresh_if_needed();
        // Read program info straight from the source (the binary table is
        // key/value rows now; the struct read avoids shape coupling).
        model::ProgramInfoRow row;
        if (!source_ || !source_->read_program_info(row)) {
            return "ghidrasql: no binary metadata available";
        }
        return "tool=" + row.tool_name +
               ", program=" + row.program_name +
               ", language=" + row.language_id +
               ", revision=" + std::to_string(row.revision);
    }
    std::vector<std::string> query_capabilities() const {
        std::lock_guard lock(operation_mutex_);
        if (options_.function_annotation_forwarding && !annotation_bridge_) return {};
        std::vector<std::string> result{"statement.extensions.v1"};
        if (annotation_bridge_) {
            result.push_back("functions.authority.v1");
        }
        if (source_ && source_->supports_function_scan()) result.push_back("function_scan.address.v1");
        if (!authority_ && source_ && source_->supports_expected_source()) result.push_back("function_rename.context.v1");
        for (const auto* feature : {"functions.annotations.v1", "session.program_metadata.v1",
             "memory.address_spaces.v1", "memory.block_lookup.v1", "primary_symbols.point.v1", "functions.rename.receipt.v1", "functions.rename.entry_set.v1"})
            if ((!authority_ || !std::string_view(feature).starts_with("functions.rename.")) &&
                source_ && source_->supports_feature(feature)) result.push_back(feature);
        if (state_store_) {
            result.push_back("state.store.v1");
            result.push_back("state.kv.v1");
        }
        if (function_index_ && function_index_->supported()) {
            result.push_back("function_index.rank.v1");
            result.push_back("function_index.literal_name_sensitive.v1");
            result.push_back("function_index.formatted_literal.v2");
            result.push_back("function_index.literal_ascii_insensitive.v1");
            result.push_back("query_sets.same_snapshot.v1");
            result.push_back("query_sets.materialized_rows.v1");
            if (function_index_->collections_configured()) {
                result.push_back("collections.partitioned_keys.v1");
#ifdef GHIDRASQL_COLLECTION_PROJECTION_LAB
                result.push_back("collections.hierarchy_projection.v1");
                result.push_back("collections.typed_row_selection.v1");
                result.push_back("collections.ordered_row_selection.v1");
#endif
            }
        }
        if (function_index_ && function_index_->collections_configured())
            result.push_back("collections.bucket_keyset.v2");
#ifdef GHIDRASQL_COLLECTION_PROJECTION_LAB
        if (function_index_ && function_index_->collections_configured()) {
            result.push_back("experimental.collections.projection.lab.v1");
            result.push_back("collections.metadata_label_index.v1");
            result.push_back("collections.bucket_sets.v1");
            result.push_back("collections.bucket_metadata_plans.v1");
            result.push_back("collections.label_presence.v1");
            result.push_back("collections.metadata_tree.v1");
            result.push_back("collections.metadata_tree_branch_context.v1");
        }
#endif
        // Probe actual writer readiness LAST: later optional feature discovery
        // must not erase its original failure reason or reuse cached readiness.
        if (annotation_bridge_ && authority_->available() && source_->supports_function_no_return())
            result.push_back("functions.no_return.forward.v1");
        return result;
    }

    bool is_valid() const { return db_.is_open() && (!options_.function_annotation_forwarding || annotation_bridge_); }
    const std::string& error() const { return error_; }

    xsql::Database& database() { return db_; }
    const xsql::Database& database() const { return db_; }

    void set_query_timeout_ms(int ms) { settings_->set_query_timeout_ms(ms); }
    int query_timeout_ms() const { return settings_->query_timeout_ms(); }

    bool refresh() {
        std::lock_guard lock(operation_mutex_);
        if (options_.function_annotation_forwarding && !annotation_bridge_) return false;
        if (!source_) {
            return false;
        }
        const bool ok = source_->refresh();
        if (ok) {
            invalidate_all_tables();
            update_last_seen_revision();
        }
        pending_batch_refresh_ = false;
        return ok;
    }

    std::string active_source_json() const {
        std::lock_guard lock(operation_mutex_);
        if (options_.function_annotation_forwarding && !annotation_bridge_)
            return xsql::json{{"success", false}, {"error_code", "not_supported"}, {"error", error_}}.dump();
        SourceFreshnessToken token;
        if (!source_ || !source_->read_freshness_token(token)) {
            const auto detail = source_ ? source_->last_error() : "source not configured";
            return xsql::json{{"success",false},{"error_code","unavailable"},
                {"error",std::string("source freshness unavailable: ")+detail.substr(0,2048)}}.dump();
        }
        if(token.program_id.empty() || (token.program_id!="0" && token.binding_id.empty()))
            return xsql::json{{"success",false},{"error_code","unavailable"},{"error","source binding is incomplete"}}.dump();
        const bool active=token.program_id!="0";
        const auto modification=std::to_string(static_cast<std::uint64_t>(token.modification_number));
        xsql::json context=nullptr;
        if(active && !(authority_ && authority_->quarantined.load())) context = authority_ ? authority_->token(token, authority_->generation.load()) :
            xsql::json{{"binding_id",token.binding_id},{"modification_number",modification}}.dump();
        return xsql::json{{"success",true},{"active",active},{"program_id",token.program_id},
            {"modification_number",modification},{"program_path",token.program_path},
            {"file_id",token.file_id},{"file_version",token.file_version},
            {"file_last_modified_time",token.file_last_modified_time},{"binding_id",token.binding_id},
            {"source_context",context}}.dump();
    }


private:
    struct BatchScope {
        explicit BatchScope(Impl& impl)
            : impl_(impl)
            , previous_in_batch_(impl.in_batch_)
            , previous_pending_refresh_(impl.pending_batch_refresh_)
            , previous_freshness_initialized_(impl.batch_freshness_initialized_) {
            impl_.in_batch_ = true;
            impl_.pending_batch_refresh_ = false;
            impl_.batch_freshness_initialized_=false;
        }

        ~BatchScope() {
            impl_.in_batch_ = previous_in_batch_;
            impl_.pending_batch_refresh_ = previous_pending_refresh_;
            impl_.batch_freshness_initialized_=previous_freshness_initialized_;
        }

    private:
        Impl& impl_;
        bool previous_in_batch_ = false;
        bool previous_pending_refresh_ = false;
        bool previous_freshness_initialized_=false;
    };

    static bool is_safe_identifier(const std::string& text) {
        if (text.empty() || text.size() > 128) {
            return false;
        }
        return std::all_of(text.begin(), text.end(), [](unsigned char c) {
            return std::isalnum(c) || c == '_';
        });
    }

    static QueryResult make_pragma_result(const std::string& key,
                                          const std::string& value) {
        QueryResult result;
        result.columns = {"name", "value"};
        Row row;
        row.values = {key, value};
        result.rows.push_back(std::move(row));
        result.success = true;
        return result;
    }

    static QueryResult make_pragma_error(const std::string& error) {
        QueryResult result;
        result.success = false;
        result.error = error;
        return result;
    }

    // Intercept `PRAGMA ghidrasql.*` runtime controls. Returns false (leaving
    // `out` untouched) when `sql` is not a ghidrasql runtime pragma so the caller
    // falls through to normal SQL execution. ghidrasql exposes only the 8 shared
    // keys (no tool-specific extras), so the shared dispatcher handles everything.
    bool try_handle_runtime_pragma(const char* sql, QueryResult& out) {
        const auto request = xsql::runtime::parse_runtime_pragma(sql, "ghidrasql");
        if (!request.matched) {
            return false;
        }
        // Clean break: only the two imperative timeout verbs remain PRAGMAs. Value
        // settings are read via SELECT and changed via UPDATE runtime_settings.
        if (request.key == "timeout_push" || request.key == "timeout_pop") {
            const auto common = xsql::runtime::handle_common_runtime_pragma(
                request, "ghidrasql", *settings_);
            // A successful timeout_push/pop changes the live values enumerated by
            // the `runtime_settings` table, so drop its cache. Sources that publish
            // an unchanged freshness token would otherwise serve a stale snapshot.
            if (common.success && tables_) {
                tables_->invalidate_table("runtime_settings");
            }
            out = common.success
                ? make_pragma_result(common.name, common.value)
                : make_pragma_error(common.error);
            return true;
        }
        out = make_pragma_error(
            xsql::runtime::unknown_runtime_pragma_error("ghidrasql"));
        return true;
    }

    QueryResult execute_sql(
        const std::string& sql,
        const xsql::QueryOptions* request_options = nullptr,
        const std::vector<xsql::QueryParam>* parameters = nullptr) {
        QueryResult result;
        if (!db_.is_open()) {
            error_ = "database is not open";
            result.error = error_;
            return result;
        }

        // A few writable derived tables need indexed rows while SQLite executes
        // xUpdate. Their state is statement-owned even though the callbacks live
        // in the long-lived table registry. Clear defensively before execution
        // and unconditionally at scope exit, including errors and cancellation.
        struct QueryStateGuard {
            entities::TableRegistry* tables = nullptr;
            explicit QueryStateGuard(entities::TableRegistry* value) : tables(value) {
                if (tables) tables->invalidate_all();
            }
            ~QueryStateGuard() {
                if (tables) tables->invalidate_all();
            }
        } query_state(tables_.get());

        xsql::QueryOptions opts = request_options
            ? *request_options : xsql::QueryOptions{};
        const int runtime_timeout_ms = settings_->query_timeout_ms();
        if (runtime_timeout_ms > 0 &&
            (opts.timeout_ms <= 0 || runtime_timeout_ms < opts.timeout_ms)) {
            opts.timeout_ms = runtime_timeout_ms;
        }
        MutationReceiptSink receipt_sink(source_.get(), result.extensions);
        FunctionFactsCollector facts_collector(source_.get(), result.extensions);
        xsql::Result raw;
        try {
            if (parameters) {
                raw = db_.query(sql, *parameters, opts);
            } else if (opts.timeout_ms > 0 || opts.should_cancel) {
                raw = db_.query(sql, opts);
            } else {
                raw = db_.query(sql);
            }
        } catch (...) {
            (void)facts_collector.finish();
            result.error = "result_preparation_failed: SQL did not return a buffered response";
            error_ = result.error;
            return result;
        }
        // Preserve observations before allocating or converting result rows.
        const bool facts_retained = facts_collector.finish();
        error_ = raw.error;
        try {
            result.columns = std::move(raw.columns);
            result.rows.reserve(raw.rows.size());
            for (auto& raw_row : raw.rows) {
                result.rows.push_back(Row{std::move(raw_row.values), std::move(raw_row.nulls)});
            }
        } catch (...) {
            result.rows.clear();
            result.error = raw.error.empty()
                ? "result_preparation_failed: SQL response rows could not be prepared" : raw.error;
            error_ = result.error;
            return result;
        }
        result.error = raw.error;
        result.warnings = std::move(raw.warnings);
        result.success = raw.ok();
        result.timed_out = raw.timed_out;
        result.partial = raw.partial;
        result.elapsed_ms = raw.elapsed_ms;
        if (!facts_retained) {
            result.success = false;
            result.rows.clear();
            if (result.error.empty())
                result.error = "resource_exhausted: function_facts evidence retention failed";
            error_ = result.error;
        }
        return result;
    }

    bool writer_profile_sql_allowed(const std::string& sql) {
        const auto inspected = db_.inspect_statement(sql);
        if (!inspected.complete) return false;
        // This opt-in profile keeps native mutation authority at one literal
        // INSERT. Pure registered helpers and SQLite functions below are audited
        // connection registrations; arbitrary low-level registrations are not
        // covered by this profile.
        static const std::set<std::string> functions{
            "count", "min", "max", "sum", "total", "avg", "length", "coalesce", "ifnull", "nullif",
            "substr", "substring", "hex", "lower", "upper", "like", "glob", "instr", "printf", "format",
            "replace", "trim", "ltrim", "rtrim", "round", "abs", "typeof", "unicode", "char", "quote",
            "normalize_text", "search_match", "search_score", "search_snippet", "search_rank",
            "type_family", "type_is_pointer", "type_strip_cv", "string_count", "program_revision",
            "get_ui_context_json",
            "cache_stats", "cache_invalidate", "cache_invalidate_all"};
        static const std::set<std::string> controls{
            "function_indexes", "function_queries", "query_sets", "query_set_intersections", "runtime_settings",
            "collection_jobs", "collection_projection_jobs", "collection_row_selections",
            "collection_metadata_jobs", "collection_metadata_tree_jobs"};
        for (const auto& event : inspected.accesses) {
            using K = xsql::StatementAccessKind;
            if (!event.origin.empty()) return false;
            if (event.kind == K::read) continue;
            if (event.kind == K::function) {
                if (!functions.contains(event.object)) return false;
                continue;
            }
            if (event.kind == K::insert || event.kind == K::update || event.kind == K::delete_) {
                if (event.schema != "main" || !controls.contains(event.object)) return false;
                continue;
            }
            return false;
        }
        return true;
    }

    bool sidecar_managed_statement(const std::string &sql) {
        if (explicit_source_guard_) return false;
        // A complete authorizer trace restricts access to audited fixed schemas,
        // modules and collations. Their prepare callbacks perform no provider
        // work. Execution retains each typed operation's explicit source guards;
        // only metadata-native operations omit native work. This is not a
        // universal proof of callback purity for arbitrary user schemas.
        // No function names are admitted: arbitrary scalar registrations cannot
        // inherit this routing merely by resembling a builtin name.
        xsql::StatementInspectionOptions options;
        xsql::StatementAccessPolicy policy;
        for (const char *name:{"collection_jobs","collection_metadata_jobs","collection_metadata_tree_jobs"})
            policy.tables.push_back({"main",name,true,true,true,false});
        for (const char *name:{"collection_bucket_sets","collection_bucket_set_rows",
             "collection_metadata_plans","collection_metadata_plan_rows","collection_label_presence",
             "collection_metadata_tree_namespaces","collection_metadata_tree_indexes","collection_metadata_tree_queries",
             "collection_metadata_tree_views","collection_metadata_tree_rows","collection_metadata_tree_groups","collection_metadata_tree_locations",
             "collection_metadata_tree_row_contexts"})
            policy.tables.push_back({"main",name,true,false,false,false});
        options.policy=std::move(policy);
        const auto inspected=db_.inspect_statement(sql,options);
        if (!inspected.complete) return false;
        return std::any_of(inspected.accesses.begin(),inspected.accesses.end(),[](const auto &a){
            return a.kind==xsql::StatementAccessKind::read || a.kind==xsql::StatementAccessKind::insert || a.kind==xsql::StatementAccessKind::update;
        });
    }

    bool statement_is_readonly(const std::string& sql, bool& readonly, std::string& error) {
        readonly = true;
        error.clear();

        auto stmt = db_.prepare_statement(sql);
        if (!stmt.valid()) {
            error = stmt.error();
            if (!error.empty()) {
                return false;  // a genuine prepare error carrying its own message
            }
            // An invalid statement with NO message is ambiguous. SQLite prepares a
            // comment/whitespace-only fragment to a NULL statement -- a SUCCESSFUL
            // no-op -- and collect_statements() can hand us exactly that (a snippet
            // ending in a trailing "-- note" splits the note into its own
            // "statement"). That is NOT doc rot: the single-statement path runs such
            // a block cleanly, so the batch path must too. Other empty-message cases
            // are real prepare failures (e.g. unknown table) whose message
            // prepare_statement() dropped. Disambiguate with db_.query() -- which the
            // single-statement path uses and which no-ops a comment -- executing
            // nothing either way (a failed prepare has no side effect): if it
            // succeeds this is a readonly no-op; otherwise surface the real message.
            const auto rq = db_.query(sql);
            if (rq.ok()) {
                readonly = true;  // comment/whitespace no-op -- nothing to execute
                return true;
            }
            error = !rq.error.empty() ? rq.error : "statement failed to prepare";
            return false;
        }

        readonly = stmt.is_readonly();
        return true;
    }

    // Execute one statement inside an active BatchScope, applying read-only
    // detection and post-mutation revision tracking.
    // This is the single per-statement path shared by execute_script() (vector
    // results) and run_script() (canonical envelope) so they cannot drift. A
    // prepare failure (e.g. unknown table) returns an unsuccessful QueryResult
    // carrying the error.
    QueryResult execute_one_in_batch(
        const std::string& stmt,
        const xsql::QueryOptions* query_options = nullptr,
        const std::vector<xsql::QueryParam>* parameters = nullptr) {
        QueryResult result;
        // The exact prepared writer owns freshness, single-use admission and
        // evidence around the WHOLE script. Avoid the generic mutator refresh
        // path (including post-effect source reads and result allocations).
        if (annotation_bridge_ && stmt == FunctionAnnotationBridge::sql)
            return execute_sql(stmt, query_options, parameters);
        if (parameters) {
            std::vector<std::string> prepared;
            std::string error;
            if (!xsql::detail::collect_safe_prepared_statement(stmt,prepared,error)) {
                result.error=error;error_=error;return result;
            }
        }

        // A `PRAGMA ghidrasql.*` statement is a runtime control, not SQL: it must
        // be handled before prepare (statement_is_readonly() would fail to prepare
        // it) so it works inside scripts / run_script() too. It never mutates the
        // source, so batch refresh/revision tracking is untouched.
        if (!parameters && try_handle_runtime_pragma(stmt.c_str(), result)) {
            error_ = result.success ? "" : result.error;
            return result;
        }

        if (authority_ && !writer_profile_sql_allowed(stmt))
            return make_pragma_error("not_supported: native mutations outside the guarded annotation profile are disabled");
        if (sidecar_managed_statement(stmt)) return execute_sql(stmt,query_options,parameters);
        if (!batch_freshness_initialized_) {refresh_if_needed();batch_freshness_initialized_=true;}
        bool readonly = true;
        std::string ro_error;
        if (!statement_is_readonly(stmt, readonly, ro_error)) {
            error_ = ro_error;
            result.success = false;
            result.error = ro_error;
            return result;
        }
        if (pending_batch_refresh_ && readonly) {
            flush_batch_refresh();
        }

        auto token_before = current_freshness_token();
        const auto mutation_before = source_mutations_total_;
        const std::int64_t revision_before =
            token_before ? token_before->modification_number : current_revision();

        result = execute_sql(stmt, query_options, parameters);
        if (!result.success) {
            return result;
        }

        auto token_after = current_freshness_token();
        const bool source_changed = token_before && token_after
            ? *token_after != *token_before
            : current_revision() != revision_before;
        if (!readonly || source_changed) {
            pending_batch_refresh_ = true;
        }
        const bool scalar_mutated = source_mutations_total_ != mutation_before;
        if (readonly && !scalar_mutated && source_changed) {
            result.success = false;
            result.partial = false;
            result.rows.clear();
            result.error = "source_context_changed: source changed during read";
        }
        if (!readonly && token_before && token_after &&
            token_before->binding_id != token_after->binding_id) {
            result.success = false;
            result.rows.clear();
            result.error = "source_context_changed: source changed during write; re-establish context and read back before retry";
        }
        return result;
    }

    std::int64_t current_revision() const {
        if (!source_) {
            return 0;
        }
        SourceFreshnessToken token;
        if (source_->read_freshness_token(token)) {
            return token.modification_number;
        }
        std::int64_t revision = 0;
        if (source_->read_program_revision(revision)) {
            return revision;
        }
        model::ProgramInfoRow info;
        return source_->read_program_info(info) ? info.revision : 0;
    }

    std::optional<SourceFreshnessToken> current_freshness_token() const {
        if (!source_) {
            return std::nullopt;
        }
        SourceFreshnessToken token;
        if (!source_->read_freshness_token(token)) {
            return std::nullopt;
        }
        return token;
    }

    static xsql::json freshness_token_json(const SourceFreshnessToken& token) {
        xsql::json j;
        j["program_id"] = token.program_id;
        j["modification_number"] = token.modification_number;
        j["program_path"] = token.program_path;
        j["file_id"] = token.file_id;
        j["file_version"] = token.file_version;
        j["file_last_modified_time"] = token.file_last_modified_time;
        j["binding_id"] = token.binding_id;
        return j;
    }

    void flush_batch_refresh() {
        invalidate_all_tables();
        update_last_seen_revision();
        pending_batch_refresh_ = false;
    }

    void init() {
        tables_ = std::make_unique<entities::TableRegistry>(source_, settings_);
        tables_->register_all(db_);
        auto resolved_state = StateStoreConfig::resolve(options_.state_store, "GHIDRASQL");
        state_store_ = StateStore::open(resolved_state);
        StateTablesOptions state_opts;
        state_opts.max_bytes_env = "GHIDRASQL_STATE_MAX_BYTES";
        if (!register_state_tables(db_, state_store_, std::move(state_opts))) {
            throw std::runtime_error("state_store: failed to register state tables");
        }
        if (!deep_link::register_deep_link_surfaces(db_, source_, settings_)) {
            throw std::runtime_error("deep_link: failed to register deep-link surfaces");
        }
        function_index_ = std::make_unique<FunctionIndexService>(
            source_, options_.function_index_segment_enrichment, authority_, state_store_);
        function_index_->register_tables(db_);
        register_metadata_tables(db_, source_);
        register_function_facts_table(db_, source_);
        if (annotation_bridge_) annotation_bridge_->register_table(db_);
        functions::register_sql_functions(db_, *source_, [this]() {
            note_source_mutation();
        });
        register_cache_functions();
    }

    void note_source_mutation() {
        ++source_mutations_total_;
        if (!tables_) {
            return;
        }
        if (in_batch_) {
            pending_batch_refresh_ = true;
            return;
        }
        invalidate_all_tables();
        update_last_seen_revision();
    }

    void register_cache_functions() {
        db_.register_function("cache_stats", 0, [this](xsql::FunctionContext& ctx, int, xsql::FunctionArg*) {
            xsql::json j;
            j["materialization_scope"] = "query";
            j["retained_rows_between_statements"] = false;
            j["cache_invalidations_total"] = cache_invalidations_total_;
            j["last_seen_revision"] = last_seen_revision_;
            if (last_seen_token_) {
                j["last_seen_freshness_token"] = freshness_token_json(*last_seen_token_);
            }
            std::int64_t source_revision = 0;
            bool freshness_tracked = false;
            bool revision_tracked = false;
            SourceFreshnessToken source_token;
            if (source_ && source_->read_freshness_token(source_token)) {
                freshness_tracked = true;
                revision_tracked = true;
                source_revision = source_token.modification_number;
                j["source_freshness_token"] = freshness_token_json(source_token);
            } else {
                revision_tracked = source_ && source_->read_program_revision(source_revision);
            }
            if (!revision_tracked) {
                model::ProgramInfoRow info;
                if (source_ && source_->read_program_info(info)) {
                    source_revision = info.revision;
                }
            }
            j["source_revision"] = source_revision;
            j["revision_tracked"] = revision_tracked;
            j["freshness_tracked"] = freshness_tracked;
            j["schema_tables"] = {
                "project_files",
                "project_programs",
                "funcs",
                "function_scan",
                "function_indexes",
                "function_queries",
                "function_query_rows",
                "function_query_locations",
                "function_facts",
                "program_info", "primary_symbols", "memory_block_at",
                "state_info", "state_kv",
                "deep_links", "deep_link_parse", "ghidra_instances",
                "query_sets", "query_set_membership", "query_set_intersections", "query_set_rows",
                "collection_partitions", "collection_buckets", "collection_intents", "collection_jobs",
                "collection_projection_jobs", "collection_projection_info", "collection_projection_groups", "collection_view_info", "collection_view_rows", "collection_view_locations", "collection_row_selections", "collection_row_selection_membership", "collection_row_selection_rows", "collection_metadata_indexes", "collection_label_lookups",
                "collection_metadata_jobs", "collection_bucket_sets", "collection_bucket_set_rows", "collection_metadata_plans", "collection_metadata_plan_rows", "collection_label_presence",
                "collection_metadata_tree_namespaces", "collection_metadata_tree_jobs", "collection_metadata_tree_indexes", "collection_metadata_tree_queries", "collection_metadata_tree_views", "collection_metadata_tree_rows", "collection_metadata_tree_groups", "collection_metadata_tree_locations", "collection_metadata_tree_row_contexts",
                "leaf_funcs",
                "segments",
                "memory_blocks",
                "bytes",
                "byte_search",
                "names",
                "imports",
                "entries",
                "strings",
                "string_refs",
                "xrefs",
                "call_edges",
                "function_calls",
                "blocks",
                "cfg_edges",
                "loops",
                "switch_tables",
                "dominators",
                "post_dominators",
                "instructions",
                "instruction_operands",
                "comments",
                "data_items",
                "function_locals",
                "stack_vars",
                "pcode_ops",
                "pcode_varnodes",
                "register_vars",
                "function_chunks",
                "tail_calls",
                "program_options",
                "analysis_passes",
                "transactions",
                "project_properties",
                "relocations",
                "constants",
                "equates",
                "types",
                "type_members",
                "type_enums",
                "type_enum_members",
                "type_unions",
                "type_aliases",
                "signatures",
                "function_params",
                "function_frames",
                "text_index",
                "search_index",
                "xref_index",
                "function_metrics",
                "pseudocode",
                "decomp_lvars",
                "decomp_comments",
                "decomp_tokens",
                "breakpoints",
                "bookmarks",
                "function_tags",
                "function_tag_mappings",
                "sql_capabilities",
                "parity_findings",
                "perf_benchmarks",
                "live_meta",
                "binary",
                "runtime_settings",
            };
            ctx.result_text(j.dump());
        });

        db_.register_function("cache_invalidate", 1, [this](xsql::FunctionContext& ctx, int argc, xsql::FunctionArg* argv) {
            if (argc < 1 || argv[0].is_null()) {
                ctx.result_int(0);
                return;
            }
            if (!tables_) {
                ctx.result_int(0);
                return;
            }
            const std::string table = argv[0].as_text();
            const bool explicit_index_surface = table == "function_indexes" || table == "function_queries"
                || table == "function_query_rows" || table == "function_query_locations"
                || table == "function_facts"
                || table == "program_info" || table == "primary_symbols" || table == "memory_block_at"
                || table == "state_info" || table == "state_kv"
                || table == "deep_links" || table == "deep_link_parse" || table == "ghidra_instances"
                || table == "query_sets" || table == "query_set_membership" || table == "query_set_intersections" || table == "query_set_rows"
                || table == "collection_partitions" || table == "collection_buckets" || table == "collection_intents" || table == "collection_jobs"
                || table == "collection_projection_jobs"
                || table == "collection_projection_info"
                || table == "collection_projection_groups"
                || table == "collection_view_info"
                || table == "collection_view_rows"
                || table == "collection_view_locations"
                || table == "collection_row_selections"
                || table == "collection_row_selection_membership"
                || table == "collection_row_selection_rows"
                || table == "collection_metadata_indexes"
                || table == "collection_label_lookups"
                || table == "collection_metadata_jobs" || table == "collection_bucket_sets"
                || table == "collection_bucket_set_rows" || table == "collection_metadata_plans"
                || table == "collection_metadata_plan_rows" || table == "collection_label_presence"
                || table == "collection_metadata_tree_namespaces" || table == "collection_metadata_tree_jobs"
                || table == "collection_metadata_tree_indexes" || table == "collection_metadata_tree_queries"
                || table == "collection_metadata_tree_views" || table == "collection_metadata_tree_rows"
                || table == "collection_metadata_tree_groups" || table == "collection_metadata_tree_locations"
                || table == "collection_metadata_tree_row_contexts";
            // These tables keep no implicit row cache; explicit resource release
            // has its own control action and must not be triggered by cache reset.
            const bool ok = explicit_index_surface || tables_->invalidate_table(table);
            if (ok) {
                ++cache_invalidations_total_;
            }
            ctx.result_int(ok ? 1 : 0);
        });

        db_.register_function("cache_invalidate_all", 0, [this](xsql::FunctionContext& ctx, int, xsql::FunctionArg*) {
            if (!tables_) {
                ctx.result_int(0);
                return;
            }
            tables_->invalidate_all();
            ++cache_invalidations_total_;
            ctx.result_int(1);
        });
    }

    void refresh_if_needed() {
        if (!tables_ || !source_) {
            return;
        }
        SourceFreshnessToken token;
        if (source_->read_freshness_token(token)) {
            if (!last_seen_token_ || token != *last_seen_token_) {
                last_seen_token_ = token;
                last_seen_revision_ = token.modification_number;
                invalidate_all_tables();
            }
            return;
        }

        std::int64_t revision = 0;
        if (source_->read_program_revision(revision)) {
            last_seen_token_.reset();
            if (last_seen_revision_ == std::numeric_limits<std::int64_t>::min() ||
                revision != last_seen_revision_) {
                last_seen_revision_ = revision;
                invalidate_all_tables();
            }
            return;
        }

        model::ProgramInfoRow info;
        last_seen_token_.reset();
        last_seen_revision_ = source_->read_program_info(info) ? info.revision : 0;
        // Sources that do not opt into cheap freshness polling keep the old
        // conservative policy: every query starts from fresh table state.
        invalidate_all_tables();
    }

    void invalidate_all_tables() {
        if (!tables_) {
            return;
        }
        tables_->invalidate_all();
        ++cache_invalidations_total_;
    }

    void update_last_seen_revision() {
        if (!source_) {
            return;
        }
        SourceFreshnessToken token;
        if (source_->read_freshness_token(token)) {
            last_seen_token_ = token;
            last_seen_revision_ = token.modification_number;
            return;
        }
        last_seen_token_.reset();
        std::int64_t revision = 0;
        if (source_->read_program_revision(revision)) {
            last_seen_revision_ = revision;
            return;
        }
        model::ProgramInfoRow info;
        if (source_->read_program_info(info)) {
            last_seen_revision_ = info.revision;
        }
    }

    xsql::Database db_;
    bool batch_freshness_initialized_=false, explicit_source_guard_=false;
    std::shared_ptr<Source> source_;
    QueryEngineOptions options_;
    mutable std::recursive_mutex operation_mutex_;
    std::shared_ptr<SourceAuthority> authority_;
    std::unique_ptr<FunctionAnnotationBridge> annotation_bridge_;
    std::shared_ptr<StateStore> state_store_;
    std::unique_ptr<entities::TableRegistry> tables_;
    std::unique_ptr<FunctionIndexService> function_index_;
    std::string error_;
    std::optional<SourceFreshnessToken> last_seen_token_;
    std::int64_t last_seen_revision_ = std::numeric_limits<std::int64_t>::min();
    std::int64_t cache_invalidations_total_ = 0;
    std::uint64_t source_mutations_total_ = 0;
    std::shared_ptr<xsql::runtime::RuntimeSettingsCore> settings_;
    bool in_batch_ = false;
    bool pending_batch_refresh_ = false;
};

QueryEngine::QueryEngine(std::shared_ptr<Source> source, QueryEngineOptions options)
    : impl_(std::make_unique<Impl>(std::move(source), options)) {}

QueryEngine::QueryEngine(QueryEngine&&) noexcept = default;
QueryEngine& QueryEngine::operator=(QueryEngine&&) noexcept = default;
QueryEngine::~QueryEngine() = default;

QueryResult QueryEngine::query(const std::string& sql) {
    return impl_->query(sql);
}

std::string QueryEngine::active_source_json() const {
    return impl_->active_source_json();
}

std::vector<std::string> QueryEngine::query_capabilities() const {
    return impl_->query_capabilities();
}

QueryResult QueryEngine::query(
    const std::string& sql,
    const xsql::QueryOptions& options) {
    return impl_->query(sql, &options);
}

bool QueryEngine::execute(const std::string& sql) {
    return impl_->execute(sql);
}

bool QueryEngine::execute_script(
    const std::string& script,
    std::vector<QueryResult>& results,
    std::string& error)
{
    return impl_->execute_script(script, results, error);
}

xsql::ScriptResult QueryEngine::run_script(
    const std::string& script,
    const xsql::ScriptOptions& options)
{
    return impl_->run_script(script, options);
}

std::string QueryEngine::scalar(const std::string& sql) {
    return impl_->scalar(sql);
}

std::vector<std::string> QueryEngine::list_tables() {
    return impl_->list_tables();
}

std::string QueryEngine::schema_for(const std::string& table) {
    return impl_->schema_for(table);
}

std::string QueryEngine::info() {
    return impl_->info();
}

bool QueryEngine::is_valid() const {
    return impl_->is_valid();
}

const std::string& QueryEngine::error() const {
    return impl_->error();
}

bool QueryEngine::refresh() {
    return impl_->refresh();
}

xsql::Database& QueryEngine::database() {
    return impl_->database();
}

const xsql::Database& QueryEngine::database() const {
    return impl_->database();
}

void QueryEngine::set_query_timeout_ms(int ms) {
    impl_->set_query_timeout_ms(ms);
}

int QueryEngine::query_timeout_ms() const {
    return impl_->query_timeout_ms();
}

std::unique_ptr<QueryEngine> create_libghidra_engine(const std::string& base_url,
                                                     const std::string& auth_token,
                                                     bool read_only) {
    LibGhidraSourceOptions options;
    options.base_url = base_url;
    options.auth_token = auth_token;
    options.read_only = read_only;
    return create_libghidra_engine(options);
}

std::unique_ptr<QueryEngine> create_libghidra_engine(const LibGhidraSourceOptions& options) {
    auto source = create_libghidra_live_source(options);
    if (!source) {
        return nullptr;
    }
    return std::make_unique<QueryEngine>(std::move(source));
}

std::unique_ptr<QueryEngine> create_callback_engine(SourceCallbacks callbacks) {
    auto source = create_callback_live_source(std::move(callbacks));
    return std::make_unique<QueryEngine>(std::move(source));
}

}  // namespace ghidrasql
