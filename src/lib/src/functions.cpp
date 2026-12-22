// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#include "internal/functions.hpp"

#include <ghidrasql/source.hpp>
#include <xsql/database.hpp>
#include <xsql/functions.hpp>
#include <xsql/json.hpp>

#include <sqlite3.h>

#include <algorithm>
#include <cctype>
#include <iomanip>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace ghidrasql::functions {

namespace {

void notify_source_mutation(const MutationCallback& on_source_mutation) {
    if (on_source_mutation) {
        on_source_mutation();
    }
}

// The SQL error of a failed write: "<fn>: <Op> failed [code]: message" from the
// source's last error, so the caller sees the backend's error code.
std::string source_failure(const Source& source, const char* fn) {
    const std::string detail = source.last_error();
    return detail.empty() ? std::string(fn) + " failed [internal_error]: the source gave no detail"
                          : std::string(fn) + ": " + detail;
}

std::string local_mutation_key(std::int64_t func_addr, const std::string& local_id) {
    return std::to_string(func_addr) + "\x1f" + local_id;
}

}  // namespace

std::string to_hex(std::int64_t value) {
    std::ostringstream out;
    out << "0x" << std::hex << std::uppercase << static_cast<unsigned long long>(value);
    return out.str();
}

std::string normalize_text(std::string text) {
    for (char& ch : text) {
        unsigned char uc = static_cast<unsigned char>(ch);
        if (std::isalnum(uc) != 0) {
            ch = static_cast<char>(std::tolower(uc));
        } else {
            ch = ' ';
        }
    }
    std::string out;
    out.reserve(text.size());
    bool prev_space = true;
    for (char ch : text) {
        if (ch == ' ') {
            if (!prev_space) {
                out.push_back(' ');
            }
            prev_space = true;
        } else {
            out.push_back(ch);
            prev_space = false;
        }
    }
    if (!out.empty() && out.back() == ' ') {
        out.pop_back();
    }
    return out;
}

std::vector<std::string> tokenize(const std::string& normalized) {
    std::vector<std::string> out;
    std::string cur;
    for (char ch : normalized) {
        if (ch == ' ') {
            if (!cur.empty()) {
                out.push_back(cur);
                cur.clear();
            }
            continue;
        }
        cur.push_back(ch);
    }
    if (!cur.empty()) {
        out.push_back(cur);
    }
    return out;
}

bool all_query_terms_match(const std::string& haystack_norm, const std::string& query_norm) {
    const auto terms = tokenize(query_norm);
    if (terms.empty()) {
        return false;
    }
    for (const auto& term : terms) {
        if (haystack_norm.find(term) == std::string::npos) {
            return false;
        }
    }
    return true;
}

double query_score(const std::string& haystack_norm, const std::string& query_norm) {
    const auto terms = tokenize(query_norm);
    if (terms.empty()) {
        return 0.0;
    }

    double score = 0.0;
    for (const auto& term : terms) {
        size_t pos = 0;
        std::int64_t count = 0;
        while (pos < haystack_norm.size()) {
            pos = haystack_norm.find(term, pos);
            if (pos == std::string::npos) {
                break;
            }
            ++count;
            pos += term.size();
        }
        score += static_cast<double>(count);
    }
    if (!query_norm.empty() && haystack_norm.find(query_norm) != std::string::npos) {
        score += 5.0;
    }
    if (!query_norm.empty() && haystack_norm.rfind(query_norm, 0) == 0) {
        score += 2.0;
    }
    return score;
}

std::string lower_ascii(std::string text) {
    for (char& ch : text) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return text;
}

std::string squash_ws(std::string text) {
    for (char& ch : text) {
        if (std::isspace(static_cast<unsigned char>(ch)) != 0) {
            ch = ' ';
        }
    }
    std::string out;
    out.reserve(text.size());
    bool prev_space = true;
    for (char ch : text) {
        if (ch == ' ') {
            if (!prev_space) {
                out.push_back(' ');
            }
            prev_space = true;
        } else {
            out.push_back(ch);
            prev_space = false;
        }
    }
    if (!out.empty() && out.back() == ' ') {
        out.pop_back();
    }
    return out;
}

double search_domain_weight(const std::string& domain) {
    const std::string d = normalize_text(domain);
    if (d == "function" || d == "symbol" || d == "signature") {
        return 3.0;
    }
    if (d == "string" || d == "comment") {
        return 2.0;
    }
    if (d == "type") {
        return 1.5;
    }
    return 1.0;
}

std::string search_snippet(const std::string& text, const std::string& query, std::int64_t radius) {
    if (text.empty()) {
        return {};
    }
    if (radius < 8) {
        radius = 8;
    }
    if (radius > 512) {
        radius = 512;
    }

    const std::string cleaned = squash_ws(text);
    const std::string query_norm = normalize_text(query);
    const auto terms = tokenize(query_norm);
    const std::string haystack_lower = lower_ascii(cleaned);

    size_t hit_pos = std::string::npos;
    size_t hit_len = 0;
    for (const auto& term : terms) {
        if (term.empty()) {
            continue;
        }
        const size_t pos = haystack_lower.find(term);
        if (pos == std::string::npos) {
            continue;
        }
        if (hit_pos == std::string::npos || pos < hit_pos) {
            hit_pos = pos;
            hit_len = term.size();
        }
    }

    if (hit_pos == std::string::npos) {
        const size_t cap = static_cast<size_t>(std::min<std::int64_t>(radius * 2, static_cast<std::int64_t>(cleaned.size())));
        if (cap == cleaned.size()) {
            return cleaned;
        }
        return cleaned.substr(0, cap) + "...";
    }

    size_t start = hit_pos > static_cast<size_t>(radius) ? hit_pos - static_cast<size_t>(radius) : 0;
    size_t end = std::min(cleaned.size(), hit_pos + hit_len + static_cast<size_t>(radius));
    std::string out = cleaned.substr(start, end - start);
    if (start > 0) {
        out = "..." + out;
    }
    if (end < cleaned.size()) {
        out += "...";
    }
    return out;
}

std::string join_tokens(const std::vector<std::string>& tokens) {
    std::string out;
    for (const auto& tok : tokens) {
        if (tok.empty()) {
            continue;
        }
        if (!out.empty()) {
            out.push_back(' ');
        }
        out += tok;
    }
    return out;
}

std::string type_strip_cv(const std::string& decl) {
    const std::string norm = normalize_text(decl);
    auto tokens = tokenize(norm);
    const std::unordered_set<std::string> cv = {"const", "volatile", "restrict", "mutable"};

    std::vector<std::string> filtered;
    filtered.reserve(tokens.size());
    for (const auto& t : tokens) {
        if (cv.find(t) == cv.end()) {
            filtered.push_back(t);
        }
    }

    std::string out = join_tokens(filtered);
    const auto ptr_count = static_cast<int>(std::count(decl.begin(), decl.end(), '*'));
    const auto ref_count = static_cast<int>(std::count(decl.begin(), decl.end(), '&'));
    for (int i = 0; i < std::min(ptr_count, 4); ++i) {
        if (!out.empty()) {
            out.push_back(' ');
        }
        out.push_back('*');
    }
    for (int i = 0; i < std::min(ref_count, 4); ++i) {
        if (!out.empty()) {
            out.push_back(' ');
        }
        out.push_back('&');
    }
    if (out.empty()) {
        out = norm;
    }
    return out;
}

bool type_is_pointer(const std::string& decl) {
    if (decl.find('*') != std::string::npos || decl.find('&') != std::string::npos) {
        return true;
    }
    const auto tokens = tokenize(normalize_text(decl));
    for (const auto& t : tokens) {
        if (t == "ptr" || t == "pointer" || t == "ref" || t == "reference") {
            return true;
        }
    }
    return false;
}

std::string type_family(const std::string& decl) {
    const std::string norm = normalize_text(decl);
    const auto tokens = tokenize(norm);
    const std::unordered_set<std::string> token_set(tokens.begin(), tokens.end());

    if (token_set.find("struct") != token_set.end() ||
        token_set.find("class") != token_set.end() ||
        token_set.find("union") != token_set.end()) {
        return "aggregate";
    }
    if (token_set.find("enum") != token_set.end()) {
        return "enum";
    }
    if (token_set.find("typedef") != token_set.end() || token_set.find("using") != token_set.end()) {
        return "alias";
    }
    if (decl.find('(') != std::string::npos && decl.find(')') != std::string::npos) {
        return "function";
    }
    if (type_is_pointer(decl)) {
        return "pointer";
    }
    if (token_set.find("bool") != token_set.end()) {
        return "boolean";
    }
    if (token_set.find("float") != token_set.end() || token_set.find("double") != token_set.end()) {
        return "floating";
    }
    if (token_set.find("char") != token_set.end() ||
        token_set.find("short") != token_set.end() ||
        token_set.find("int") != token_set.end() ||
        token_set.find("long") != token_set.end() ||
        token_set.find("size_t") != token_set.end() ||
        token_set.find("ssize_t") != token_set.end() ||
        token_set.find("unsigned") != token_set.end() ||
        token_set.find("signed") != token_set.end() ||
        token_set.find("uint8_t") != token_set.end() ||
        token_set.find("uint16_t") != token_set.end() ||
        token_set.find("uint32_t") != token_set.end() ||
        token_set.find("uint64_t") != token_set.end() ||
        token_set.find("int8_t") != token_set.end() ||
        token_set.find("int16_t") != token_set.end() ||
        token_set.find("int32_t") != token_set.end() ||
        token_set.find("int64_t") != token_set.end()) {
        return "integral";
    }
    if (token_set.find("void") != token_set.end()) {
        return "void";
    }
    return "unknown";
}

void register_sql_functions(
    xsql::Database& db,
    Source& source,
    MutationCallback on_source_mutation)
{
    auto local_name_overrides = std::make_shared<std::unordered_map<std::string, std::string>>();

    // hex() replaces SQLite's built-in, so a BLOB or TEXT argument keeps the
    // built-in's meaning -- its bytes as uppercase hex digits, e.g.
    // hex(matched_bytes) -- and NULL stays NULL. A number is an address:
    // 0x-prefixed and printed unsigned, so one >= 2^63 (a negative INTEGER in
    // SQL) reads as 0xFFFFF800...
    db.register_function("hex", 1, [](xsql::FunctionContext& ctx, int argc, xsql::FunctionArg* argv) {
        if (argc < 1 || argv[0].is_null()) {
            ctx.result_null();
            return;
        }
        const int type = argv[0].type();
        if (type == SQLITE_BLOB || type == SQLITE_TEXT) {
            const auto* data = static_cast<const unsigned char*>(
                type == SQLITE_BLOB ? argv[0].as_blob()
                                    : static_cast<const void*>(argv[0].as_c_str()));
            const int len = argv[0].bytes();
            static const char kDigits[] = "0123456789ABCDEF";
            std::string out;
            out.reserve(static_cast<std::size_t>(len > 0 ? len : 0) * 2);
            for (int i = 0; i < len && data; ++i) {
                out += kDigits[data[i] >> 4];
                out += kDigits[data[i] & 0x0F];
            }
            ctx.result_text(out);
            return;
        }
        ctx.result_text(to_hex(argv[0].as_int64()));
    });

    db.register_function("normalize_text", 1, [](xsql::FunctionContext& ctx, int argc, xsql::FunctionArg* argv) {
        if (argc < 1 || argv[0].is_null()) {
            ctx.result_null();
            return;
        }
        ctx.result_text(normalize_text(argv[0].as_text()));
    });

    db.register_function("search_match", 2, [](xsql::FunctionContext& ctx, int argc, xsql::FunctionArg* argv) {
        if (argc < 2 || argv[0].is_null() || argv[1].is_null()) {
            ctx.result_int(0);
            return;
        }
        const std::string haystack = normalize_text(argv[0].as_text());
        const std::string query = normalize_text(argv[1].as_text());
        ctx.result_int(all_query_terms_match(haystack, query) ? 1 : 0);
    });

    db.register_function("search_score", 2, [](xsql::FunctionContext& ctx, int argc, xsql::FunctionArg* argv) {
        if (argc < 2 || argv[0].is_null() || argv[1].is_null()) {
            ctx.result_double(0.0);
            return;
        }
        const std::string haystack = normalize_text(argv[0].as_text());
        const std::string query = normalize_text(argv[1].as_text());
        ctx.result_double(query_score(haystack, query));
    });

    db.register_function("search_snippet", 2, [](xsql::FunctionContext& ctx, int argc, xsql::FunctionArg* argv) {
        if (argc < 2 || argv[0].is_null() || argv[1].is_null()) {
            ctx.result_null();
            return;
        }
        const std::string snippet = search_snippet(argv[0].as_text(), argv[1].as_text(), 48);
        if (snippet.empty()) {
            ctx.result_null();
            return;
        }
        ctx.result_text(snippet);
    });

    db.register_function("search_snippet", 3, [](xsql::FunctionContext& ctx, int argc, xsql::FunctionArg* argv) {
        if (argc < 3 || argv[0].is_null() || argv[1].is_null()) {
            ctx.result_null();
            return;
        }
        const std::int64_t radius = argv[2].is_null() ? 48 : argv[2].as_int64();
        const std::string snippet = search_snippet(argv[0].as_text(), argv[1].as_text(), radius);
        if (snippet.empty()) {
            ctx.result_null();
            return;
        }
        ctx.result_text(snippet);
    });

    db.register_function("search_rank", 3, [](xsql::FunctionContext& ctx, int argc, xsql::FunctionArg* argv) {
        if (argc < 3 || argv[0].is_null() || argv[1].is_null() || argv[2].is_null()) {
            ctx.result_double(0.0);
            return;
        }
        const std::string domain = argv[0].as_text();
        const std::string haystack = normalize_text(argv[1].as_text());
        const std::string query = normalize_text(argv[2].as_text());
        const double score = query_score(haystack, query) * search_domain_weight(domain);
        ctx.result_double(score);
    });

    db.register_function("type_family", 1, [](xsql::FunctionContext& ctx, int argc, xsql::FunctionArg* argv) {
        if (argc < 1 || argv[0].is_null()) {
            ctx.result_null();
            return;
        }
        ctx.result_text(type_family(argv[0].as_text()));
    });

    db.register_function("type_is_pointer", 1, [](xsql::FunctionContext& ctx, int argc, xsql::FunctionArg* argv) {
        if (argc < 1 || argv[0].is_null()) {
            ctx.result_int(0);
            return;
        }
        ctx.result_int(type_is_pointer(argv[0].as_text()) ? 1 : 0);
    });

    db.register_function("type_strip_cv", 1, [](xsql::FunctionContext& ctx, int argc, xsql::FunctionArg* argv) {
        if (argc < 1 || argv[0].is_null()) {
            ctx.result_null();
            return;
        }
        ctx.result_text(type_strip_cv(argv[0].as_text()));
    });

    db.register_function("string_count", 0, [&source](xsql::FunctionContext& ctx, int, xsql::FunctionArg*) {
        std::vector<model::StringRow> rows;
        if (!source.read_strings(rows)) {
            ctx.result_int64(0);
            return;
        }
        ctx.result_int64(static_cast<std::int64_t>(rows.size()));
    });

    db.register_function("rebuild_strings", 0, [&source, on_source_mutation](xsql::FunctionContext& ctx, int, xsql::FunctionArg*) {
        if (source.refresh()) {
            notify_source_mutation(on_source_mutation);
        }
        std::vector<model::StringRow> rows;
        if (!source.read_strings(rows)) {
            ctx.result_int64(0);
            return;
        }
        ctx.result_int64(static_cast<std::int64_t>(rows.size()));
    });

    db.register_function("program_revision", 0, [&source](xsql::FunctionContext& ctx, int, xsql::FunctionArg*) {
        std::int64_t revision = 0;
        if (source.read_program_revision(revision)) {
            ctx.result_int64(revision);
            return;
        }
        model::ProgramInfoRow info;
        if (!source.read_program_info(info)) {
            ctx.result_int64(0);
            return;
        }
        ctx.result_int64(info.revision);
    });

    db.register_function("save_database", 0, [&source, on_source_mutation](xsql::FunctionContext& ctx, int, xsql::FunctionArg*) {
        const bool ok = source.save_database();
        if (ok) {
            notify_source_mutation(on_source_mutation);
        }
        ctx.result_int(ok ? 1 : 0);
    });

    db.register_function("discard_changes", 0, [&source, on_source_mutation](xsql::FunctionContext& ctx, int, xsql::FunctionArg*) {
        const bool ok = source.discard_changes();
        if (ok) {
            notify_source_mutation(on_source_mutation);
        }
        ctx.result_int(ok ? 1 : 0);
    });

    db.register_function("refresh_database", 0, [&source, on_source_mutation](xsql::FunctionContext& ctx, int, xsql::FunctionArg*) {
        const bool ok = source.refresh();
        if (ok) {
            notify_source_mutation(on_source_mutation);
        }
        ctx.result_int(ok ? 1 : 0);
    });

    db.register_function("rename_local", 3, [&source, on_source_mutation, local_name_overrides](xsql::FunctionContext& ctx, int argc, xsql::FunctionArg* argv) {
        if (argc < 3 || argv[0].is_null() || argv[1].is_null() || argv[2].is_null()) {
            ctx.result_error("rename_local [invalid_argument]: func_addr, local_id and new_name are required");
            return;
        }
        const std::int64_t func_addr = argv[0].as_int64();
        const std::string local_id = argv[1].as_text();
        const std::string new_name = argv[2].as_text();
        if (local_id.empty() || new_name.empty()) {
            ctx.result_error("rename_local [invalid_argument]: local_id and new_name must not be empty");
            return;
        }
        if (!source.rename_decomp_local(func_addr, local_id, new_name)) {
            ctx.result_error(source_failure(source, "rename_local"));
            return;
        }
        (*local_name_overrides)[local_mutation_key(func_addr, local_id)] = new_name;
        notify_source_mutation(on_source_mutation);
        ctx.result_int(1);
    });

    db.register_function("parse_decls", 1, [&source, on_source_mutation](xsql::FunctionContext& ctx, int argc, xsql::FunctionArg* argv) {
        if (argc < 1 || argv[0].is_null()) {
            ctx.result_error("parse_decls [invalid_argument]: the declaration text is required");
            return;
        }
        const std::string source_text = argv[0].as_text();
        if (source_text.empty()) {
            ctx.result_int(0);
            return;
        }
        const int parsed = source.parse_declarations(source_text);
        if (parsed < 0) {
            ctx.result_error(source_failure(source, "parse_decls"));
            return;
        }
        notify_source_mutation(on_source_mutation);
        ctx.result_int(parsed);
    });

    db.register_function("set_local_type", 3, [&source, on_source_mutation, local_name_overrides](xsql::FunctionContext& ctx, int argc, xsql::FunctionArg* argv) {
        if (argc < 3 || argv[0].is_null() || argv[1].is_null() || argv[2].is_null()) {
            ctx.result_int(0);
            return;
        }
        const std::int64_t func_addr = argv[0].as_int64();
        const std::string local_id = argv[1].as_text();
        const std::string new_type = argv[2].as_text();
        if (local_id.empty() || new_type.empty()) {
            ctx.result_int(0);
            return;
        }
        std::string existing_name;
        const auto override_it = local_name_overrides->find(local_mutation_key(func_addr, local_id));
        if (override_it != local_name_overrides->end()) {
            existing_name = override_it->second;
        }
        std::vector<model::DecompLvarRow> before_rows;
        if (existing_name.empty() && source.read_decomp_lvars(before_rows)) {
            for (const auto& row : before_rows) {
                if (row.func_addr == func_addr && row.local_id == local_id) {
                    existing_name = row.name;
                    break;
                }
            }
        }
        const bool ok = source.set_decomp_local_type(func_addr, local_id, new_type);
        if (ok) {
            if (!existing_name.empty() && existing_name != local_id) {
                // Restore user-set name. Variable.setDataType can shift storage and reset
                // DEFAULT-source names; defensive on the HighVariable path.
                if (!source.rename_decomp_local(func_addr, local_id, existing_name)) {
                    const auto detail = source.last_error();
                    std::clog << "ghidrasql warning: set_local_type changed type for "
                              << local_id << " at " << to_hex(func_addr)
                              << " but could not restore name '" << existing_name << "'";
                    if (!detail.empty()) {
                        std::clog << ": " << detail;
                    }
                    std::clog << '\n';
                }
            }
            notify_source_mutation(on_source_mutation);
        }
        ctx.result_int(ok ? 1 : 0);
    });

    // Family-compatible live UI context snapshot (exact mirror of idasql/bnsql's
    // get_ui_context_json()): live GUI state when attached to LibGhidraHostPlugin,
    // stable {available:false} JSON envelope in headless/offline mode (never NULL).
    db.register_function("get_ui_context_json", 0, [&source](xsql::FunctionContext& ctx, int, xsql::FunctionArg*) {
        auto hex_u64 = [](std::uint64_t v) {
            std::ostringstream oss;
            oss << "0x" << std::hex << v;
            return oss.str();
        };
        auto view_json = [](const model::UiViewSnapshot& v) {
            return xsql::json{
                {"name", v.name},
                {"title", v.title},
                {"sub_title", v.sub_title},
                {"owner", v.owner},
                {"category", v.category},
                {"is_address", v.is_address},
                {"is_decompiler", v.is_decompiler},
                {"is_chooser_like", v.is_chooser_like},
                {"visible", v.visible},
                {"is_focused", v.is_focused},
            };
        };

        model::UiContextSnapshot snap;
        const bool ok = source.read_ui_context(snap);
        xsql::json env;
        env["available"] = ok && snap.available;
        xsql::json cap{
            {"source", snap.source.empty() ? (env["available"].get<bool>() ? "gui" : "headless") : snap.source},
            {"fresh", ok && snap.available},
            {"error", snap.error.empty() ? xsql::json(nullptr) : xsql::json(snap.error)},
        };
        if (snap.sequence > 0) cap["sequence"] = snap.sequence;
        if (snap.timestamp_ms > 0) cap["timestamp_ms"] = snap.timestamp_ms;
        env["capture"] = std::move(cap);

        if (!env["available"].get<bool>()) {
            env["code_context"] = xsql::json{{"has_address", false}};
            ctx.result_text(env.dump());
            return;
        }

        if (snap.focused_view) {
            env["focused_widget"] = view_json(*snap.focused_view);
        } else {
            env["focused_widget"] = nullptr;
        }

        xsql::json panes = xsql::json::array();
        for (const auto& v : snap.open_views) {
            panes.push_back(view_json(v));
        }
        env["panes"] = std::move(panes);

        if (snap.program) {
            xsql::json prog{
                {"project_path", snap.program->project_path},
                {"project_name", snap.program->project_name},
                {"program_path", snap.program->program_path},
                {"program_name", snap.program->program_name},
                {"sha256", snap.program->sha256},
            };
            if (snap.program->has_image_base) {
                prog["image_base"] = hex_u64(snap.program->image_base);
            }
            env["program"] = std::move(prog);
        }

        xsql::json cc{{"has_address", snap.code_context.has_address}};
        if (snap.code_context.has_address) {
            cc["addr"] = hex_u64(snap.code_context.addr);
            if (!snap.code_context.address_space.empty()) {
                cc["address_space"] = snap.code_context.address_space;
            }
            if (!snap.code_context.location_kind.empty()) {
                cc["location_kind"] = snap.code_context.location_kind;
            }
            cc["source"] = snap.code_context.source.empty() ? "focused_view" : snap.code_context.source;
            if (snap.code_context.function) {
                cc["function"] = {
                    {"name", snap.code_context.function->name},
                    {"start", hex_u64(snap.code_context.function->start)},
                    {"end", hex_u64(snap.code_context.function->end)},
                    {"size", snap.code_context.function->size},
                };
            }
            if (snap.code_context.block) {
                cc["block"] = {
                    {"name", snap.code_context.block->name},
                    {"start", hex_u64(snap.code_context.block->start)},
                    {"end", hex_u64(snap.code_context.block->end)},
                };
            }
        }
        if (snap.code_context.decompiler) {
            const auto& dc = *snap.code_context.decompiler;
            xsql::json d{
                {"line_number", dc.line_number},
                {"char_pos", dc.char_pos},
                {"token_text", dc.token_text},
                {"selected_text", dc.selected_text},
                {"highlighted_text", dc.highlighted_text},
            };
            if (dc.has_function_entry) {
                d["function_entry"] = hex_u64(dc.function_entry);
            }
            cc["decompiler"] = std::move(d);
        }
        env["code_context"] = std::move(cc);

        xsql::json sel{{"has_selection", snap.selection.has_range}};
        if (snap.selection.has_range) {
            sel["start"] = hex_u64(snap.selection.start);
            sel["end"] = hex_u64(snap.selection.end);
            sel["range_count"] = snap.selection.range_count;
            sel["byte_count"] = snap.selection.byte_count;
            sel["text_lines"] = snap.selection.preview_lines;
            if (!snap.selection.text.empty()) sel["text"] = snap.selection.text;
        } else {
            sel["start"] = nullptr;
            sel["end"] = nullptr;
            sel["text_lines"] = xsql::json::array();
        }
        env["selection"] = std::move(sel);

        xsql::json hl{{"has_highlight", snap.highlight.has_range}};
        if (snap.highlight.has_range) {
            hl["start"] = hex_u64(snap.highlight.start);
            hl["end"] = hex_u64(snap.highlight.end);
            hl["range_count"] = snap.highlight.range_count;
            hl["byte_count"] = snap.highlight.byte_count;
            if (!snap.highlight.text.empty()) hl["text"] = snap.highlight.text;
        } else {
            hl["start"] = nullptr;
            hl["end"] = nullptr;
        }
        env["highlight"] = std::move(hl);

        ctx.result_text(env.dump());
    });
}

}  // namespace ghidrasql::functions
