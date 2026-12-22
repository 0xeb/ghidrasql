// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#pragma once
#include <ghidrasql/source.hpp>
#include <xsql/json.hpp>
#include <sqlite3.h>
#include <filesystem>
#include <stdexcept>
#include <string_view>

namespace ghidrasql::entry_scope {
inline xsql::json source_json(const SourceFreshnessToken& s) {
    return {{"program_id",s.program_id},{"program_path",s.program_path},{"file_id",s.file_id},
        {"binding_id",s.binding_id},{"modification_number",std::to_string(static_cast<std::uint64_t>(s.modification_number))},
        {"file_version",std::to_string(s.file_version)},{"file_last_modified_time",std::to_string(s.file_last_modified_time)}};
}
inline bool valid_name(const std::string& name) {
    if (name.empty() || name.size() > 256) return false;
    try { (void)xsql::json(name).dump(); } // strict UTF-8, no normalization
    catch (const xsql::json::exception&) { return false; }
    // Java Character.isWhitespace, matching the native optional-name mapper.
    bool nonblank = false;
    for (std::size_t i = 0; i < name.size();) {
        const auto first = static_cast<unsigned char>(name[i++]);
        std::uint32_t cp = first;
        unsigned extra = 0;
        if (first >= 0xf0) { cp = first & 7; extra = 3; }
        else if (first >= 0xe0) { cp = first & 15; extra = 2; }
        else if (first >= 0xc0) { cp = first & 31; extra = 1; }
        while (extra--) cp = (cp << 6) | (static_cast<unsigned char>(name[i++]) & 63);
        const bool blank = (cp >= 9 && cp <= 13) || (cp >= 0x1c && cp <= 0x20) || cp == 0x1680 ||
            (cp >= 0x2000 && cp <= 0x2006) || (cp >= 0x2008 && cp <= 0x200a) ||
            cp == 0x2028 || cp == 0x2029 || cp == 0x205f || cp == 0x3000;
        nonblank = nonblank || !blank;
    }
    return nonblank;
}
class Accumulator {
    std::optional<FunctionEntryProducer> producer_;
    bool absent_ = false;
    std::optional<std::string> name_;
public:
    void observe(const FunctionEntryPage& page) {
        if (page.producer != FunctionEntryProducer::unqualified &&
            page.producer != FunctionEntryProducer::native_default_space_entries_v1)
            throw std::runtime_error("function_index: unknown entry producer");
        if (producer_ && *producer_ != page.producer)
            throw std::runtime_error("function_index: entry producer changed");
        producer_ = page.producer;
        for (const auto& row : page.rows) {
            const auto& name = row.entry_address_space_name;
            if (!name) absent_ = true;
            else {
                if (!valid_name(*name) || (name_ && *name_ != *name))
                    throw std::runtime_error("function_index: invalid or mixed entry spaces");
                name_ = *name;
            }
            if (absent_ && name_) throw std::runtime_error("function_index: mixed entry space presence");
        }
    }
    std::optional<FunctionEntryScope> finish(const SourceFreshnessToken& source) const {
        if (producer_ != FunctionEntryProducer::native_default_space_entries_v1 || !name_) return {};
        return FunctionEntryScope{source,*name_,*producer_};
    }
};
inline xsql::json scope_json(const std::optional<FunctionEntryScope>& scope) {
    if (!scope) return nullptr;
    return {{"version","functions.default_entry_scope.v1"},{"expected_source",source_json(scope->expected_source)},
        {"identity_profile","native_space_offset.v1"},{"row_domain","native_default_space_function_entries"},
        {"address_space_name",scope->address_space_name},{"producer_contract","native_default_space_entries.v1"}};
}
inline std::string metadata(const std::string& id, const std::string& nonce,
                            const SourceFreshnessToken& source, const std::string& coverage) {
    const auto result = xsql::json{{"version","functions.index_scope.v1"},{"index_id",id},{"scope_nonce",nonce},
        {"expected_source",source_json(source)},{"fact_coverage",xsql::json::parse(coverage)}}.dump();
    if (result.size() > 65536) throw std::runtime_error("function_index: scope metadata exceeds64KiB");
    return result;
}
// Exact retained bytes bind this open to its original scope. This is a metadata
// consistency check, not cryptographic verification of the index's row contents.
inline void verify(sqlite3* db, const std::string& expected, const char* schema = "main") {
    const std::string_view namespace_name(schema);
    if (namespace_name != "main" && namespace_name != "snapshot" && namespace_name != "facts")
        throw std::runtime_error("function_index: invalid metadata schema");
    const std::string sql = "SELECT descriptor FROM " + std::string(schema) + ".entry_scope_metadata";
    sqlite3_stmt* statement = nullptr;
    if (expected.empty() || sqlite3_prepare_v2(db,sql.c_str(),-1,&statement,nullptr) != SQLITE_OK) {
        sqlite3_finalize(statement);
        throw std::runtime_error("function_index: scope metadata unavailable");
    }
    struct Finalize { sqlite3_stmt* value; ~Finalize() { sqlite3_finalize(value); } } cleanup{statement};
    if (sqlite3_step(statement) != SQLITE_ROW || sqlite3_column_type(statement,0) != SQLITE_TEXT ||
        sqlite3_column_bytes(statement,0) != static_cast<int>(expected.size()))
        throw std::runtime_error("function_index: scope metadata mismatch");
    const auto* data = sqlite3_column_text(statement,0);
    if (!data || std::string_view(reinterpret_cast<const char*>(data),expected.size()) != expected ||
        sqlite3_step(statement) != SQLITE_DONE)
        throw std::runtime_error("function_index: scope metadata mismatch");
}
inline std::string readonly_uri(const std::filesystem::path& path) {
    const auto bytes = path.u8string();
    std::string result = "file:";
    constexpr char hex[] = "0123456789ABCDEF";
    for (const auto value : bytes) {
        const auto c = static_cast<unsigned char>(value);
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
            c == '/' || c == ':' || c == '.' || c == '_' || c == '-') result += static_cast<char>(c);
        else { result += '%'; result += hex[c >> 4]; result += hex[c & 15]; }
    }
    return result + "?mode=ro";
}
inline void attach_verified(sqlite3* db, const std::filesystem::path& path,
                            const std::string& expected) {
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db,"ATTACH DATABASE ?1 AS facts",-1,&statement,nullptr) != SQLITE_OK)
        throw std::runtime_error("function_index: scope attachment failed");
    struct Finalize { sqlite3_stmt* value; ~Finalize() { sqlite3_finalize(value); } } cleanup{statement};
    const auto uri = readonly_uri(path);
    if (sqlite3_bind_text64(statement,1,uri.data(),uri.size(),SQLITE_TRANSIENT,SQLITE_UTF8) != SQLITE_OK ||
        sqlite3_step(statement) != SQLITE_DONE)
        throw std::runtime_error("function_index: read-only scope attachment failed");
    if (sqlite3_exec(db,"PRAGMA facts.cache_size=-64;PRAGMA facts.mmap_size=0",nullptr,nullptr,nullptr) != SQLITE_OK)
        throw std::runtime_error("function_index: scope reader cache configuration failed");
    verify(db,expected,"facts");
}
}
