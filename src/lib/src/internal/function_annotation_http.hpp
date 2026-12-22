// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#pragma once
#include "function_annotation_bridge.hpp"
#include <xsql/thinclient/http_query_server.hpp>
#include <charconv>
#include <cstring>

namespace ghidrasql {
// Emergency body preparation, not a network-delivery guarantee. Every byte of
// storage/header state is owned before dispatch. Recovery borrows immutable
// evidence and swaps complete containers; set_content/set_header can allocate.
struct AnnotationHttpRecovery {
    static constexpr std::size_t limit = 131072;
    std::string body, prefix, suffix;
    httplib::Headers headers;
    explicit AnnotationHttpRecovery(bool include_sql) : body(limit, '\0') {
        headers.emplace("Content-Type", "application/json");
        headers.emplace("Cache-Control", "no-store");
        prefix = "{\"success\":false,\"statement_count\":1,\"results\":[{\"statement_index\":0,\"success\":false,\"columns\":[],\"rows\":[],\"row_count\":0,\"elapsed_ms\":0,\"error\":\"response_preparation_failed: originating result retained; completion uncertain\",";
        if (include_sql) prefix += std::string("\"sql\":\"") + FunctionAnnotationBridge::sql + "\",";
        prefix += "\"extensions\":{\"function_annotation.result.v1\":{\"encoding\":\"base64\",\"used_bytes\":";
        suffix = "\"}}}],\"row_count_total\":0,\"elapsed_ms_total\":0,\"first_error_index\":0,\"request_protocol\":\"";
        suffix += xsql::bound_query_protocol;
        suffix += "\"}";
    }
    bool recover(const xsql::ScriptResult& result, httplib::Response& response) noexcept {
        try {
            if (result.results.size() != 1) return false;
            const auto& extensions = result.results[0].extensions.value();
            if (!extensions.is_object() || extensions.size() != 1 ||
                !extensions.contains(function_annotation::wire::result_namespace)) return false;
            const auto& wrapper = extensions.at(function_annotation::wire::result_namespace);
            if (!wrapper.is_object() || wrapper.size() != 3 || !wrapper.contains("encoding") ||
                !wrapper.contains("data") || !wrapper.contains("used_bytes")) return false;
            const auto& encoding = wrapper.at("encoding");
            const auto& encoded = wrapper.at("data");
            const auto& used = wrapper.at("used_bytes");
            if (!encoding.is_string() || encoding.get_ref<const std::string&>() != "base64" ||
                !encoded.is_string() || !used.is_number_unsigned()) return false;
            const auto count = used.get<std::uint64_t>();
            const auto& data = encoded.get_ref<const std::string&>();
            if (count > function_annotation::wire::capacity || data.size() != 62808 ||
                data.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=") != std::string::npos)
                return false;
            char decimal[32];
            const auto end = std::to_chars(decimal, decimal + sizeof(decimal), count);
            if (end.ec != std::errc{}) return false;
            const std::string_view number(decimal, end.ptr);
            const std::size_t length = prefix.size() + number.size() + 9 + data.size() + suffix.size();
            if (length > body.size()) return false;
            std::size_t offset = 0;
            auto append = [&](std::string_view part) noexcept {
                std::memcpy(body.data() + offset, part.data(), part.size()); offset += part.size();
            };
            append(prefix); append(number); append(",\"data\":\""); append(data); append(suffix);
            body.resize(offset);
            response.body.swap(body);
            response.headers.swap(headers);
            response.status = 500;
            return true;
        } catch (...) { return false; }
    }
};
inline xsql::thinclient::http_query_server_config::buffered_response_recovery_t
prepare_annotation_http_recovery(const std::string& sql, const xsql::ScriptOptions& options,
                                 const std::string& format, httplib::Response&) {
    if (sql != FunctionAnnotationBridge::sql) return {};
    if (format != "json" || !options.parameters || options.parameters->size() != 1 ||
        !std::holds_alternative<std::string>(options.parameters->front()))
        throw std::invalid_argument("annotation forwarding requires buffered bound JSON");
    auto storage = std::make_shared<AnnotationHttpRecovery>(options.include_sql);
    return [storage](const xsql::ScriptResult& result, const char*, httplib::Response& response) noexcept {
        return storage->recover(result, response);
    };
}
}
