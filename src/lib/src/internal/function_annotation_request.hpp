// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
// See LICENSE.
#pragma once

#include <ghidrasql/function_annotation.hpp>
#include <xsql/json.hpp>
#include <algorithm>
#include <bit>
#include <charconv>
#include <set>
#include <stdexcept>
#include <string_view>

namespace ghidrasql::function_annotation::detail {
using Json = xsql::json;
[[noreturn]] inline void invalid(const char* message) {
    throw std::invalid_argument(message);
}
inline void shape(const Json& object, std::initializer_list<const char*> keys) {
    if (!object.is_object() || object.size() != keys.size()) invalid("annotation object fields");
    for (auto key : keys) if (!object.contains(key)) invalid("annotation missing field");
}
inline std::string text(const Json& value) {
    if (!value.is_string()) invalid("annotation text required");
    return value.get<std::string>();
}
template<class Integer> inline Integer decimal(const Json& value) {
    const auto s = text(value);
    Integer result{};
    const auto parsed = std::from_chars(s.data(), s.data() + s.size(), result);
    if (parsed.ec != std::errc{} || parsed.ptr != s.data() + s.size() ||
        std::to_string(result) != s) invalid("annotation canonical decimal required");
    return result;
}
inline std::optional<bool> optional_bool(const Json& value) {
    if (value.is_null()) return std::nullopt;
    if (!value.is_boolean()) invalid("annotation boolean required");
    return value.get<bool>();
}
template<class T> inline Json nullable(const std::optional<T>& value) {
    return value ? Json(*value) : Json(nullptr);
}
inline Json nullable_decimal(const std::optional<std::uint64_t>& value) {
    return value ? Json(std::to_string(*value)) : Json(nullptr);
}
inline Json source_json(const SourceFreshnessToken& source) {
    return {{"program_id", source.program_id},
            {"modification_number", std::to_string(static_cast<std::uint64_t>(source.modification_number))},
            {"program_path", source.program_path}, {"file_id", source.file_id},
            {"file_version", std::to_string(source.file_version)},
            {"file_last_modified_time", std::to_string(source.file_last_modified_time)},
            {"binding_id", source.binding_id}};
}
inline Json scope_json(const SourceScope& scope) {
    const auto& provider = scope.provider_context;
    return {{"version", "sql_source_scope.v1"}, {"expected_source", source_json(scope.expected_source)},
            {"provider_context", {{"program_id", provider.program_id}, {"revision", provider.revision},
                {"source_id", provider.source_id}, {"guard_token", nullable(provider.guard_token)}}}};
}
inline Json native_json(const NativeRequest& request) {
    return {{"expected_context", {{"binding_id", request.expected_context.binding_id},
                {"modification_number", nullable_decimal(request.expected_context.modification_number)}}},
            {"target", {{"address_space_name", request.target.address_space_name},
                {"entry_address", nullable_decimal(request.target.entry_address)}}},
            {"expected_symbol_id", nullable_decimal(request.expected_symbol_id)},
            {"profile_id", request.profile_id}, {"desired_no_return", nullable(request.desired_no_return)},
            {"expected_no_return", nullable(request.expected_no_return)}};
}
inline bool nonblank(const std::string& value, std::size_t limit) {
    // Match the C++ SDK's admission predicate, without changing exact identity
    // bytes. This is not native profile admission; the engine can reject more.
    return !value.empty() && value.size() <= limit &&
        value.find_first_not_of(" \t\r\n") != std::string::npos;
}
inline void text_budget(std::initializer_list<std::string_view> fields, std::size_t limit) {
    std::size_t used = 0;
    for (const auto field : fields) {
        if (field.size() > limit - used) invalid("annotation request text byte limit");
        used += field.size();
    }
}
// This validates representation and original guards only. It neither obtains
// native authority nor makes a freshness precheck atomic with a later mutation.
inline void validate(const Request& request) {
    if (request.correlation_id.empty() || request.correlation_id.size() > 128 ||
        !std::all_of(request.correlation_id.begin(), request.correlation_id.end(), [](unsigned char c) {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == ':';
        })) invalid("annotation correlation identifier");
    const auto& native = request.native_request;
    if (!nonblank(native.expected_context.binding_id, 1024) ||
        !native.expected_context.modification_number.has_value() ||
        !nonblank(native.target.address_space_name, 256) || !native.target.entry_address.has_value() ||
        native.profile_id != kProfile || !native.desired_no_return.has_value())
        invalid("annotation native identity or profile");
    const auto& source = request.source_scope.expected_source;
    if (source.binding_id != native.expected_context.binding_id ||
        static_cast<std::uint64_t>(source.modification_number) != *native.expected_context.modification_number)
        invalid("annotation source and native context disagree");
    const auto& provider = request.source_scope.provider_context;
    // Direct embedding callers need the gross byte check before JSON copies or
    // UTF-8/CBOR allocation. Input objects themselves remain caller-owned.
    text_budget({source.program_id, source.program_path, source.file_id, source.binding_id,
        provider.program_id, provider.revision, provider.source_id,
        provider.guard_token ? std::string_view(*provider.guard_token) : std::string_view{}}, 4096);
    text_budget({native.expected_context.binding_id, native.target.address_space_name, native.profile_id}, 2048);
    const auto scope = scope_json(request.source_scope);
    const auto input = native_json(native);
    // Strict UTF-8 validation also applies to direct typed embedding callers.
    // These allocations occur entirely before any callback/SDK dispatch.
    (void)scope.dump();
    (void)input.dump();
    if (Json::to_cbor(scope).size() > 4096 || Json::to_cbor(input).size() > 2048)
        invalid("annotation retained request byte limit");
}
inline Json parse_json(const std::string& wire) {
    if (wire.size() > 65536) invalid("annotation JSON byte limit");
    // Some JSON lexers treat a raw NUL as end-of-input. It is never legal JSON
    // whitespace; escaped \u0000 inside an opaque string remains distinct.
    if (wire.find('\0') != std::string::npos) invalid("annotation raw NUL in JSON");
    std::vector<std::set<std::string>> keys;
    std::size_t nodes = 0;
    try {
        return Json::parse(wire, [&](int depth, Json::parse_event_t event, Json& value) {
            if (depth > 16 || ((event == Json::parse_event_t::object_start ||
                 event == Json::parse_event_t::array_start || event == Json::parse_event_t::key ||
                 event == Json::parse_event_t::value) &&
                ++nodes > 4096)) invalid("annotation JSON structure limit");
            if (event == Json::parse_event_t::object_start) keys.emplace_back();
            if (event == Json::parse_event_t::key && !keys.back().insert(value.get<std::string>()).second)
                invalid("annotation duplicate JSON key");
            if (event == Json::parse_event_t::object_end) keys.pop_back();
            return true;
        });
    } catch (const Json::exception&) {
        invalid("annotation invalid JSON");
    }
}
inline SourceScope parse_scope(const Json& scope) {
    SourceScope parsed;
    shape(scope, {"version", "expected_source", "provider_context"});
    if (scope.at("version") != "sql_source_scope.v1") invalid("annotation source scope version");
    const auto& source = scope.at("expected_source");
    shape(source, {"program_id", "modification_number", "program_path", "file_id",
                  "file_version", "file_last_modified_time", "binding_id"});
    auto& token = parsed.expected_source;
    token.program_id = text(source.at("program_id"));
    token.modification_number = std::bit_cast<std::int64_t>(decimal<std::uint64_t>(source.at("modification_number")));
    token.program_path = text(source.at("program_path"));
    token.file_id = text(source.at("file_id"));
    token.file_version = decimal<std::int64_t>(source.at("file_version"));
    token.file_last_modified_time = decimal<std::int64_t>(source.at("file_last_modified_time"));
    token.binding_id = text(source.at("binding_id"));
    const auto& provider = scope.at("provider_context");
    shape(provider, {"program_id", "revision", "source_id", "guard_token"});
    auto& original = parsed.provider_context;
    original.program_id = text(provider.at("program_id"));
    original.revision = text(provider.at("revision"));
    original.source_id = text(provider.at("source_id"));
    if (!provider.at("guard_token").is_null()) original.guard_token = text(provider.at("guard_token"));
    return parsed;
}
inline Request parse_request(const std::string& wire) {
    const auto j = parse_json(wire);
    shape(j, {"version", "op", "correlation_id", "source_scope", "native_request"});
    if (j.at("version") != "function_annotation_request.v1" || j.at("op") != "set_no_return")
        invalid("annotation request version or operation");
    Request request;
    request.correlation_id = text(j.at("correlation_id"));
    request.source_scope = parse_scope(j.at("source_scope"));
    const auto& native = j.at("native_request");
    shape(native, {"expected_context", "target", "expected_symbol_id", "profile_id",
                   "desired_no_return", "expected_no_return"});
    auto& input = request.native_request;
    const auto& context = native.at("expected_context");
    shape(context, {"binding_id", "modification_number"});
    input.expected_context = {text(context.at("binding_id")), decimal<std::uint64_t>(context.at("modification_number"))};
    const auto& target = native.at("target");
    shape(target, {"address_space_name", "entry_address"});
    input.target = {text(target.at("address_space_name")), decimal<std::uint64_t>(target.at("entry_address"))};
    if (!native.at("expected_symbol_id").is_null()) input.expected_symbol_id = decimal<std::uint64_t>(native.at("expected_symbol_id"));
    input.profile_id = text(native.at("profile_id"));
    input.desired_no_return = optional_bool(native.at("desired_no_return"));
    input.expected_no_return = optional_bool(native.at("expected_no_return"));
    validate(request);
    return request;
}
} // namespace ghidrasql::function_annotation::detail
