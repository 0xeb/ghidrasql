// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace xsql {
class Database;
namespace runtime {
class RuntimeSettingsCore;
}
}  // namespace xsql

namespace ghidrasql {

class Source;

namespace deep_link {

struct ParsedUri {
    bool valid = false;
    std::string uri;
    std::string resource;
    std::optional<std::uint64_t> addr;
    std::optional<std::uint64_t> rva;
    std::string name;
    std::string view;
    std::string program_path;
    std::string project_path;
    std::string project_name;
    std::string sha256;
    std::string diagnostic;
};

struct BuildLinkRequest {
    std::string resource;
    std::optional<std::uint64_t> addr;
    std::optional<std::uint64_t> rva;
    std::string name;
    std::string view;
    std::string addr_mode = "auto";  // auto | rva | addr | ea
    std::string program_path;
    std::string project_path;
    std::string project_name;
    std::string sha256;
    std::optional<std::uint64_t> image_base;
};

struct BuildLinkResult {
    bool valid = false;
    std::string uri;
    std::string resource;
    std::optional<std::uint64_t> addr;
    std::optional<std::uint64_t> rva;
    std::string name;
    std::string view;
    std::string program_path;
    std::string addr_mode;
    std::string diagnostic;
};

struct GuiInstanceInfo {
    std::int64_t pid = 0;
    std::string bind;
    int port = 0;
    std::string url;
    bool auth_required = false;
    std::string project_path;
    std::string project_name;
    std::string program_path;
    std::string program_name;
    std::string sha256;
    std::int64_t started_unix_ms = 0;
    bool self = false;
};

struct HandlerStatus {
    bool registered = false;
    bool points_to_ghidrasql = false;
    std::string scheme = "ghidrasql";
    std::string command;
    std::string previous_command;
    std::string location;
    std::string error;
};

struct OpenLinkOptions {
    std::optional<std::int64_t> pid;
    std::string url;
    std::string auth_token;
    std::string ghidra_install_dir;
    int timeout_seconds = 120;
    bool launch_if_needed = true;
    bool bring_to_front = true;
};

struct OpenLinkResult {
    bool ok = false;
    bool launched_gui = false;
    std::string target_url;
    std::string resolved_view;
    std::optional<std::uint64_t> resolved_addr;
    std::string diagnostic;
};

bool has_forbidden_control_chars(const std::string& text) noexcept;
std::string percent_encode(const std::string& text);
std::optional<std::string> percent_decode(const std::string& text);
std::string default_view_for_resource(const std::string& resource);
bool is_valid_resource(const std::string& resource) noexcept;
bool is_view_allowed_for_resource(const std::string& resource, const std::string& view) noexcept;

ParsedUri parse_uri(const std::string& uri);
BuildLinkResult build_uri(const BuildLinkRequest& req);

std::filesystem::path default_instances_dir();
std::vector<GuiInstanceInfo> discover_gui_instances(
    const std::string& self_url = "",
    bool probe_live = true,
    bool prune_stale = true);

HandlerStatus get_uri_handler_status();
HandlerStatus register_uri_handler(const std::filesystem::path& exe_path);
HandlerStatus unregister_uri_handler();

OpenLinkResult open_deep_link(const std::string& uri, const OpenLinkOptions& options = {});

// Register deep_links, deep_link_parse, ghidra_instances virtual tables and
// ghidra_open_link(uri) scalar function on db.
bool register_deep_link_surfaces(
    xsql::Database& db,
    std::shared_ptr<Source> source,
    std::shared_ptr<xsql::runtime::RuntimeSettingsCore> settings);

}  // namespace deep_link
}  // namespace ghidrasql
