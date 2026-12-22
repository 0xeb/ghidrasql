// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
//
// This file is licensed under the Human-Origin Source License v1.0.
// See LICENSE.

#include <ghidrasql/deep_link.hpp>
#include <ghidrasql/source.hpp>

#include <xsql/database.hpp>
#include <xsql/json.hpp>
#include <xsql/runtime_settings.hpp>
#include <xsql/vtable.hpp>

#ifdef GHIDRASQL_HAS_LIBGHIDRA
#include <libghidra/gui.hpp>
#include <libghidra/http.hpp>
#endif

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <string>
#include <unordered_set>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <signal.h>
#include <sys/types.h>
#include <unistd.h>
#endif

namespace ghidrasql::deep_link {
namespace {

namespace fs = std::filesystem;

std::string to_lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string getenv_str(const char* name) {
#ifdef _WIN32
    char* buf = nullptr;
    std::size_t len = 0;
    if (_dupenv_s(&buf, &len, name) != 0 || !buf) return {};
    std::string out(buf);
    std::free(buf);
    return out;
#else
    const char* v = std::getenv(name);
    return v ? std::string(v) : std::string{};
#endif
}

std::string format_hex_upper(std::uint64_t v) {
    std::ostringstream oss;
    oss << "0x" << std::uppercase << std::hex << v;
    return oss.str();
}

std::optional<std::uint64_t> parse_uint64(const std::string& text) {
    if (text.empty()) return std::nullopt;
    std::string s = text;
    int base = 10;
    std::size_t start = 0;
    if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        base = 16;
        start = 2;
    } else if (s.size() > 1 && s[0] == '0') {
        base = 8;
        start = 1;
    }
    if (start >= s.size()) return std::nullopt;
    std::uint64_t value = 0;
    const char* first = s.data() + start;
    const char* last = s.data() + s.size();
    auto res = std::from_chars(first, last, value, base);
    if (res.ec != std::errc() || res.ptr != last) return std::nullopt;
    return value;
}

bool contains_bidi_control(const std::string& s) noexcept {
    const auto* p = reinterpret_cast<const unsigned char*>(s.data());
    const std::size_t n = s.size();
    for (std::size_t i = 0; i < n; ++i) {
        // U+061C (Arabic Letter Mark): D8 9C
        if (i + 1 < n && p[i] == 0xD8 && p[i + 1] == 0x9C) return true;
        // U+200E, U+200F (LRM, RLM): E2 80 8E..8F
        if (i + 2 < n && p[i] == 0xE2 && p[i + 1] == 0x80 &&
            (p[i + 2] == 0x8E || p[i + 2] == 0x8F)) return true;
        // U+202A..U+202E (LRE/RLE/PDF/LRO/RLO): E2 80 AA..AE
        if (i + 2 < n && p[i] == 0xE2 && p[i + 1] == 0x80 &&
            (p[i + 2] >= 0xAA && p[i + 2] <= 0xAE)) return true;
        // U+2066..U+2069 (LRI/RLI/FSI/PDI): E2 81 A6..A9
        if (i + 2 < n && p[i] == 0xE2 && p[i + 1] == 0x81 &&
            (p[i + 2] >= 0xA6 && p[i + 2] <= 0xA9)) return true;
    }
    return false;
}

std::string normalize_url(const std::string& url) {
    std::string out = url;
    while (!out.empty() && out.back() == '/') out.pop_back();
    return out;
}

std::string format_host_url(const std::string& bind, int port) {
    std::string host = bind.empty() ? "127.0.0.1" : bind;
    if (host == "0.0.0.0" || host == "::") host = "127.0.0.1";
    if (host.find(':') != std::string::npos && host.front() != '[') {
        host = "[" + host + "]";
    }
    return "http://" + host + ":" + std::to_string(port);
}

bool is_pid_alive(std::int64_t pid) {
    if (pid <= 0) return false;
#ifdef _WIN32
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, static_cast<DWORD>(pid));
    if (!h) {
        return GetLastError() == ERROR_ACCESS_DENIED;
    }
    DWORD code = 0;
    const BOOL ok = GetExitCodeProcess(h, &code);
    CloseHandle(h);
    return ok && code == STILL_ACTIVE;
#else
    if (kill(static_cast<pid_t>(pid), 0) == 0) return true;
    return errno == EPERM;
#endif
}

std::string arg_text(sqlite3_value* v) {
    if (!v || sqlite3_value_type(v) == SQLITE_NULL) return {};
    const unsigned char* raw = sqlite3_value_text(v);
    if (!raw) return {};
    return std::string(reinterpret_cast<const char*>(raw),
                       static_cast<std::size_t>(sqlite3_value_bytes(v)));
}

void set_result_text(sqlite3_context* ctx, const std::string& s) {
    sqlite3_result_text64(ctx, s.data(), s.size(), SQLITE_TRANSIENT, SQLITE_UTF8);
}

void set_err(char** zErrMsg, const std::string& msg) {
    if (!zErrMsg) return;
    if (*zErrMsg) sqlite3_free(*zErrMsg);
    *zErrMsg = sqlite3_mprintf("%s", msg.c_str());
}

std::string target_kind_for_resource(const std::string& resource) {
    if (resource == "functions") return "function";
    if (resource == "types") return "type";
    if (resource == "names" || resource == "imports" || resource == "exports") return "symbol";
    if (resource == "strings") return "string";
    if (resource == "bookmarks") return "bookmark";
    return "address";
}

#ifdef _WIN32
std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return {};
    const int needed = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring out(static_cast<std::size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), needed);
    return out;
}

std::string wide_to_utf8(const std::wstring& w) {
    if (w.empty()) return {};
    const int needed = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<std::size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

std::optional<std::string> reg_read_string(HKEY root, const std::wstring& subkey, const wchar_t* value_name) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, subkey.c_str(), 0, KEY_READ, &key) != ERROR_SUCCESS) {
        return std::nullopt;
    }
    DWORD type = 0;
    DWORD bytes = 0;
    LSTATUS rc = RegQueryValueExW(key, value_name, nullptr, &type, nullptr, &bytes);
    if (rc != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ) || bytes == 0) {
        RegCloseKey(key);
        return std::nullopt;
    }
    std::wstring buf(bytes / sizeof(wchar_t), L'\0');
    rc = RegQueryValueExW(key, value_name, nullptr, &type,
                          reinterpret_cast<LPBYTE>(buf.data()), &bytes);
    RegCloseKey(key);
    if (rc != ERROR_SUCCESS) return std::nullopt;
    while (!buf.empty() && buf.back() == L'\0') buf.pop_back();
    return wide_to_utf8(buf);
}

bool reg_write_string(HKEY root, const std::wstring& subkey, const wchar_t* value_name, const std::string& val) {
    HKEY key = nullptr;
    if (RegCreateKeyExW(root, subkey.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE,
                        KEY_WRITE, nullptr, &key, nullptr) != ERROR_SUCCESS) {
        return false;
    }
    const std::wstring w = utf8_to_wide(val);
    const DWORD bytes = static_cast<DWORD>((w.size() + 1) * sizeof(wchar_t));
    const LSTATUS rc = RegSetValueExW(
        key, value_name, 0, REG_SZ, reinterpret_cast<const BYTE*>(w.c_str()), bytes);
    RegCloseKey(key);
    return rc == ERROR_SUCCESS;
}
#endif

}  // namespace

// ---------------------------------------------------------------------------
// URI grammar, hardening, parsing, building
// ---------------------------------------------------------------------------

bool has_forbidden_control_chars(const std::string& text) noexcept {
    for (unsigned char c : text) {
        if (c < 0x20 || c == 0x7F) return true;
    }
    return contains_bidi_control(text);
}

std::string percent_encode(const std::string& text) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(text.size() + 16);
    for (unsigned char c : text) {
        const bool unreserved =
            (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '.' || c == '_' || c == '~';
        if (unreserved) {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[(c >> 4) & 0x0F]);
            out.push_back(kHex[c & 0x0F]);
        }
    }
    return out;
}

std::optional<std::string> percent_decode(const std::string& text) {
    auto hex_val = [](char ch) -> int {
        if (ch >= '0' && ch <= '9') return ch - '0';
        if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
        if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
        return -1;
    };
    std::string out;
    out.reserve(text.size());
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (text[i] == '%') {
            if (i + 2 >= text.size()) return std::nullopt;
            const int hi = hex_val(text[i + 1]);
            const int lo = hex_val(text[i + 2]);
            if (hi < 0 || lo < 0) return std::nullopt;
            out.push_back(static_cast<char>((hi << 4) | lo));
            i += 2;
        } else {
            out.push_back(text[i]);
        }
    }
    return out;
}

bool is_valid_resource(const std::string& resource) noexcept {
    static const std::unordered_set<std::string> kResources{
        "functions", "addresses", "strings", "segments",
        "names", "imports", "exports", "types", "bookmarks"};
    return kResources.contains(resource);
}

std::string default_view_for_resource(const std::string& resource) {
    if (resource == "functions") return "decompiler";
    if (resource == "types") return "types";
    return "disasm";
}

bool is_view_allowed_for_resource(const std::string& resource, const std::string& view) noexcept {
    if (view.empty()) return true;
    if (resource == "functions") {
        return view == "decompiler" || view == "pseudocode" || view == "disasm" ||
               view == "listing" || view == "bytes" || view == "hexdump" ||
               view == "graph" || view == "functions";
    }
    if (resource == "types") {
        return view == "types";
    }
    if (resource == "addresses") {
        return view == "disasm" || view == "listing" || view == "bytes" ||
               view == "hexdump" || view == "decompiler" || view == "pseudocode";
    }
    if (resource == "strings") {
        return view == "disasm" || view == "listing" || view == "bytes" ||
               view == "hexdump" || view == "strings";
    }
    if (resource == "segments") {
        return view == "disasm" || view == "listing" || view == "bytes" ||
               view == "hexdump" || view == "segments";
    }
    if (resource == "names" || resource == "imports" || resource == "exports") {
        return view == "disasm" || view == "listing" || view == "bytes" ||
               view == "hexdump" || view == "symbols";
    }
    if (resource == "bookmarks") {
        return view == "disasm" || view == "listing" || view == "decompiler" ||
               view == "pseudocode" || view == "bytes" || view == "hexdump" ||
               view == "graph" || view == "bookmarks";
    }
    return false;
}

static std::string canonical_view(const std::string& view) {
    const std::string v = to_lower(view);
    if (v == "pseudocode") return "decompiler";
    if (v == "listing") return "disasm";
    if (v == "hexdump") return "bytes";
    return v;
}

ParsedUri parse_uri(const std::string& uri) {
    ParsedUri out;
    out.uri = uri;
    if (uri.empty()) {
        out.diagnostic = "empty URI";
        return out;
    }
    if (has_forbidden_control_chars(uri)) {
        out.diagnostic = "link contains control or direction-override characters";
        return out;
    }
    static constexpr const char* kPrefix = "ghidrasql://";
    const std::size_t prefix_len = std::strlen(kPrefix);
    if (uri.size() < prefix_len || to_lower(uri.substr(0, prefix_len)) != kPrefix) {
        out.diagnostic = "URI must start with ghidrasql://";
        return out;
    }
    const std::string rest = uri.substr(prefix_len);
    const std::size_t qpos = rest.find('?');
    const std::string path_part = qpos == std::string::npos ? rest : rest.substr(0, qpos);
    const std::string query_part = qpos == std::string::npos ? std::string{} : rest.substr(qpos + 1);

    // Expect open/<resource>
    const std::size_t slash = path_part.find('/');
    if (slash == std::string::npos) {
        out.diagnostic = "URI path must be ghidrasql://open/<resource>?...";
        return out;
    }
    const std::string verb = to_lower(path_part.substr(0, slash));
    if (verb != "open") {
        out.diagnostic = "unsupported ghidrasql URI verb: " + verb;
        return out;
    }
    out.resource = to_lower(path_part.substr(slash + 1));
    if (!is_valid_resource(out.resource)) {
        out.diagnostic = "unsupported resource: " + out.resource;
        return out;
    }

    // Parse query parameters.
    std::size_t pos = 0;
    while (pos < query_part.size()) {
        const std::size_t amp = query_part.find('&', pos);
        const std::string item =
            amp == std::string::npos ? query_part.substr(pos) : query_part.substr(pos, amp - pos);
        pos = amp == std::string::npos ? query_part.size() : amp + 1;
        if (item.empty()) continue;
        const std::size_t eq = item.find('=');
        if (eq == std::string::npos) {
            out.diagnostic = "malformed query parameter: " + item;
            return out;
        }
        const std::string key = to_lower(item.substr(0, eq));
        const auto dec = percent_decode(item.substr(eq + 1));
        if (!dec) {
            out.diagnostic = "invalid percent-encoding in parameter: " + key;
            return out;
        }
        if (has_forbidden_control_chars(*dec)) {
            out.diagnostic = "link contains control or direction-override characters";
            return out;
        }
        if (key == "addr" || key == "ea") {
            const auto parsed = parse_uint64(*dec);
            if (!parsed) {
                out.diagnostic = "invalid address value: " + *dec;
                return out;
            }
            out.addr = *parsed;
        } else if (key == "rva") {
            const auto parsed = parse_uint64(*dec);
            if (!parsed) {
                out.diagnostic = "invalid rva value: " + *dec;
                return out;
            }
            out.rva = *parsed;
        } else if (key == "name") {
            out.name = *dec;
        } else if (key == "view") {
            out.view = canonical_view(*dec);
        } else if (key == "program") {
            out.program_path = *dec;
        } else if (key == "project") {
            out.project_path = *dec;
        } else if (key == "project_name") {
            out.project_name = *dec;
        } else if (key == "sha256") {
            out.sha256 = to_lower(*dec);
        }
    }

    if (out.view.empty()) {
        out.view = default_view_for_resource(out.resource);
    }
    if (!is_view_allowed_for_resource(out.resource, out.view)) {
        out.diagnostic = "view '" + out.view + "' is not compatible with resource '" + out.resource + "'";
        return out;
    }

    if (out.resource == "types") {
        if (out.name.empty()) {
            out.diagnostic = "types link requires name=";
            return out;
        }
    } else {
        if (!out.addr && !out.rva && out.name.empty()) {
            out.diagnostic = out.resource + " link requires addr=, rva=, or name=";
            return out;
        }
    }

    out.valid = true;
    return out;
}

BuildLinkResult build_uri(const BuildLinkRequest& req) {
    BuildLinkResult out;
    out.resource = to_lower(req.resource);
    out.program_path = req.program_path;
    out.addr_mode = req.addr_mode.empty() ? "auto" : to_lower(req.addr_mode);
    out.name = req.name;

    if (!is_valid_resource(out.resource)) {
        out.diagnostic = "unsupported resource: " + out.resource;
        return out;
    }
    const std::string view = req.view.empty() ? default_view_for_resource(out.resource)
                                              : canonical_view(req.view);
    out.view = view;
    if (!is_view_allowed_for_resource(out.resource, view)) {
        out.diagnostic = "view '" + view + "' is not compatible with resource '" + out.resource + "'";
        return out;
    }
    if (out.addr_mode != "auto" && out.addr_mode != "rva" &&
        out.addr_mode != "addr" && out.addr_mode != "ea") {
        out.diagnostic = "addr_mode must be auto, rva, or addr";
        return out;
    }
    if (has_forbidden_control_chars(req.name) ||
        has_forbidden_control_chars(req.program_path) ||
        has_forbidden_control_chars(req.project_path) ||
        has_forbidden_control_chars(req.project_name)) {
        out.diagnostic = "link input contains control or direction-override characters";
        return out;
    }

    std::ostringstream qs;
    if (out.resource == "types") {
        if (req.name.empty()) {
            out.diagnostic = "types resource requires name";
            return out;
        }
        qs << "name=" << percent_encode(req.name);
    } else {
        std::optional<std::uint64_t> addr = req.addr;
        std::optional<std::uint64_t> rva = req.rva;
        if (!addr && rva && req.image_base) {
            addr = *req.image_base + *rva;
        }
        if (!rva && addr && req.image_base && *addr >= *req.image_base) {
            rva = *addr - *req.image_base;
        }
        out.addr = addr;
        out.rva = rva;

        if (!addr && !rva) {
            if (!req.name.empty()) {
                qs << "name=" << percent_encode(req.name);
            } else {
                out.diagnostic = out.resource + " resource requires addr or rva";
                return out;
            }
        } else {
            const bool use_rva =
                (out.addr_mode == "rva") ||
                (out.addr_mode == "auto" && rva.has_value());
            if (use_rva && rva.has_value()) {
                qs << "rva=" << format_hex_upper(*rva);
            } else if (addr.has_value()) {
                qs << "addr=" << format_hex_upper(*addr);
            } else {
                out.diagnostic = "cannot compute rva without image_base";
                return out;
            }
        }
    }

    qs << "&view=" << percent_encode(view);
    if (!req.program_path.empty()) {
        qs << "&program=" << percent_encode(req.program_path);
    }
    if (!req.project_path.empty()) {
        qs << "&project=" << percent_encode(req.project_path);
    }
    if (!req.project_name.empty()) {
        qs << "&project_name=" << percent_encode(req.project_name);
    }
    if (!req.sha256.empty()) {
        qs << "&sha256=" << percent_encode(to_lower(req.sha256));
    }

    out.uri = "ghidrasql://open/" + out.resource + "?" + qs.str();
    out.valid = true;
    return out;
}

// ---------------------------------------------------------------------------
// Live GUI instance discovery
// ---------------------------------------------------------------------------

fs::path default_instances_dir() {
    const std::string override_dir = getenv_str("LIBGHIDRA_INSTANCES_DIR");
    if (!override_dir.empty()) {
        return fs::u8path(override_dir);
    }
#ifdef _WIN32
    const std::string local_app_data = getenv_str("LOCALAPPDATA");
    if (!local_app_data.empty()) {
        return fs::u8path(local_app_data) / "libghidra" / "instances";
    }
    const std::string user_profile = getenv_str("USERPROFILE");
    if (!user_profile.empty()) {
        return fs::u8path(user_profile) / "AppData" / "Local" / "libghidra" / "instances";
    }
    return fs::temp_directory_path() / "libghidra" / "instances";
#else
    const std::string xdg_rt = getenv_str("XDG_RUNTIME_DIR");
    if (!xdg_rt.empty()) {
        return fs::u8path(xdg_rt) / "libghidra" / "instances";
    }
    const std::string xdg_cache = getenv_str("XDG_CACHE_HOME");
    if (!xdg_cache.empty()) {
        return fs::u8path(xdg_cache) / "libghidra" / "instances";
    }
    const std::string home = getenv_str("HOME");
    if (!home.empty()) {
        return fs::u8path(home) / ".cache" / "libghidra" / "instances";
    }
    return fs::temp_directory_path() / "libghidra" / "instances";
#endif
}

std::vector<GuiInstanceInfo> discover_gui_instances(
    const std::string& self_url,
    bool probe_live,
    bool prune_stale) {
    std::vector<GuiInstanceInfo> out;
    const fs::path dir = default_instances_dir();
    std::error_code ec;
    if (!fs::exists(dir, ec) || !fs::is_directory(dir, ec)) {
        return out;
    }
    const std::string norm_self = normalize_url(self_url);
    for (const auto& entry : fs::directory_iterator(dir, ec)) {
        if (ec) break;
        if (!entry.is_regular_file(ec)) continue;
        const std::string fname = entry.path().filename().string();
        if (fname.rfind("gui-", 0) != 0 || fname.size() < 9 ||
            fname.substr(fname.size() - 5) != ".json") {
            continue;
        }
        xsql::json j;
        {
            std::ifstream in(entry.path());
            if (!in) continue;
            try {
                in >> j;
            } catch (...) {
                continue;
            }
        }
        if (!j.is_object()) continue;
        GuiInstanceInfo info;
        info.pid = j.value("pid", static_cast<std::int64_t>(0));
        info.bind = j.value("bind", std::string("127.0.0.1"));
        info.port = j.value("port", 0);
        info.auth_required = j.value("auth_required", false);
        info.project_path = j.value("project_path", std::string{});
        info.project_name = j.value("project_name", std::string{});
        info.program_path = j.value("program_path", std::string{});
        info.program_name = j.value("program_name", std::string{});
        info.sha256 = to_lower(j.value("sha256", std::string{}));
        info.started_unix_ms = j.value("started_unix_ms", static_cast<std::int64_t>(0));
        if (info.pid <= 0 || info.port <= 0) continue;

        if (!is_pid_alive(info.pid)) {
            if (prune_stale) {
                std::error_code rm_ec;
                fs::remove(entry.path(), rm_ec);
            }
            continue;
        }
        info.url = format_host_url(info.bind, info.port);
        if (probe_live) {
#ifdef GHIDRASQL_HAS_LIBGHIDRA
            libghidra::client::HttpClientOptions opts{info.url, ""};
            opts.connect_timeout = std::chrono::milliseconds(500);
            opts.read_timeout = std::chrono::milliseconds(1500);
            auto client = libghidra::client::CreateHttpClient(opts);
            auto status = client->GetStatus();
            if (!status.ok()) {
                // Auth-protected hosts may return unauthenticated; keep them visible.
                if (status.status.code != "unauthenticated") {
                    continue;
                }
            }
#endif
        }
        info.self = !norm_self.empty() && normalize_url(info.url) == norm_self;
        out.push_back(std::move(info));
    }
    std::sort(out.begin(), out.end(), [](const GuiInstanceInfo& a, const GuiInstanceInfo& b) {
        if (a.pid != b.pid) return a.pid < b.pid;
        return a.port < b.port;
    });
    return out;
}

// ---------------------------------------------------------------------------
// OS URI handler registration (ghidrasql://)
// ---------------------------------------------------------------------------

HandlerStatus get_uri_handler_status() {
    HandlerStatus st;
#ifdef _WIN32
    st.location = "HKCU\\Software\\Classes\\ghidrasql";
    const auto cmd = reg_read_string(
        HKEY_CURRENT_USER, L"Software\\Classes\\ghidrasql\\shell\\open\\command", nullptr);
    const auto prev = reg_read_string(
        HKEY_CURRENT_USER, L"Software\\Classes\\ghidrasql", L"ghidrasql_previous_command");
    if (prev) st.previous_command = *prev;
    if (cmd && !cmd->empty()) {
        st.registered = true;
        st.command = *cmd;
        st.points_to_ghidrasql = to_lower(*cmd).find("ghidrasql") != std::string::npos;
    }
#elif defined(__APPLE__)
    const std::string home = getenv_str("HOME");
    const fs::path app = fs::u8path(home) / "Applications" / "GhidraSQLHandler.app";
    st.location = app.string();
    st.registered = fs::exists(app / "Contents" / "Info.plist");
    st.points_to_ghidrasql = st.registered;
#else
    const std::string home = getenv_str("HOME");
    const fs::path desktop = fs::u8path(home) / ".local" / "share" / "applications" / "ghidrasql-handler.desktop";
    st.location = desktop.string();
    if (fs::exists(desktop)) {
        st.registered = true;
        st.points_to_ghidrasql = true;
        std::ifstream in(desktop);
        std::string line;
        while (std::getline(in, line)) {
            if (line.rfind("Exec=", 0) == 0) {
                st.command = line.substr(5);
                break;
            }
        }
    }
#endif
    return st;
}

HandlerStatus register_uri_handler(const fs::path& exe_path) {
    HandlerStatus st;
    if (exe_path.empty()) {
        st.error = "executable path is empty";
        return st;
    }
    const std::string exe = fs::absolute(exe_path).string();
#ifdef _WIN32
    st.location = "HKCU\\Software\\Classes\\ghidrasql";
    const auto existing = reg_read_string(
        HKEY_CURRENT_USER, L"Software\\Classes\\ghidrasql\\shell\\open\\command", nullptr);
    const std::string cmd = "\"" + exe + "\" link open -- \"%1\"";
    if (existing && !existing->empty() &&
        to_lower(*existing).find("ghidrasql") == std::string::npos) {
        reg_write_string(HKEY_CURRENT_USER, L"Software\\Classes\\ghidrasql",
                         L"ghidrasql_previous_command", *existing);
        st.previous_command = *existing;
    }
    const bool ok =
        reg_write_string(HKEY_CURRENT_USER, L"Software\\Classes\\ghidrasql", nullptr,
                         "URL:GhidraSQL Deep Link") &&
        reg_write_string(HKEY_CURRENT_USER, L"Software\\Classes\\ghidrasql", L"URL Protocol", "") &&
        reg_write_string(HKEY_CURRENT_USER, L"Software\\Classes\\ghidrasql\\shell\\open\\command",
                         nullptr, cmd);
    if (!ok) {
        st.error = "failed to write HKCU\\Software\\Classes\\ghidrasql registry keys";
        return st;
    }
    st.registered = true;
    st.points_to_ghidrasql = true;
    st.command = cmd;
#elif defined(__APPLE__)
    const std::string home = getenv_str("HOME");
    const fs::path app = fs::u8path(home) / "Applications" / "GhidraSQLHandler.app";
    const fs::path contents = app / "Contents";
    const fs::path macos = contents / "MacOS";
    std::error_code ec;
    fs::create_directories(macos, ec);
    if (ec) {
        st.error = "failed to create app bundle: " + ec.message();
        return st;
    }
    {
        std::ofstream plist(contents / "Info.plist");
        plist << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
              << "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
                 "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
              << "<plist version=\"1.0\"><dict>\n"
              << "  <key>CFBundleIdentifier</key><string>io.github.0xeb.ghidrasql.handler</string>\n"
              << "  <key>CFBundleName</key><string>GhidraSQLHandler</string>\n"
              << "  <key>CFBundleExecutable</key><string>handler</string>\n"
              << "  <key>LSBackgroundOnly</key><true/>\n"
              << "  <key>CFBundleURLTypes</key><array><dict>\n"
              << "    <key>CFBundleURLName</key><string>GhidraSQL Deep Link</string>\n"
              << "    <key>CFBundleURLSchemes</key><array><string>ghidrasql</string></array>\n"
              << "  </dict></array>\n"
              << "</dict></plist>\n";
    }
    {
        std::ofstream runner(macos / "handler");
        runner << "#!/bin/sh\nexec \"" << exe << "\" link open -- \"$1\"\n";
    }
    fs::permissions(macos / "handler", fs::perms::owner_all, fs::perm_options::replace, ec);
    st.location = app.string();
    st.command = "\"" + exe + "\" link open -- \"$1\"";
    st.registered = true;
    st.points_to_ghidrasql = true;
#else
    const std::string home = getenv_str("HOME");
    const fs::path apps_dir = fs::u8path(home) / ".local" / "share" / "applications";
    std::error_code ec;
    fs::create_directories(apps_dir, ec);
    if (ec) {
        st.error = "failed to create applications directory: " + ec.message();
        return st;
    }
    const fs::path desktop = apps_dir / "ghidrasql-handler.desktop";
    const std::string cmd = "\"" + exe + "\" link open -- %u";
    {
        std::ofstream out(desktop);
        out << "[Desktop Entry]\n"
            << "Type=Application\n"
            << "Name=GhidraSQL Deep Link Handler\n"
            << "Exec=" << cmd << "\n"
            << "Terminal=false\n"
            << "NoDisplay=true\n"
            << "MimeType=x-scheme-handler/ghidrasql;\n";
    }
    (void)std::system("xdg-mime default ghidrasql-handler.desktop x-scheme-handler/ghidrasql >/dev/null 2>&1");
    st.location = desktop.string();
    st.command = cmd;
    st.registered = true;
    st.points_to_ghidrasql = true;
#endif
    return st;
}

HandlerStatus unregister_uri_handler() {
    HandlerStatus st;
#ifdef _WIN32
    st.location = "HKCU\\Software\\Classes\\ghidrasql";
    const auto prev = reg_read_string(
        HKEY_CURRENT_USER, L"Software\\Classes\\ghidrasql", L"ghidrasql_previous_command");
    if (prev && !prev->empty()) {
        reg_write_string(HKEY_CURRENT_USER, L"Software\\Classes\\ghidrasql\\shell\\open\\command",
                         nullptr, *prev);
        HKEY key = nullptr;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\ghidrasql", 0, KEY_WRITE, &key) == ERROR_SUCCESS) {
            RegDeleteValueW(key, L"ghidrasql_previous_command");
            RegCloseKey(key);
        }
        st.registered = true;
        st.points_to_ghidrasql = false;
        st.command = *prev;
    } else {
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Classes\\ghidrasql");
        st.registered = false;
        st.points_to_ghidrasql = false;
    }
#elif defined(__APPLE__)
    const std::string home = getenv_str("HOME");
    const fs::path app = fs::u8path(home) / "Applications" / "GhidraSQLHandler.app";
    std::error_code ec;
    fs::remove_all(app, ec);
    st.location = app.string();
    st.registered = false;
#else
    const std::string home = getenv_str("HOME");
    const fs::path desktop = fs::u8path(home) / ".local" / "share" / "applications" / "ghidrasql-handler.desktop";
    std::error_code ec;
    fs::remove(desktop, ec);
    st.location = desktop.string();
    st.registered = false;
#endif
    return st;
}

// ---------------------------------------------------------------------------
// Out-of-process deep-link steering (ghidrasql link open)
// ---------------------------------------------------------------------------

static bool paths_match(const std::string& a, const std::string& b) {
    if (a.empty() || b.empty()) return false;
    std::error_code ec;
    const auto pa = fs::weakly_canonical(fs::u8path(a), ec);
    const auto pb = fs::weakly_canonical(fs::u8path(b), ec);
    if (!ec) return pa == pb;
    return a == b;
}

OpenLinkResult open_deep_link(const std::string& uri, const OpenLinkOptions& options) {
    OpenLinkResult out;
    const ParsedUri parsed = parse_uri(uri);
    if (!parsed.valid) {
        out.diagnostic = "invalid ghidrasql URI: " + parsed.diagnostic;
        return out;
    }
#ifndef GHIDRASQL_HAS_LIBGHIDRA
    (void)options;
    out.diagnostic = "deep-link navigation requires libghidra support";
    return out;
#else
    std::string target_url = options.url;
    if (target_url.empty()) {
        const auto instances = discover_gui_instances("", true, true);
        std::vector<GuiInstanceInfo> matched;
        if (options.pid) {
            for (const auto& inst : instances) {
                if (inst.pid == *options.pid) matched.push_back(inst);
            }
            if (matched.empty()) {
                out.diagnostic = "no live Ghidra GUI LibGhidraHost found for PID " +
                                 std::to_string(*options.pid);
                return out;
            }
        } else {
            for (const auto& inst : instances) {
                bool ok = true;
                if (!parsed.sha256.empty() && !inst.sha256.empty() &&
                    parsed.sha256 != inst.sha256) {
                    ok = false;
                }
                if (ok && !parsed.project_path.empty() && !inst.project_path.empty() &&
                    !paths_match(parsed.project_path, inst.project_path)) {
                    ok = false;
                }
                if (ok && !parsed.project_name.empty() && !inst.project_name.empty() &&
                    parsed.project_name != inst.project_name) {
                    ok = false;
                }
                if (ok && !parsed.program_path.empty() && !inst.program_path.empty() &&
                    parsed.program_path != inst.program_path) {
                    ok = false;
                }
                if (ok) matched.push_back(inst);
            }
        }

        if (matched.size() > 1) {
            std::ostringstream msg;
            msg << "multiple running Ghidra GUI instances match (" << matched.size()
                << "); pass --pid to select one:";
            for (const auto& inst : matched) {
                msg << " pid=" << inst.pid << "(" << inst.url << ")";
            }
            out.diagnostic = msg.str();
            return out;
        }
        if (matched.size() == 1) {
            target_url = matched[0].url;
        } else if (options.launch_if_needed && !parsed.project_path.empty() &&
                   !parsed.project_name.empty() && !parsed.program_path.empty()) {
            const std::string ghidra_dir = options.ghidra_install_dir.empty()
                                               ? getenv_str("GHIDRA_INSTALL_DIR")
                                               : options.ghidra_install_dir;
            if (ghidra_dir.empty()) {
                out.diagnostic = "no running Ghidra GUI matches and GHIDRA_INSTALL_DIR is not set";
                return out;
            }
            const fs::path gpr = fs::u8path(parsed.project_path) / (parsed.project_name + ".gpr");
            if (!fs::exists(gpr)) {
                out.diagnostic = "refusing to launch: Ghidra project file does not exist: " + gpr.string();
                return out;
            }
            libghidra::client::GuiProjectOptions gui_opts;
            gui_opts.ghidra_dir = ghidra_dir;
            gui_opts.project_dir = parsed.project_path;
            gui_opts.project_name = parsed.project_name;
            gui_opts.program_path = parsed.program_path;
            gui_opts.startup_timeout = std::chrono::seconds(
                std::clamp(options.timeout_seconds, 10, 3600));
            try {
                auto launched = libghidra::client::LaunchGuiProject(gui_opts);
                target_url = launched.base_url();
                out.launched_gui = true;
            } catch (const std::exception& e) {
                out.diagnostic = std::string("failed to launch Ghidra GUI: ") + e.what();
                return out;
            }
        } else {
            out.diagnostic = "no running Ghidra GUI instance matches this link";
            return out;
        }
    }

    libghidra::client::HttpClientOptions http_opts{target_url, options.auth_token};
    auto client = libghidra::client::CreateHttpClient(http_opts);

    libghidra::client::NavigateUiRequest nav;
    nav.target_kind = target_kind_for_resource(parsed.resource);
    nav.name = parsed.name;
    nav.view = parsed.view;
    nav.bring_to_front = options.bring_to_front;
    if (parsed.addr) {
        nav.has_addr = true;
        nav.addr = *parsed.addr;
    } else if (parsed.rva) {
        auto ui_ctx = client->GetUiContext();
        if (ui_ctx.ok() && ui_ctx.value->program && ui_ctx.value->program->has_image_base) {
            nav.has_addr = true;
            nav.addr = ui_ctx.value->program->image_base + *parsed.rva;
        } else {
            auto prog = client->OpenProgram({});
            if (!prog.ok()) {
                out.diagnostic = "cannot resolve RVA without image_base: " + prog.status.message;
                return out;
            }
            nav.has_addr = true;
            nav.addr = prog.value->image_base + *parsed.rva;
        }
    }

    auto res = client->NavigateUi(nav);
    out.target_url = target_url;
    if (!res.ok()) {
        out.diagnostic = "NavigateUi failed [" + res.status.code + "]: " + res.status.message;
        return out;
    }
    out.ok = res.value->navigated;
    out.resolved_view = res.value->resolved_view;
    if (res.value->has_addr) out.resolved_addr = res.value->resolved_addr;
    out.diagnostic = res.value->diagnostic;
    return out;
#endif
}

// ---------------------------------------------------------------------------
// SQL virtual tables: deep_links, deep_link_parse, ghidra_instances
// ---------------------------------------------------------------------------

namespace {

struct DeepLinkTableCtx {
    std::shared_ptr<Source> source;
};

struct DeepLinksVtab {
    sqlite3_vtab base{};
    DeepLinkTableCtx* ctx = nullptr;
    sqlite3* db = nullptr;
    std::string schema;
    std::string name;
};

struct DeepLinksCursor {
    sqlite3_vtab_cursor base{};
    bool done = false;
    BuildLinkResult row;
};

// Constraint bitmask for deep_links columns:
// 0=uri, 1=resource, 2=addr, 3=rva, 4=name, 5=view, 6=program_path, 7=addr_mode, 8=valid, 9=diagnostic
enum {
    DL_RES  = 1 << 0,
    DL_ADDR = 1 << 1,
    DL_RVA  = 1 << 2,
    DL_NAME = 1 << 3,
    DL_VIEW = 1 << 4,
    DL_PROG = 1 << 5,
    DL_MODE = 1 << 6,
};

int deep_links_connect(sqlite3* db, void* pAux, int, const char* const* argv,
                       sqlite3_vtab** ppVtab, char** pzErr) {
    constexpr const char* kSchema =
        "CREATE TABLE x("
        "uri TEXT,"
        "resource TEXT,"
        "addr INTEGER,"
        "rva INTEGER,"
        "name TEXT,"
        "view TEXT,"
        "program_path TEXT,"
        "addr_mode TEXT,"
        "valid INTEGER,"
        "diagnostic TEXT)";
    int rc = sqlite3_declare_vtab(db, kSchema);
    if (rc != SQLITE_OK) return rc;
    try {
        auto vtab = std::make_unique<DeepLinksVtab>();
        vtab->ctx = static_cast<DeepLinkTableCtx*>(pAux);
        vtab->db = db;
        vtab->schema = argv[1] ? argv[1] : "main";
        vtab->name = argv[2] ? argv[2] : "deep_links";
        xsql::detail::write_surface_connected(db, argv[0], vtab->schema.c_str(), vtab->name.c_str());
        *ppVtab = &vtab.release()->base;
        return SQLITE_OK;
    } catch (const std::exception& e) {
        set_err(pzErr, e.what());
        return SQLITE_ERROR;
    }
}

int deep_links_disconnect(sqlite3_vtab* pVtab) {
    delete reinterpret_cast<DeepLinksVtab*>(pVtab);
    return SQLITE_OK;
}

int deep_links_destroy(sqlite3_vtab* pVtab) {
    auto* v = reinterpret_cast<DeepLinksVtab*>(pVtab);
    xsql::detail::write_surface_destroyed(v->db, v->schema.c_str(), v->name.c_str());
    delete v;
    return SQLITE_OK;
}

int deep_links_best_index(sqlite3_vtab*, sqlite3_index_info* info) {
    int mask = 0;
    int arg_idx = 1;
    // Order slots deterministically by bit order so xFilter knows which arg is which.
    int slot_for_col[8] = {-1, -1, -1, -1, -1, -1, -1, -1};
    for (int i = 0; i < info->nConstraint; ++i) {
        const auto& c = info->aConstraint[i];
        if (!c.usable || c.op != SQLITE_INDEX_CONSTRAINT_EQ) continue;
        if (c.iColumn >= 1 && c.iColumn <= 7 && slot_for_col[c.iColumn] < 0) {
            slot_for_col[c.iColumn] = i;
        }
    }
    const int bits[8] = {0, DL_RES, DL_ADDR, DL_RVA, DL_NAME, DL_VIEW, DL_PROG, DL_MODE};
    for (int col = 1; col <= 7; ++col) {
        if (slot_for_col[col] >= 0) {
            mask |= bits[col];
            info->aConstraintUsage[slot_for_col[col]].argvIndex = arg_idx++;
            info->aConstraintUsage[slot_for_col[col]].omit = 0;
        }
    }
    const bool has_required =
        (mask & DL_RES) != 0 && (mask & (DL_ADDR | DL_RVA | DL_NAME)) != 0;
    info->idxNum = mask;
    info->estimatedCost = has_required ? 1.0 : 1e18;
    info->estimatedRows = 1;
    return SQLITE_OK;
}

int deep_links_open(sqlite3_vtab*, sqlite3_vtab_cursor** ppCursor) {
    auto cur = std::make_unique<DeepLinksCursor>();
    *ppCursor = &cur.release()->base;
    return SQLITE_OK;
}

int deep_links_close(sqlite3_vtab_cursor* pCur) {
    delete reinterpret_cast<DeepLinksCursor*>(pCur);
    return SQLITE_OK;
}

int deep_links_filter(sqlite3_vtab_cursor* pCur, int idxNum, const char*, int argc, sqlite3_value** argv) {
    auto* cur = reinterpret_cast<DeepLinksCursor*>(pCur);
    auto* v = reinterpret_cast<DeepLinksVtab*>(pCur->pVtab);
    cur->done = false;
    cur->row = {};

    if ((idxNum & DL_RES) == 0 || ((idxNum & (DL_ADDR | DL_RVA | DL_NAME)) == 0)) {
        set_err(&v->base.zErrMsg,
                "deep_links requires WHERE resource = ... AND (addr = ... OR rva = ... OR name = ...)");
        return SQLITE_ERROR;
    }

    BuildLinkRequest req;
    int pos = 0;
    auto take_text = [&]() -> std::string {
        return pos < argc ? arg_text(argv[pos++]) : std::string{};
    };
    auto take_u64 = [&]() -> std::optional<std::uint64_t> {
        if (pos >= argc) return std::nullopt;
        sqlite3_value* val = argv[pos++];
        if (!val || sqlite3_value_type(val) == SQLITE_NULL) return std::nullopt;
        if (sqlite3_value_type(val) == SQLITE_INTEGER) {
            return static_cast<std::uint64_t>(sqlite3_value_int64(val));
        }
        return parse_uint64(arg_text(val));
    };

    if (idxNum & DL_RES)  req.resource = take_text();
    if (idxNum & DL_ADDR) req.addr = take_u64();
    if (idxNum & DL_RVA)  req.rva = take_u64();
    if (idxNum & DL_NAME) req.name = take_text();
    if (idxNum & DL_VIEW) req.view = take_text();
    if (idxNum & DL_PROG) req.program_path = take_text();
    if (idxNum & DL_MODE) req.addr_mode = take_text();

    // Enrich with active program metadata (image_base, program_path, project, sha256).
    if (v->ctx && v->ctx->source) {
        model::ProgramInfoRow pinfo;
        if (v->ctx->source->read_program_info(pinfo)) {
            if (req.program_path.empty()) req.program_path = pinfo.program_path;
            if (req.sha256.empty()) req.sha256 = pinfo.sha256;
            req.image_base = static_cast<std::uint64_t>(pinfo.image_base);
        }
        model::UiContextSnapshot ui;
        if (v->ctx->source->read_ui_context(ui) && ui.program) {
            if (req.project_path.empty()) req.project_path = ui.program->project_path;
            if (req.project_name.empty()) req.project_name = ui.program->project_name;
            if (req.program_path.empty()) req.program_path = ui.program->program_path;
            if (req.sha256.empty()) req.sha256 = ui.program->sha256;
            if (!req.image_base && ui.program->has_image_base) req.image_base = ui.program->image_base;
        }
    }

    cur->row = build_uri(req);

    // Live target validation when valid so far and source is available.
    if (cur->row.valid && v->ctx && v->ctx->source) {
        if (cur->row.resource == "functions" && cur->row.addr) {
            model::FunctionRow fn;
            if (!v->ctx->source->read_function_at(static_cast<std::int64_t>(*cur->row.addr), fn)) {
                // Also accept any address contained in a function.
                std::vector<model::FunctionRow> all;
                bool found = false;
                if (v->ctx->source->read_functions(all)) {
                    found = containing_func_addr(all, static_cast<std::int64_t>(*cur->row.addr)) != 0;
                }
                if (!found) {
                    cur->row.valid = false;
                    cur->row.uri.clear();
                    cur->row.diagnostic = "no function at address " + format_hex_upper(*cur->row.addr);
                }
            }
        } else if (cur->row.resource == "types" && !cur->row.name.empty()) {
            std::vector<model::TypeRow> types;
            if (v->ctx->source->read_types(types)) {
                bool found = false;
                for (const auto& t : types) {
                    if (t.name == cur->row.name || t.type_id == cur->row.name) {
                        found = true;
                        break;
                    }
                }
                if (!found) {
                    cur->row.valid = false;
                    cur->row.uri.clear();
                    cur->row.diagnostic = "type not found: " + cur->row.name;
                }
            }
        }
    }

    return SQLITE_OK;
}

int deep_links_next(sqlite3_vtab_cursor* pCur) {
    reinterpret_cast<DeepLinksCursor*>(pCur)->done = true;
    return SQLITE_OK;
}

int deep_links_eof(sqlite3_vtab_cursor* pCur) {
    return reinterpret_cast<DeepLinksCursor*>(pCur)->done ? 1 : 0;
}

int deep_links_column(sqlite3_vtab_cursor* pCur, sqlite3_context* ctx, int col) {
    const auto& r = reinterpret_cast<DeepLinksCursor*>(pCur)->row;
    switch (col) {
        case 0:
            if (r.valid) set_result_text(ctx, r.uri);
            else sqlite3_result_null(ctx);
            break;
        case 1: set_result_text(ctx, r.resource); break;
        case 2:
            if (r.addr) sqlite3_result_int64(ctx, static_cast<std::int64_t>(*r.addr));
            else sqlite3_result_null(ctx);
            break;
        case 3:
            if (r.rva) sqlite3_result_int64(ctx, static_cast<std::int64_t>(*r.rva));
            else sqlite3_result_null(ctx);
            break;
        case 4:
            if (!r.name.empty()) set_result_text(ctx, r.name);
            else sqlite3_result_null(ctx);
            break;
        case 5: set_result_text(ctx, r.view); break;
        case 6: set_result_text(ctx, r.program_path); break;
        case 7: set_result_text(ctx, r.addr_mode); break;
        case 8: sqlite3_result_int(ctx, r.valid ? 1 : 0); break;
        case 9: set_result_text(ctx, r.diagnostic); break;
        default: sqlite3_result_null(ctx); break;
    }
    return SQLITE_OK;
}

int deep_links_rowid(sqlite3_vtab_cursor*, sqlite3_int64* pRowid) {
    *pRowid = 1;
    return SQLITE_OK;
}

sqlite3_module kDeepLinksModule = {
    0,
    deep_links_connect,
    deep_links_connect,
    deep_links_best_index,
    deep_links_disconnect,
    deep_links_destroy,
    deep_links_open,
    deep_links_close,
    deep_links_filter,
    deep_links_next,
    deep_links_eof,
    deep_links_column,
    deep_links_rowid,
    nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr
};

// -- deep_link_parse virtual table -------------------------------------------

struct ParseVtab {
    sqlite3_vtab base{};
    sqlite3* db = nullptr;
    std::string schema;
    std::string name;
};

struct ParseCursor {
    sqlite3_vtab_cursor base{};
    bool done = false;
    ParsedUri row;
};

int parse_connect(sqlite3* db, void*, int, const char* const* argv,
                  sqlite3_vtab** ppVtab, char** pzErr) {
    constexpr const char* kSchema =
        "CREATE TABLE x("
        "uri TEXT,"
        "valid INTEGER,"
        "resource TEXT,"
        "addr INTEGER,"
        "rva INTEGER,"
        "name TEXT,"
        "view TEXT,"
        "program_path TEXT,"
        "project_path TEXT,"
        "project_name TEXT,"
        "sha256 TEXT,"
        "diagnostic TEXT)";
    int rc = sqlite3_declare_vtab(db, kSchema);
    if (rc != SQLITE_OK) return rc;
    try {
        auto vtab = std::make_unique<ParseVtab>();
        vtab->db = db;
        vtab->schema = argv[1] ? argv[1] : "main";
        vtab->name = argv[2] ? argv[2] : "deep_link_parse";
        xsql::detail::write_surface_connected(db, argv[0], vtab->schema.c_str(), vtab->name.c_str());
        *ppVtab = &vtab.release()->base;
        return SQLITE_OK;
    } catch (const std::exception& e) {
        set_err(pzErr, e.what());
        return SQLITE_ERROR;
    }
}

int parse_disconnect(sqlite3_vtab* pVtab) {
    delete reinterpret_cast<ParseVtab*>(pVtab);
    return SQLITE_OK;
}

int parse_destroy(sqlite3_vtab* pVtab) {
    auto* v = reinterpret_cast<ParseVtab*>(pVtab);
    xsql::detail::write_surface_destroyed(v->db, v->schema.c_str(), v->name.c_str());
    delete v;
    return SQLITE_OK;
}

int parse_best_index(sqlite3_vtab*, sqlite3_index_info* info) {
    for (int i = 0; i < info->nConstraint; ++i) {
        const auto& c = info->aConstraint[i];
        if (c.usable && c.op == SQLITE_INDEX_CONSTRAINT_EQ && c.iColumn == 0) {
            info->idxNum = 1;
            info->aConstraintUsage[i].argvIndex = 1;
            info->aConstraintUsage[i].omit = 0;
            info->estimatedCost = 1.0;
            info->estimatedRows = 1;
            return SQLITE_OK;
        }
    }
    info->idxNum = 0;
    info->estimatedCost = 1e18;
    info->estimatedRows = 1;
    return SQLITE_OK;
}

int parse_open(sqlite3_vtab*, sqlite3_vtab_cursor** ppCursor) {
    auto cur = std::make_unique<ParseCursor>();
    *ppCursor = &cur.release()->base;
    return SQLITE_OK;
}

int parse_close(sqlite3_vtab_cursor* pCur) {
    delete reinterpret_cast<ParseCursor*>(pCur);
    return SQLITE_OK;
}

int parse_filter(sqlite3_vtab_cursor* pCur, int idxNum, const char*, int argc, sqlite3_value** argv) {
    auto* cur = reinterpret_cast<ParseCursor*>(pCur);
    auto* v = reinterpret_cast<ParseVtab*>(pCur->pVtab);
    if (idxNum != 1 || argc < 1) {
        set_err(&v->base.zErrMsg, "deep_link_parse requires WHERE uri = '...'");
        return SQLITE_ERROR;
    }
    cur->done = false;
    cur->row = parse_uri(arg_text(argv[0]));
    return SQLITE_OK;
}

int parse_next(sqlite3_vtab_cursor* pCur) {
    reinterpret_cast<ParseCursor*>(pCur)->done = true;
    return SQLITE_OK;
}

int parse_eof(sqlite3_vtab_cursor* pCur) {
    return reinterpret_cast<ParseCursor*>(pCur)->done ? 1 : 0;
}

int parse_column(sqlite3_vtab_cursor* pCur, sqlite3_context* ctx, int col) {
    const auto& r = reinterpret_cast<ParseCursor*>(pCur)->row;
    switch (col) {
        case 0: set_result_text(ctx, r.uri); break;
        case 1: sqlite3_result_int(ctx, r.valid ? 1 : 0); break;
        case 2: set_result_text(ctx, r.resource); break;
        case 3:
            if (r.addr) sqlite3_result_int64(ctx, static_cast<std::int64_t>(*r.addr));
            else sqlite3_result_null(ctx);
            break;
        case 4:
            if (r.rva) sqlite3_result_int64(ctx, static_cast<std::int64_t>(*r.rva));
            else sqlite3_result_null(ctx);
            break;
        case 5: set_result_text(ctx, r.name); break;
        case 6: set_result_text(ctx, r.view); break;
        case 7: set_result_text(ctx, r.program_path); break;
        case 8: set_result_text(ctx, r.project_path); break;
        case 9: set_result_text(ctx, r.project_name); break;
        case 10: set_result_text(ctx, r.sha256); break;
        case 11: set_result_text(ctx, r.diagnostic); break;
        default: sqlite3_result_null(ctx); break;
    }
    return SQLITE_OK;
}

int parse_rowid(sqlite3_vtab_cursor*, sqlite3_int64* pRowid) {
    *pRowid = 1;
    return SQLITE_OK;
}

sqlite3_module kParseModule = {
    0,
    parse_connect,
    parse_connect,
    parse_best_index,
    parse_disconnect,
    parse_destroy,
    parse_open,
    parse_close,
    parse_filter,
    parse_next,
    parse_eof,
    parse_column,
    parse_rowid,
    nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr
};

// -- ghidra_instances virtual table ------------------------------------------

struct InstancesVtab {
    sqlite3_vtab base{};
    DeepLinkTableCtx* ctx = nullptr;
    sqlite3* db = nullptr;
    std::string schema;
    std::string name;
};

struct InstancesCursor {
    sqlite3_vtab_cursor base{};
    std::vector<GuiInstanceInfo> rows;
    std::size_t idx = 0;
};

int inst_connect(sqlite3* db, void* pAux, int, const char* const* argv,
                 sqlite3_vtab** ppVtab, char** pzErr) {
    constexpr const char* kSchema =
        "CREATE TABLE x("
        "pid INTEGER,"
        "url TEXT,"
        "bind TEXT,"
        "port INTEGER,"
        "auth_required INTEGER,"
        "project_path TEXT,"
        "project_name TEXT,"
        "program_path TEXT,"
        "program_name TEXT,"
        "sha256 TEXT,"
        "self INTEGER)";
    int rc = sqlite3_declare_vtab(db, kSchema);
    if (rc != SQLITE_OK) return rc;
    try {
        auto vtab = std::make_unique<InstancesVtab>();
        vtab->ctx = static_cast<DeepLinkTableCtx*>(pAux);
        vtab->db = db;
        vtab->schema = argv[1] ? argv[1] : "main";
        vtab->name = argv[2] ? argv[2] : "ghidra_instances";
        xsql::detail::write_surface_connected(db, argv[0], vtab->schema.c_str(), vtab->name.c_str());
        *ppVtab = &vtab.release()->base;
        return SQLITE_OK;
    } catch (const std::exception& e) {
        set_err(pzErr, e.what());
        return SQLITE_ERROR;
    }
}

int inst_disconnect(sqlite3_vtab* pVtab) {
    delete reinterpret_cast<InstancesVtab*>(pVtab);
    return SQLITE_OK;
}

int inst_destroy(sqlite3_vtab* pVtab) {
    auto* v = reinterpret_cast<InstancesVtab*>(pVtab);
    xsql::detail::write_surface_destroyed(v->db, v->schema.c_str(), v->name.c_str());
    delete v;
    return SQLITE_OK;
}

int inst_best_index(sqlite3_vtab*, sqlite3_index_info* info) {
    info->estimatedCost = 10.0;
    info->estimatedRows = 4;
    return SQLITE_OK;
}

int inst_open(sqlite3_vtab*, sqlite3_vtab_cursor** ppCursor) {
    auto cur = std::make_unique<InstancesCursor>();
    *ppCursor = &cur.release()->base;
    return SQLITE_OK;
}

int inst_close(sqlite3_vtab_cursor* pCur) {
    delete reinterpret_cast<InstancesCursor*>(pCur);
    return SQLITE_OK;
}

int inst_filter(sqlite3_vtab_cursor* pCur, int, const char*, int, sqlite3_value**) {
    auto* cur = reinterpret_cast<InstancesCursor*>(pCur);
    auto* v = reinterpret_cast<InstancesVtab*>(pCur->pVtab);
    const std::string self_url = (v->ctx && v->ctx->source) ? v->ctx->source->transport_url() : std::string{};
    cur->rows = discover_gui_instances(self_url, /*probe_live=*/false, /*prune_stale=*/true);
    cur->idx = 0;
    return SQLITE_OK;
}

int inst_next(sqlite3_vtab_cursor* pCur) {
    auto* cur = reinterpret_cast<InstancesCursor*>(pCur);
    if (cur->idx < cur->rows.size()) ++cur->idx;
    return SQLITE_OK;
}

int inst_eof(sqlite3_vtab_cursor* pCur) {
    auto* cur = reinterpret_cast<InstancesCursor*>(pCur);
    return cur->idx >= cur->rows.size() ? 1 : 0;
}

int inst_column(sqlite3_vtab_cursor* pCur, sqlite3_context* ctx, int col) {
    const auto* cur = reinterpret_cast<InstancesCursor*>(pCur);
    const auto& r = cur->rows[cur->idx];
    switch (col) {
        case 0: sqlite3_result_int64(ctx, r.pid); break;
        case 1: set_result_text(ctx, r.url); break;
        case 2: set_result_text(ctx, r.bind); break;
        case 3: sqlite3_result_int(ctx, r.port); break;
        case 4: sqlite3_result_int(ctx, r.auth_required ? 1 : 0); break;
        case 5: set_result_text(ctx, r.project_path); break;
        case 6: set_result_text(ctx, r.project_name); break;
        case 7: set_result_text(ctx, r.program_path); break;
        case 8: set_result_text(ctx, r.program_name); break;
        case 9: set_result_text(ctx, r.sha256); break;
        case 10: sqlite3_result_int(ctx, r.self ? 1 : 0); break;
        default: sqlite3_result_null(ctx); break;
    }
    return SQLITE_OK;
}

int inst_rowid(sqlite3_vtab_cursor* pCur, sqlite3_int64* pRowid) {
    *pRowid = static_cast<sqlite3_int64>(reinterpret_cast<InstancesCursor*>(pCur)->idx + 1);
    return SQLITE_OK;
}

sqlite3_module kInstancesModule = {
    0,
    inst_connect,
    inst_connect,
    inst_best_index,
    inst_disconnect,
    inst_destroy,
    inst_open,
    inst_close,
    inst_filter,
    inst_next,
    inst_eof,
    inst_column,
    inst_rowid,
    nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr
};

void delete_ctx(void* p) {
    delete static_cast<DeepLinkTableCtx*>(p);
}

}  // namespace

bool register_deep_link_surfaces(
    xsql::Database& db,
    std::shared_ptr<Source> source,
    std::shared_ptr<xsql::runtime::RuntimeSettingsCore> settings) {
    auto* dl_ctx = new DeepLinkTableCtx{source};
    if (!db.register_sqlite_module(
            "ghidrasql_deep_links", &kDeepLinksModule, dl_ctx, delete_ctx,
            /*insertable=*/false, /*deletable=*/false, {})) {
        return false;
    }
    if (!db.create_table("deep_links", "ghidrasql_deep_links")) {
        return false;
    }
    if (!db.register_sqlite_module(
            "ghidrasql_deep_link_parse", &kParseModule, nullptr, nullptr,
            /*insertable=*/false, /*deletable=*/false, {})) {
        return false;
    }
    if (!db.create_table("deep_link_parse", "ghidrasql_deep_link_parse")) {
        return false;
    }
    auto* inst_ctx = new DeepLinkTableCtx{source};
    if (!db.register_sqlite_module(
            "ghidrasql_ghidra_instances", &kInstancesModule, inst_ctx, delete_ctx,
            /*insertable=*/false, /*deletable=*/false, {})) {
        return false;
    }
    if (!db.create_table("ghidra_instances", "ghidrasql_ghidra_instances")) {
        return false;
    }

    db.register_function("ghidra_open_link", 1,
        [source, settings](xsql::FunctionContext& ctx, int argc, xsql::FunctionArg* argv) {
            if (argc < 1 || argv[0].is_null()) {
                ctx.result_error("ghidra_open_link: URI argument is required");
                return;
            }
            const std::string uri = argv[0].as_text();
            const ParsedUri parsed = parse_uri(uri);
            if (!parsed.valid) {
                ctx.result_error(("ghidra_open_link: " + parsed.diagnostic).c_str());
                return;
            }

            // If connected directly to a live GUI host, navigate on the active source.
            if (source) {
                model::UiContextSnapshot ui;
                if (source->read_ui_context(ui) && ui.available) {
                    model::UiNavigationRequest nav;
                    nav.target_kind = target_kind_for_resource(parsed.resource);
                    nav.name = parsed.name;
                    nav.view = parsed.view;
                    nav.bring_to_front = true;
                    if (parsed.addr) {
                        nav.has_addr = true;
                        nav.addr = *parsed.addr;
                    } else if (parsed.rva) {
                        if (ui.program && ui.program->has_image_base) {
                            nav.has_addr = true;
                            nav.addr = ui.program->image_base + *parsed.rva;
                        } else {
                            model::ProgramInfoRow pi;
                            if (source->read_program_info(pi)) {
                                nav.has_addr = true;
                                nav.addr = static_cast<std::uint64_t>(pi.image_base) + *parsed.rva;
                            }
                        }
                    }
                    model::UiNavigationResult res;
                    if (!source->navigate_ui(nav, res)) {
                        ctx.result_error(("ghidra_open_link: " +
                            (res.diagnostic.empty() ? "navigation failed" : res.diagnostic)).c_str());
                        return;
                    }
                    xsql::json out{
                        {"ok", true},
                        {"view", res.resolved_view},
                        {"navigated", res.navigated},
                    };
                    if (res.has_addr) out["addr"] = format_hex_upper(res.resolved_addr);
                    ctx.result_text(out.dump());
                    return;
                }
            }

            // Headless / CLI session: require explicit runtime_settings opt-in.
            bool nav_enabled = false;
            if (settings) {
                auto val = settings->value("enable_deep_link_navigation");
                if (val) nav_enabled = (*val == "1" || *val == "true");
            }
            if (!nav_enabled) {
                ctx.result_error(
                    "ghidra_open_link: navigation is disabled in headless/CLI mode "
                    "(enable with UPDATE runtime_settings SET value='1' WHERE key='enable_deep_link_navigation')");
                return;
            }

            OpenLinkOptions opts;
            opts.launch_if_needed = false;
            const OpenLinkResult res = open_deep_link(uri, opts);
            if (!res.ok) {
                ctx.result_error(("ghidra_open_link: " + res.diagnostic).c_str());
                return;
            }
            xsql::json out{
                {"ok", true},
                {"url", res.target_url},
                {"view", res.resolved_view},
            };
            if (res.resolved_addr) out["addr"] = format_hex_upper(*res.resolved_addr);
            ctx.result_text(out.dump());
        });

    return true;
}

}  // namespace ghidrasql::deep_link
