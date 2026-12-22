// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#pragma once
#include "collection_sqlite.hpp"
#include <algorithm>
#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <sys/stat.h>
#endif

namespace ghidrasql::collection_cache {
// Identity of an already-open regular file, never a pathname/ctime proof.
// The caller separately owns no-follow acquisition, handle lifetime, SQLite
// VFS coverage and cleanup. Capturing a creation handle does not certify a
// different handle that SQLite later opens for the same pathname.
struct FileIdentity {
  enum class Platform { Posix, Windows };
  Platform platform;
  std::uint64_t volume = 0;
  std::array<unsigned char, 16> file{};
  bool operator==(const FileIdentity &) const = default;

private:
  explicit FileIdentity(Platform p, std::uint64_t v = 0)
      : platform(p), volume(v) {}

public:
#ifdef _WIN32
  using Handle = HANDLE;
#else
  using Handle = int;
#endif
  static FileIdentity observe(Handle handle) {
#ifdef _WIN32
    BY_HANDLE_FILE_INFORMATION info{};
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE ||
        GetFileType(handle) != FILE_TYPE_DISK ||
        !GetFileInformationByHandle(handle, &info) ||
        info.dwFileAttributes &
            (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))
      collection_detail::fail("recovery_required", "regular file handle required");
#if _WIN32_WINNT >= 0x0600
    // FileIdInfo is public class18 with this24-byte layout. Older SDK target
    // macros hide its spelling, even when the running OS supports the query.
    // Query the128-bit ID; never substitute timestamps or the old64-bit index.
    struct NativeId {
      std::uint64_t volume;
      unsigned char file[16];
    } id{};
    static_assert(sizeof(NativeId) == 24);
    if (!GetFileInformationByHandleEx(
            handle, static_cast<FILE_INFO_BY_HANDLE_CLASS>(18), &id, sizeof(id)))
      collection_detail::fail("recovery_required", "file ID unavailable");
    FileIdentity out{Platform::Windows, id.volume};
    std::copy_n(id.file, out.file.size(), out.file.begin());
    return out;
#else
    collection_detail::fail("not_supported", "128-bit Windows file ID required");
#endif
#else
    static_assert(sizeof(dev_t) <= sizeof(std::uint64_t));
    static_assert(sizeof(ino_t) <= sizeof(std::uint64_t));
    struct stat info {};
    if (::fstat(handle, &info) != 0 || !S_ISREG(info.st_mode))
      collection_detail::fail("recovery_required", "regular file handle required");
    FileIdentity out{Platform::Posix, static_cast<std::uint64_t>(info.st_dev)};
    auto inode = static_cast<std::uint64_t>(info.st_ino);
    for (int i = 15; i >= 8; --i) {
      out.file[i] = static_cast<unsigned char>(inode & 255);
      inode >>= 8;
    }
    return out;
#endif
  }
  std::string encode() const {
    constexpr char hex[] = "0123456789abcdef";
    std::string out;
    if (platform == Platform::Posix)
      out = "posix-file-id.v1:";
    else if (platform == Platform::Windows)
      out = "windows-file-id.v1:";
    else
      collection_detail::fail("recovery_required", "unsupported file identity");
    for (int shift = 60; shift >= 0; shift -= 4)
      out.push_back(hex[(volume >> shift) & 15]);
    out.push_back(':');
    for (auto b : file) {
      out.push_back(hex[b >> 4]);
      out.push_back(hex[b & 15]);
    }
    return out;
  }
  static FileIdentity decode(std::string_view text) {
    auto invalid = []() -> void {
      collection_detail::fail("recovery_required", "invalid file identity record");
    };
    Platform platform;
    if (text.starts_with("posix-file-id.v1:")) {
      platform = Platform::Posix;
      text.remove_prefix(std::string_view("posix-file-id.v1:").size());
    } else if (text.starts_with("windows-file-id.v1:")) {
      platform = Platform::Windows;
      text.remove_prefix(std::string_view("windows-file-id.v1:").size());
    } else {
      invalid();
      platform = Platform::Posix;
    }
    if (text.size() != 49 || text[16] != ':')
      invalid();
    auto nibble = [&](char c) -> unsigned {
      if (c >= '0' && c <= '9')
        return static_cast<unsigned>(c - '0');
      if (c >= 'a' && c <= 'f')
        return static_cast<unsigned>(c - 'a' + 10);
      invalid();
      return 0;
    };
    FileIdentity out{platform};
    for (int i = 0; i < 16; ++i)
      out.volume = (out.volume << 4) | nibble(text[i]);
    for (int i = 0; i < 16; ++i)
      out.file[i] = static_cast<unsigned char>(
          (nibble(text[17 + 2 * i]) << 4) | nibble(text[18 + 2 * i]));
    if (platform == Platform::Posix &&
        std::any_of(out.file.begin(), out.file.begin() + 8,
                    [](unsigned char c) { return c != 0; }))
      invalid();
    return out;
  }
};
} // namespace ghidrasql::collection_cache
