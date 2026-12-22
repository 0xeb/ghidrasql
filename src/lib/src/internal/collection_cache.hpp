// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#pragma once
#include "collection_sqlite.hpp"
#include <atomic>
#include <map>
#include <memory>
#include <mutex>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif
namespace ghidrasql::collection_cache {
using collection_detail::fail;
using collection_detail::Int;
namespace fs = std::filesystem;
// Every transient file stays in the workspace and remains charged until its
// actual unlink succeeds. Shared allocator tokens still enforce the family64
// physical quota, including a file whose deletion failed.
inline bool regular_resource_file(const fs::path &path,
                                  const fs::file_status &status) {
  if (!fs::is_regular_file(status))
    return false;
#ifdef _WIN32
  auto attributes = GetFileAttributesW(path.c_str());
  return attributes != INVALID_FILE_ATTRIBUTES &&
         !(attributes & FILE_ATTRIBUTE_REPARSE_POINT);
#else
  (void)path;
  return true;
#endif
}
struct ResourceFiles {
  std::mutex mutex;
  std::set<fs::path> paths;
  std::map<fs::path, Int> reservations;
  std::vector<std::shared_ptr<void>> orphan_slots;
  std::atomic<bool> blocked{false};
  ResourceFiles() { orphan_slots.reserve(64); }
  static Int size(const fs::path &path) {
    std::error_code error;
    auto status = fs::symlink_status(path, error);
    if (error == std::errc::no_such_file_or_directory ||
        status.type() == fs::file_type::not_found)
      return 0;
    if (error || !regular_resource_file(path, status))
      fail("collection_store", "metadata resource file type");
    auto n = fs::file_size(path, error);
    if (!error)
      return static_cast<Int>(n);
    fail("collection_store", "metadata resource size unavailable");
  }
  Int owned() {
    std::lock_guard lock(mutex);
    Int n = 0;
    for (auto &path : paths) {
      Int actual = 0;
      for (const char *suffix : {"", "-journal", "-wal", "-shm"}) {
        auto file = path;
        file += suffix;
        actual += size(file);
      }
      auto reserved = reservations.find(path);
      n += reserved == reservations.end() ? actual
                                          : std::max(actual, reserved->second);
    }
    return n;
  }
  void reserve(const fs::path &path, Int total) {
    std::lock_guard lock(mutex);
    if (!paths.contains(path))
      fail("collection_store", "metadata reservation ownership");
    reservations[path] = total;
  }
  void unreserve(const fs::path &path) {
    std::lock_guard lock(mutex);
    reservations.erase(path);
  }
  void add(const fs::path &path) {
    std::lock_guard lock(mutex);
    if (blocked)
      fail("recovery_required", "metadata cache cleanup failed");
    if (!paths.insert(path).second)
      fail("conflict", "metadata file identity reused");
  }
  void release(const fs::path &path, std::shared_ptr<void> &slot) {
    std::lock_guard lock(mutex);
    bool ok = true;
    for (const char *suffix : {"-journal", "-wal", "-shm", ""}) {
      auto file = path;
      file += suffix;
      std::error_code error;
      auto status = fs::symlink_status(file, error);
      if (error == std::errc::no_such_file_or_directory ||
          status.type() == fs::file_type::not_found)
        continue;
      if (error || !regular_resource_file(file, status)) {
        ok = false;
        continue;
      }
      fs::remove(file, error);
      if (error)
        ok = false;
    }
    if (ok) {
      paths.erase(path);
      reservations.erase(path);
    } else {
      blocked = true;
      orphan_slots.push_back(std::move(slot));
    }
  }
};
struct ResourceLease {
  std::shared_ptr<ResourceFiles> files;
  fs::path path;
  std::shared_ptr<void> slot;
  ResourceLease(std::shared_ptr<ResourceFiles> f, fs::path p,
                std::shared_ptr<void> s)
      : files(std::move(f)), path(std::move(p)), slot(std::move(s)) {
    files->add(path);
  }
  ~ResourceLease() { files->release(path, slot); }
};
} // namespace ghidrasql::collection_cache
