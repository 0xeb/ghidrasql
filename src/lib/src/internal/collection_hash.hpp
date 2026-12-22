// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#pragma once
#include <array>
#include <bit>
#include <cstdint>
#include <string>
#include <string_view>
namespace ghidrasql::collection_detail {
// Incremental SHA-256: plan rows are framed directly from disk, never collected
// into a resource-sized message. Hashes identify bytes, not native authority.
class Hash {
  std::array<std::uint32_t, 8> h_{0x6a09e667, 0xbb67ae85, 0x3c6ef372,
                                  0xa54ff53a, 0x510e527f, 0x9b05688c,
                                  0x1f83d9ab, 0x5be0cd19};
  std::array<unsigned char, 64> buf_{};
  std::uint64_t size_ = 0;
  std::size_t used_ = 0;
  void block() {
    static constexpr std::array<std::uint32_t, 64> k{
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
        0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
        0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
        0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
        0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
    std::array<std::uint32_t, 64> w{};
    for (int i = 0; i < 16; ++i)
      for (int j = 0; j < 4; ++j)
        w[i] = (w[i] << 8) | buf_[i * 4 + j];
    for (int i = 16; i < 64; ++i) {
      auto a = w[i - 15], b = w[i - 2];
      w[i] = w[i - 16] + (std::rotr(a, 7) ^ std::rotr(a, 18) ^ (a >> 3)) +
             w[i - 7] + (std::rotr(b, 17) ^ std::rotr(b, 19) ^ (b >> 10));
    }
    auto a = h_[0], b = h_[1], c = h_[2], d = h_[3], e = h_[4], f = h_[5],
         g = h_[6], z = h_[7];
    for (int i = 0; i < 64; ++i) {
      auto t = z + (std::rotr(e, 6) ^ std::rotr(e, 11) ^ std::rotr(e, 25)) +
               ((e & f) ^ (~e & g)) + k[i] + w[i];
      auto u = (std::rotr(a, 2) ^ std::rotr(a, 13) ^ std::rotr(a, 22)) +
               ((a & b) ^ (a & c) ^ (b & c));
      z = g;
      g = f;
      f = e;
      e = d + t;
      d = c;
      c = b;
      b = a;
      a = t + u;
    }
    h_[0] += a;
    h_[1] += b;
    h_[2] += c;
    h_[3] += d;
    h_[4] += e;
    h_[5] += f;
    h_[6] += g;
    h_[7] += z;
  }

public:
  void add(std::string_view s) {
    for (unsigned char c : s) {
      buf_[used_++] = c;
      ++size_;
      if (used_ == 64) {
        block();
        used_ = 0;
      }
    }
  }
  void u64(std::uint64_t n) {
    char b[8];
    for (int i = 7; i >= 0; --i) {
      b[i] = static_cast<char>(n);
      n >>= 8;
    }
    add({b, 8});
  }
  void lp(std::string_view s) {
    u64(s.size());
    add(s);
  }
  void domain(std::string_view s) {
    add(s);
    add(std::string_view("\0", 1));
  }
  std::string raw() const {
    auto h = *this;
    auto bits = size_ * 8;
    h.add(std::string_view("\x80", 1));
    while (h.used_ != 56)
      h.add(std::string_view("\0", 1));
    h.u64(bits);
    std::string out;
    for (auto w : h.h_)
      for (int i = 3; i >= 0; --i)
        out.push_back(static_cast<char>(w >> (i * 8)));
    return out;
  }
  std::string hex() const {
    constexpr char alphabet[] = "0123456789abcdef";
    std::string s;
    for (unsigned char c : raw()) {
      s += alphabet[c >> 4];
      s += alphabet[c & 15];
    }
    return s;
  }
};
} // namespace ghidrasql::collection_detail
