// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#pragma once
#include <array>
#include <charconv>
#include <cstdint>
#include <cstring>
#include <limits>
#include <span>
#include <string_view>

namespace ghidrasql::function_annotation::wire {
inline bool utf8(std::string_view s) noexcept {
    for (std::size_t i = 0; i < s.size();) {
        const auto c = static_cast<unsigned char>(s[i++]);
        if (c < 0x80)
            continue;
        unsigned left = 0;
        std::uint32_t value = 0, minimum = 0;
        if (c >= 0xc2 && c <= 0xdf) {
            left = 1;
            value = c & 31;
            minimum = 0x80;
        } else if (c >= 0xe0 && c <= 0xef) {
            left = 2;
            value = c & 15;
            minimum = 0x800;
        } else if (c >= 0xf0 && c <= 0xf4) {
            left = 3;
            value = c & 7;
            minimum = 0x10000;
        } else
            return false;
        if (left > s.size() - i)
            return false;
        while (left--) {
            const auto n = static_cast<unsigned char>(s[i++]);
            if ((n & 0xc0) != 0x80)
                return false;
            value = (value << 6) | (n & 63);
        }
        if (value < minimum || value > 0x10ffff || (value >= 0xd800 && value <= 0xdfff))
            return false;
    }
    return true;
}

// Fixed definite CBOR only. Counting mode never reads text/byte contents.
// Each key is a node, independently of the shared JSON carrier's node rule.
class Cbor {
    std::uint8_t *out_;
    std::size_t cap_, used_ = 0, nodes_ = 0;
    std::array<std::uint64_t, 16> remaining_{};
    unsigned depth_ = 0;
    bool ok_ = true, root_ = false;
    void raw(const void *p, std::size_t n) noexcept {
        if (!ok_ || n > cap_ - used_) {
            ok_ = false;
            return;
        }
        if (out_ && n)
            std::memcpy(out_ + used_, p, n);
        used_ += n;
    }
    void byte(std::uint8_t n) noexcept { raw(&n, 1); }
    void head(unsigned major, std::uint64_t n) noexcept {
        if (n < 24) {
            byte(static_cast<std::uint8_t>((major << 5) | n));
            return;
        }
        const unsigned bytes = n <= 0xff ? 1 : n <= 0xffff ? 2 : n <= 0xffffffff ? 4 : 8;
        byte(static_cast<std::uint8_t>((major << 5) | (bytes == 1   ? 24
                                                       : bytes == 2 ? 25
                                                       : bytes == 4 ? 26
                                                                    : 27)));
        for (unsigned i = bytes; i; --i)
            byte(static_cast<std::uint8_t>(n >> ((i - 1) * 8)));
    }
    bool node() noexcept {
        if (!ok_ || depth_ >= 16 || ++nodes_ > 4096) {
            ok_ = false;
            return false;
        }
        if (depth_) {
            if (!remaining_[depth_ - 1]) {
                ok_ = false;
                return false;
            }
            --remaining_[depth_ - 1];
        } else if (root_) {
            ok_ = false;
            return false;
        } else
            root_ = true;
        return true;
    }

  public:
    explicit Cbor(std::span<std::uint8_t> output) noexcept
        : out_(output.data()), cap_(output.size()) {}
    Cbor() noexcept : out_(nullptr), cap_(std::numeric_limits<std::size_t>::max()) {}
    bool good() const noexcept { return ok_; }
    bool complete() const noexcept { return ok_ && root_ && depth_ == 0; }
    std::size_t size() const noexcept { return used_; }
    std::size_t nodes() const noexcept { return nodes_; }
    void map(unsigned count) noexcept {
        if (!node())
            return;
        if (depth_ == remaining_.size()) {
            ok_ = false;
            return;
        }
        head(5, count);
        remaining_[depth_++] = std::uint64_t(count) * 2;
    }
    void end() noexcept {
        if (!depth_ || remaining_[depth_ - 1])
            ok_ = false;
        else
            --depth_;
    }
    void null() noexcept {
        if (node())
            byte(0xf6);
    }
    void boolean(bool value) noexcept {
        if (node())
            byte(value ? 0xf5 : 0xf4);
    }
    void integer(unsigned value) noexcept {
        if (node())
            head(0, value);
    }
    void text(std::string_view value) noexcept {
        if (!node())
            return;
        // Check gross size before UTF-8 scanning, including untrusted SDK text.
        if (out_ && (value.size() > cap_ - used_ || !utf8(value))) {
            ok_ = false;
            return;
        }
        head(3, value.size());
        raw(value.data(), value.size());
    }
    void bytes(std::span<const std::uint8_t> value) noexcept {
        if (!node())
            return;
        head(2, value.size());
        raw(value.data(), value.size());
    }
    template <class Integer> void decimal(Integer value) noexcept {
        char buffer[32];
        const auto result = std::to_chars(buffer, buffer + sizeof(buffer), value);
        if (result.ec != std::errc{}) {
            ok_ = false;
            return;
        }
        text({buffer, static_cast<std::size_t>(result.ptr - buffer)});
    }
};
} // namespace ghidrasql::function_annotation::wire
