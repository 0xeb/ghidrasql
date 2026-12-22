// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#include "internal/metadata_tables.hpp"
#include <ghidrasql/source.hpp>
#include <stdexcept>
#include <xsql/vtable.hpp>

namespace ghidrasql {
namespace {
template <class T> class Rows final : public xsql::Generator<T> {
  std::vector<T> rows_;
  std::size_t next_ = 0;

public:
  explicit Rows(std::vector<T> rows) : rows_(std::move(rows)) {}
  bool next() override {
    if (next_ == rows_.size() || xsql::vtab_interrupted())
      return false;
    ++next_;
    return true;
  }
  const T &current() const override { return rows_[next_ - 1]; }
  std::int64_t rowid() const override {
    return static_cast<std::int64_t>(next_);
  }
};
void failed(const std::shared_ptr<Source> &source, const char *surface) {
  const auto detail = source->last_error();
  xsql::set_vtab_error(detail.empty() ? std::string("not_supported: ") + surface
                                      : detail);
}
template <class T>
void optional(xsql::FunctionContext &ctx, const std::optional<T> &value) {
  if (!value)
    ctx.result_null();
  else if constexpr (std::is_same_v<T, std::string>)
    ctx.result_text(*value);
  else
    ctx.result_int64(static_cast<std::int64_t>(*value));
}
template <class Builder, class Get>
auto space_columns(Builder builder, Get get) {
  using R = model::AddressSpaceInfo;
  auto text = [get](auto member) {
    return [get, member](xsql::FunctionContext &ctx, const auto &row) {
      auto space = get(row);
      if (space)
        ctx.result_text(space->*member);
      else
        ctx.result_null();
    };
  };
  auto integer = [get](auto member) {
    return [get, member](xsql::FunctionContext &ctx, const auto &row) {
      auto space = get(row);
      if (space)
        ctx.result_int64(static_cast<std::int64_t>(space->*member));
      else
        ctx.result_null();
    };
  };
  return builder.column("space_name", xsql::ColumnType::Text, text(&R::name))
      .column("space_kind", xsql::ColumnType::Text, text(&R::kind))
      .column("address_size_bits", xsql::ColumnType::Integer,
              integer(&R::address_size_bits))
      .column("addressable_unit_size_bytes", xsql::ColumnType::Integer,
              integer(&R::addressable_unit_size_bytes))
      .column("space_min_offset", xsql::ColumnType::Integer,
              integer(&R::min_offset))
      .column("space_max_offset", xsql::ColumnType::Integer,
              integer(&R::max_offset))
      .column("is_overlay", xsql::ColumnType::Integer, integer(&R::is_overlay))
      .column("physical_space_name", xsql::ColumnType::Text,
              [get](xsql::FunctionContext &ctx, const auto &row) {
                auto space = get(row);
                if (space)
                  optional(ctx, space->physical_space_name);
                else
                  ctx.result_null();
              });
}
} // namespace
void register_metadata_tables(xsql::Database &db,
                              const std::shared_ptr<Source> &source) {
  using P = model::ProgramInfoRow;
  auto info =
      xsql::generator_table<P>("program_info")
          .estimate_rows([] { return std::size_t(1); })
          .generator([source]() -> std::unique_ptr<xsql::Generator<P>> {
            P row;
            if (!source->read_program_info(row)) {
              failed(source, "program_info");
              return nullptr;
            }
            return std::make_unique<Rows<P>>(std::vector<P>{std::move(row)});
          })
          .column_text("program_name",
                       [](const P &r) { return r.program_name; })
          .column_text("program_path",
                       [](const P &r) { return r.program_path; })
          .column_text("program_id", [](const P &r) { return r.program_id; })
          .column_text("binding_id", [](const P &r) { return r.binding_id; })
          .column_int64("revision", [](const P &r) { return r.revision; })
          .column_text("language_id", [](const P &r) { return r.language_id; })
          .column_text("compiler_spec",
                       [](const P &r) { return r.compiler_spec; })
          .column_int64("image_base", [](const P &r) { return r.image_base; })
          .column("entry_point", xsql::ColumnType::Integer,
                  [](xsql::FunctionContext &ctx, const P &r) {
                    if (r.has_entry_point)
                      ctx.result_int64(r.entry_point);
                    else
                      ctx.result_null();
                  })
          .column("pointer_size_bytes", xsql::ColumnType::Integer,
                  [](xsql::FunctionContext &ctx, const P &r) {
                    optional(ctx, r.pointer_size_bytes);
                  })
          .column("language_size_bits", xsql::ColumnType::Integer,
                  [](xsql::FunctionContext &ctx, const P &r) {
                    optional(ctx, r.language_size_bits);
                  })
          .column("processor", xsql::ColumnType::Text,
                  [](xsql::FunctionContext &ctx, const P &r) {
                    optional(ctx, r.processor);
                  })
          .column("endianness", xsql::ColumnType::Text,
                  [](xsql::FunctionContext &ctx, const P &r) {
                    optional(ctx, r.endianness);
                  });
  auto program =
      space_columns(std::move(info), [](const P &r) {
        return r.default_address_space ? &*r.default_address_space : nullptr;
      }).build();
  if (!db.register_and_create_generator_table(program))
    throw std::runtime_error("program_info registration failed");

  using S = model::SymbolRow;
  auto symbols =
      xsql::generator_table<S>("primary_symbols")
          .estimate_rows([] { return std::size_t(1); })
          .full_scan_error("primary_symbols requires _addr")
          .column_int64("addr", [](const S &r) { return r.address; })
          .column_text("name", [](const S &r) { return r.name; })
          .column_text("kind", [](const S &r) { return r.symbol_kind; })
          .column_text("namespace", [](const S &r) { return r.namespace_name; })
          .column("native_symbol_id", xsql::ColumnType::Text,
                  [](xsql::FunctionContext &ctx, const S &r) {
                    optional(ctx, r.native_symbol_id);
                  })
          .column("name_source", xsql::ColumnType::Text,
                  [](xsql::FunctionContext &ctx, const S &r) {
                    optional(ctx, r.name_source);
                  })
          .column("full_name", xsql::ColumnType::Text,
                  [](xsql::FunctionContext &ctx, const S &r) {
                    optional(ctx, r.full_name);
                  })
          .hidden_column_int64("_addr")
          .constraint_filter(
              {xsql::required_eq("_addr", "primary_symbols requires _addr")},
              [source](const std::vector<xsql::GeneratorConstraintArg> &args)
                  -> std::unique_ptr<xsql::Generator<S>> {
                auto address = args.size() == 1
                                   ? xsql::exact_int64(args[0].value)
                                   : std::nullopt;
                if (!address) {
                  xsql::set_vtab_error("primary_symbols: _addr requires int64");
                  return nullptr;
                }
                std::vector<S> rows;
                if (!source->read_primary_symbol_at(*address, rows)) {
                  failed(source, "primary_symbols");
                  return nullptr;
                }
                if (rows.size() > 1 ||
                    (!rows.empty() &&
                     (rows[0].address != *address || !rows[0].is_primary ||
                      rows[0].is_external))) {
                  xsql::set_vtab_error(
                      "invalid_data: primary_symbols point identity");
                  return nullptr;
                }
                return std::make_unique<Rows<S>>(std::move(rows));
              })
          .build();
  if (!db.register_and_create_generator_table(symbols))
    throw std::runtime_error("primary_symbols registration failed");

  using B = model::MemoryBlockRow;
  auto blocks =
      xsql::generator_table<B>("memory_block_at")
          .estimate_rows([] { return std::size_t(1); })
          .full_scan_error("memory_block_at requires _addr")
          .column_int64("start_addr", [](const B &r) { return r.start_ea; })
          .column_int64("end_addr", [](const B &r) { return r.end_ea; })
          .column_text("name", [](const B &r) { return r.name; })
          .column_int64("size", [](const B &r) { return r.size; })
          .column_int("perm", [](const B &r) { return r.perm; })
          .column_int("is_initialized",
                      [](const B &r) { return r.is_initialized; });
  auto point =
      space_columns(std::move(blocks),
                    [](const B &r) {
                      return r.address_space ? &*r.address_space : nullptr;
                    })
          .hidden_column_int64("_addr")
          .hidden_column_text("_space")
          .constraint_filter(
              {xsql::required_eq("_addr", "memory_block_at requires _addr"),
               xsql::optional_eq("_space")},
              [source](const std::vector<xsql::GeneratorConstraintArg> &args)
                  -> std::unique_ptr<xsql::Generator<B>> {
                std::optional<std::int64_t> address;
                std::optional<std::string> space;
                for (const auto &arg : args) {
                  if (arg.column_index == 14)
                    address = xsql::exact_int64(arg.value);
                  if (arg.column_index == 15) {
                    if (arg.value.is_null() ||
                        arg.value.type() != SQLITE_TEXT) {
                      xsql::set_vtab_error(
                          "memory_block_at: _space requires nonempty text");
                      return nullptr;
                    }
                    space = arg.value.as_text();
                    if (space->empty() ||
                        space->find('\0') != std::string::npos) {
                      xsql::set_vtab_error("memory_block_at: invalid _space");
                      return nullptr;
                    }
                  }
                }
                if (!address) {
                  xsql::set_vtab_error("memory_block_at: _addr requires int64");
                  return nullptr;
                }
                std::vector<B> rows;
                if (!source->read_memory_block_at(*address, space, rows)) {
                  failed(source, "memory_block_at");
                  return nullptr;
                }
                if (rows.size() > 1) {
                  xsql::set_vtab_error(
                      "invalid_data: oversized memory_block_at");
                  return nullptr;
                }
                if (!rows.empty()) {
                  const auto &row = rows[0];
                  const auto offset = static_cast<std::uint64_t>(*address);
                  const auto start = static_cast<std::uint64_t>(row.start_ea);
                  const auto end = static_cast<std::uint64_t>(row.end_ea) - 1;
                  if (!row.address_space || row.size == 0 || end < start ||
                      end - start != static_cast<std::uint64_t>(row.size) - 1 ||
                      (space && row.address_space->name != *space) ||
                      start > offset || offset > end) {
                    xsql::set_vtab_error("invalid_data: memory_block_at "
                                         "qualification or containment");
                    return nullptr;
                  }
                }
                return std::make_unique<Rows<B>>(std::move(rows));
              })
          .build();
  if (!db.register_and_create_generator_table(point))
    throw std::runtime_error("memory_block_at registration failed");
}
} // namespace ghidrasql
