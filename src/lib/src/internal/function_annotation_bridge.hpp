// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#pragma once
#include "function_annotation_carrier.hpp"
#include "source_authority.hpp"
#include <xsql/query_script.hpp>
#include <xsql/vtable.hpp>

namespace ghidrasql {
// Engine entry owns the entire normal run_script call, including allocations
// after SQLite steps. The vtable cannot dispatch outside this exact scope.
class FunctionAnnotationBridge {
public:
    static constexpr const char* sql = "INSERT INTO function_annotation_requests(request_json) VALUES(?1)";
    FunctionAnnotationBridge(std::shared_ptr<Source> source, std::shared_ptr<SourceAuthority> authority)
        : source_(std::move(source)), authority_(std::move(authority)) {}
    void register_table(xsql::Database&);
    static bool references(const std::string&);
    xsql::ScriptResult run(const std::string&, const xsql::ScriptOptions&,
                          const std::function<xsql::ScriptResult()>& ordinary);
private:
    struct Operation;
    static thread_local Operation* active_;
    std::shared_ptr<Source> source_;
    std::shared_ptr<SourceAuthority> authority_;
    xsql::Database* database_ = nullptr;
    std::string registered_schema_;
};
}
