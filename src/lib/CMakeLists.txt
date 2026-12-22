# Copyright (c) 2024-2026 Elias Bachaalany
# SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#
# This file is licensed under the Human-Origin Source License v1.0.
# See LICENSE.
#
add_library(ghidrasql STATIC
    src/commands.cpp
    src/database.cpp
    src/deep_link.cpp
    src/function_annotation_bridge.cpp
    src/entities_detail.cpp
    src/entities_tables.cpp
    src/entities_views.cpp
    src/functions.cpp
    src/function_index.cpp
    src/metadata_tables.cpp
    src/function_facts_tables.cpp
    src/function_facts_collector.cpp
    src/function_facts_observation.cpp
    src/query_view.cpp
    src/query_sets.cpp
    src/collections.cpp
    src/projection_rank.cpp
    src/collection_metadata.cpp
    src/bucket_metadata.cpp
    src/metadata_tree.cpp
    src/metadata_tree_context.cpp
    src/projection_data.cpp
    src/collection_projection.cpp
    src/mutation_receipts.cpp
    src/http.cpp
    src/source.cpp
    src/source_libghidra.cpp
    src/source_callbacks.cpp
    src/state_kv.cpp
    src/state_store.cpp
    src/true_believers.cpp   # vendored hidden-table decoder
)
add_library(ghidrasql::ghidrasql ALIAS ghidrasql)
set_source_files_properties(src/function_annotation_bridge.cpp PROPERTIES COMPILE_OPTIONS
    "$<$<CXX_COMPILER_ID:MSVC>:/W4;/WX>;$<$<NOT:$<CXX_COMPILER_ID:MSVC>>:-Wall;-Wextra;-Werror>")

target_compile_features(ghidrasql PUBLIC cxx_std_20)
target_compile_definitions(ghidrasql PUBLIC
    GHIDRASQL_VERSION="${PROJECT_VERSION}"
)
target_compile_options(ghidrasql PRIVATE
    $<$<CXX_COMPILER_ID:MSVC>:/bigobj>
)

target_include_directories(ghidrasql
    PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
    PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

target_link_libraries(ghidrasql PUBLIC xsql::xsql)
if(WIN32)
    target_link_libraries(ghidrasql PRIVATE advapi32)
endif()

if(GHIDRASQL_WITH_LIBGHIDRA AND TARGET libghidra::client)
    target_compile_definitions(ghidrasql PUBLIC GHIDRASQL_HAS_LIBGHIDRA)
    target_link_libraries(ghidrasql PUBLIC libghidra::client)
endif()

install(TARGETS ghidrasql
    ARCHIVE DESTINATION lib
    LIBRARY DESTINATION lib
)

install(FILES
    include/ghidrasql/deep_link.hpp
    include/ghidrasql/ghidrasql.hpp
    include/ghidrasql/source.hpp
    include/ghidrasql/state_store.hpp
    include/ghidrasql/function_annotation.hpp
    include/ghidrasql/function_annotation_observation.hpp
    include/ghidrasql/function_facts.hpp
    DESTINATION include/ghidrasql
)
