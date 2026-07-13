cmake_minimum_required(VERSION 3.12)
project(avb_gtests C CXX)

set(CMAKE_C_STANDARD 99)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(AVB_DIR "${CMAKE_CURRENT_SOURCE_DIR}" CACHE PATH "Path to the AVB source tree")
set(GTEST_DIR "" CACHE PATH "Optional path to a googletest source tree")

if(GTEST_DIR)
    add_subdirectory("${GTEST_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/googletest" EXCLUDE_FROM_ALL)
else()
    find_package(GTest REQUIRED)
endif()

if(NOT TARGET GTest::gmock)
    message(FATAL_ERROR
        "GoogleMock was not found. Install libgmock-dev or set GTEST_DIR "
        "to a googletest source tree.")
endif()

# Define header include paths
include_directories(
    ${AVB_DIR}
    ${AVB_DIR}/libavb/crypto
    ${AVB_DIR}/test
    ${CMAKE_CURRENT_SOURCE_DIR}/libavb_test_runner/stubs
)

# 1. Target: libavb_c (C Reference Implementation)
set(LIBAVB_C_SOURCES
    ${AVB_DIR}/libavb/avb_chain_partition_descriptor.c
    ${AVB_DIR}/libavb/avb_cmdline.c
    ${AVB_DIR}/libavb/avb_crc32.c
    ${AVB_DIR}/libavb/avb_crypto.c
    ${AVB_DIR}/libavb/avb_descriptor.c
    ${AVB_DIR}/libavb/avb_footer.c
    ${AVB_DIR}/libavb/avb_hash_descriptor.c
    ${AVB_DIR}/libavb/avb_hashtree_descriptor.c
    ${AVB_DIR}/libavb/avb_kernel_cmdline_descriptor.c
    ${AVB_DIR}/libavb/avb_mldsa.c
    ${AVB_DIR}/libavb/avb_property_descriptor.c
    ${AVB_DIR}/libavb/avb_rsa.c
    ${AVB_DIR}/libavb/avb_slot_verify.c
    ${AVB_DIR}/libavb/avb_sysdeps_posix.c
    ${AVB_DIR}/libavb/avb_util.c
    ${AVB_DIR}/libavb/avb_vbmeta_image.c
    ${AVB_DIR}/libavb/avb_version.c
    ${AVB_DIR}/libavb/crypto/sha256_impl.c
    ${AVB_DIR}/libavb/crypto/sha512_impl.c
    ${AVB_DIR}/libavb/crypto/mldsa_impl.c
)

add_library(avb_c STATIC ${LIBAVB_C_SOURCES})
target_compile_definitions(avb_c PRIVATE AVB_COMPILATION AVB_DISABLE_MLDSA)

# 2. Target: libavb_rs (Rust Cargo library build)
add_custom_target(cargo_build ALL
    COMMAND cargo build --release -p libavb_rs
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
)

add_library(avb_rs STATIC IMPORTED GLOBAL)
set_target_properties(avb_rs PROPERTIES
    IMPORTED_LOCATION ${CMAKE_CURRENT_SOURCE_DIR}/target/release/liblibavb_rs.a
)
add_dependencies(avb_rs cargo_build)

# 3. Target: libavb_unittest_cpp (Unit Tests, Googletest framework, stubs, and helper libraries)
set(UNIT_TEST_SOURCES
    ${AVB_DIR}/libavb_ab/avb_ab_flow.c
    ${AVB_DIR}/libavb_cert/avb_cert_validate.c
    ${AVB_DIR}/examples/cert/avb_cert_slot_verify.c
    libavb_test_runner/stubs/stubs.cc
    ${AVB_DIR}/test/avb_ab_flow_unittest.cc
    ${AVB_DIR}/test/avb_cert_validate_unittest.cc
    ${AVB_DIR}/test/avb_cert_slot_verify_unittest.cc
    ${AVB_DIR}/test/avb_crypto_ops_unittest.cc
    ${AVB_DIR}/test/avb_slot_verify_unittest.cc
    ${AVB_DIR}/test/avb_unittest_util.cc
    ${AVB_DIR}/test/avb_util_unittest.cc
    ${AVB_DIR}/test/avb_vbmeta_image_unittest.cc
    ${AVB_DIR}/test/avbtool_unittest.cc
    ${AVB_DIR}/test/fake_avb_ops.cc
    ${AVB_DIR}/test/avb_sysdeps_posix_testing.cc
)

add_library(avb_unittest_cpp STATIC ${UNIT_TEST_SOURCES})
target_link_libraries(avb_unittest_cpp PUBLIC GTest::gtest GTest::gmock)
target_compile_definitions(avb_unittest_cpp PRIVATE 
    AVB_COMPILATION 
    AVB_DISABLE_MLDSA 
    AVB_AB_I_UNDERSTAND_LIBAVB_AB_IS_DEPRECATED
)

# 4. Executables
add_executable(run_gtests_c libavb_test_runner/stubs/main.cc)
target_link_libraries(run_gtests_c PRIVATE 
    -Wl,--whole-archive avb_unittest_cpp -Wl,--no-whole-archive
    avb_c
    -Wl,-z,muldefs
    crypto pthread
)

add_executable(run_gtests_rust libavb_test_runner/stubs/main.cc)
target_link_libraries(run_gtests_rust PRIVATE 
    -Wl,--whole-archive avb_unittest_cpp -Wl,--no-whole-archive
    avb_rs
    -Wl,-z,muldefs
    crypto pthread dl
)

# Setup test environment assets POST_BUILD
add_custom_command(
    TARGET run_gtests_c POST_BUILD
    COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/setup_test_env.py ${AVB_DIR} ${CMAKE_CURRENT_BINARY_DIR}
    COMMENT "Setting up unit test execution environment links"
)
