cmake_minimum_required(VERSION 3.25)

project(ByeOVD VERSION 0.1.0 LANGUAGES CXX)

if(NOT WIN32 OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
  message(FATAL_ERROR "ByeOVD supports Windows x64 only")
endif()

option(BYEOVD_BUILD_CLI "Build the command line demo" ${PROJECT_IS_TOP_LEVEL})
option(BYEOVD_BUILD_TESTS "Build the unit tests" ${PROJECT_IS_TOP_LEVEL})

add_library(byeovd STATIC
  src/database.cpp
  src/enumerate.cpp
  src/generated/loldrivers_db.cpp
  src/hashing.cpp
  src/module_list.cpp
  src/path_resolver.cpp
  src/policy.cpp
  src/scan.cpp
  src/signature.cpp
  src/system_state.cpp
  src/version.cpp)
add_library(byeovd::byeovd ALIAS byeovd)
target_compile_features(byeovd PUBLIC cxx_std_20)
target_include_directories(byeovd PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
# The generated database includes an internal header.
target_include_directories(byeovd PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(byeovd PRIVATE BYEOVD_VERSION="${PROJECT_VERSION}")
target_link_libraries(byeovd PRIVATE bcrypt ntdll wintrust)

# Warning flags are private so they never leak into the host project.
set(BYEOVD_WARNINGS /W4 /WX /permissive- /utf-8)
target_compile_options(byeovd PRIVATE ${BYEOVD_WARNINGS})

if(BYEOVD_BUILD_CLI)
  add_executable(byeovd_cli cli/main.cpp cli/output.cpp)
  target_link_libraries(byeovd_cli PRIVATE byeovd::byeovd)
  target_compile_options(byeovd_cli PRIVATE ${BYEOVD_WARNINGS})
endif()

if(BYEOVD_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()
