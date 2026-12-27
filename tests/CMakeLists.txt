include(FetchContent)

# Catch2 must be built with the same standard as the tests, otherwise its
# std::string_view support is missing at link time.
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Catch2 v3.16.1, pinned by commit so the tag cannot be moved under us.
FetchContent_Declare(
  Catch2
  GIT_REPOSITORY https://github.com/catchorg/Catch2.git
  GIT_TAG 08092139210881f01a34e60c5f2fd6afa0ea4024
  SYSTEM
)
FetchContent_MakeAvailable(Catch2)

add_executable(byeovd_tests
  database_test.cpp
  enumerate_test.cpp
  hashing_test.cpp
  json_test.cpp
  module_list_test.cpp
  path_resolver_test.cpp
  policy_test.cpp
  result_test.cpp
  signature_test.cpp
  system_state_test.cpp
  version_test.cpp)
# Internal headers are tested directly.
target_include_directories(byeovd_tests
  PRIVATE ${PROJECT_SOURCE_DIR}/src ${PROJECT_SOURCE_DIR}/cli)
target_link_libraries(byeovd_tests
  PRIVATE byeovd::byeovd Catch2::Catch2WithMain bcrypt)
target_compile_options(byeovd_tests PRIVATE ${BYEOVD_WARNINGS})

include(${catch2_SOURCE_DIR}/extras/Catch.cmake)
catch_discover_tests(byeovd_tests)

find_package(Python3 COMPONENTS Interpreter)
if(Python3_FOUND)
  add_test(NAME generator_tests
    COMMAND Python3::Interpreter -B -m unittest discover -s ${PROJECT_SOURCE_DIR}/tools)
endif()
