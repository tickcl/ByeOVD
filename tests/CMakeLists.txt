include(FetchContent)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

FetchContent_Declare(
  Catch2
  GIT_REPOSITORY https://github.com/catchorg/Catch2.git
  GIT_TAG 08092139210881f01a34e60c5f2fd6afa0ea4024
  SYSTEM
)
FetchContent_MakeAvailable(Catch2)

add_executable(byeovd_tests
  check_file_test.cpp
  database_test.cpp
  enumerate_test.cpp
  hashing_test.cpp
  json_test.cpp
  module_list_test.cpp
  monitor_test.cpp
  path_resolver_test.cpp
  policy_test.cpp
  result_test.cpp
  signature_test.cpp
  system_state_test.cpp
  version_test.cpp)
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
