cmake_minimum_required(VERSION 3.16)
project(ps3pupextractor_cli CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()
set(CMAKE_CXX_FLAGS_RELEASE "-O2")

find_package(OpenSSL REQUIRED)
find_package(ZLIB REQUIRED)
find_package(Python3 REQUIRED COMPONENTS Interpreter)

# Embed ../Keys.cs keysets into the binary.
set(KEYS_GEN "${CMAKE_CURRENT_BINARY_DIR}/ps3keys_data.cpp")
add_custom_command(
  OUTPUT ${KEYS_GEN}
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/gen_ps3keys.py ${KEYS_GEN} ${CMAKE_CURRENT_SOURCE_DIR}/../Keys.cs
  DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/gen_ps3keys.py ${CMAKE_CURRENT_SOURCE_DIR}/../Keys.cs
  COMMENT "Embedding ../Keys.cs"
  VERBATIM
)

add_library(ps3core STATIC crypto.cpp sce.cpp pup.cpp exploder.cpp ${KEYS_GEN})
target_link_libraries(ps3core PUBLIC OpenSSL::Crypto ZLIB::ZLIB)
target_include_directories(ps3core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

add_executable(ps3pupextractor_cli main.cpp)
target_link_libraries(ps3pupextractor_cli PRIVATE ps3core)
