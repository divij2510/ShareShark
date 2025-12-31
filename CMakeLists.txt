cmake_minimum_required(VERSION 3.15)
project(ShareShark)

# Set C++ standard
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Windows-specific settings
if(WIN32)
    # Enable Unicode
    add_definitions(-DUNICODE -D_UNICODE)
endif()

# Find OpenSSL
find_package(OpenSSL REQUIRED)
if(OPENSSL_FOUND)
    message(STATUS "OpenSSL found: ${OPENSSL_INCLUDE_DIR}")
    message(STATUS "OpenSSL version: ${OPENSSL_VERSION}")
else()
    message(FATAL_ERROR "OpenSSL not found. Please install OpenSSL and set OPENSSL_DIR environment variable.")
endif()

# Include directories
include_directories(${CMAKE_SOURCE_DIR}/include)
include_directories(${CMAKE_SOURCE_DIR}/third_party)
include_directories(${OPENSSL_INCLUDE_DIR})

# Source files
set(SOURCES
    src/main.cpp
    src/Logger.cpp
    src/FileAnalyzer.cpp
    src/GeminiClient.cpp
    src/CryptoEngine.cpp
    src/PolicyEngine.cpp
    src/ProtectedFileManager.cpp
    src/PolicyRulesEngine.cpp
    third_party/tinyxml2/tinyxml2.cpp
)

# Create executable
add_executable(SecureShareAdvisor ${SOURCES})

# Link libraries
target_link_libraries(SecureShareAdvisor
    PRIVATE OpenSSL::SSL OpenSSL::Crypto
    PRIVATE ws2_32 winhttp shlwapi
)

# Set output directory
set_target_properties(SecureShareAdvisor PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)

# For Debug builds
if(MSVC)
    target_compile_options(SecureShareAdvisor PRIVATE /W4 /WX-)
    
    # Enable debug symbols
    set_target_properties(SecureShareAdvisor PROPERTIES
        COMPILE_FLAGS "/Zi /Od"
        LINK_FLAGS "/DEBUG:FULL"
    )
endif()

# Print configuration
message(STATUS "===========================================")
message(STATUS "SecureShareAdvisor Build Configuration")
message(STATUS "===========================================")
message(STATUS "C++ Standard: ${CMAKE_CXX_STANDARD}")
message(STATUS "Build Type: ${CMAKE_BUILD_TYPE}")
message(STATUS "OpenSSL: ${OPENSSL_FOUND}")
message(STATUS "Output Directory: ${CMAKE_BINARY_DIR}/bin")
message(STATUS "===========================================")
