# ---- vcpkg toolchain (needed so find_package can see cryptopp) ----
set(CMAKE_TOOLCHAIN_FILE "C:/vcpkg/scripts/buildsystems/vcpkg.cmake" CACHE FILEPATH "")
set(VCPKG_TARGET_TRIPLET "x64-windows" CACHE STRING "")

cmake_minimum_required(VERSION 3.21)
project(CryptoApp VERSION 0.1 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# We build the UI in code (no .ui processing needed)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
set(CMAKE_AUTOUIC OFF)

# ---- Qt ----
find_package(QT NAMES Qt6 REQUIRED COMPONENTS Widgets)
find_package(Qt6 REQUIRED COMPONENTS Widgets)

# ---- Crypto++ via vcpkg ----
find_package(cryptopp CONFIG REQUIRED)

# ---- Target ----
qt_add_executable(CryptoApp
    main.cpp
    mainwindow.cpp
    mainwindow.h
)

target_link_libraries(CryptoApp PRIVATE
    Qt6::Widgets
    cryptopp::cryptopp
)

set_target_properties(CryptoApp PROPERTIES
    WIN32_EXECUTABLE TRUE
)
