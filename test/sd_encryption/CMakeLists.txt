add_executable(SdEncryptionTest SdEncryptionTest.cpp)
target_include_directories(SdEncryptionTest PRIVATE ../../src)
target_link_libraries(SdEncryptionTest PRIVATE crosspoint_test_common GTest::gtest_main)
gtest_discover_tests(SdEncryptionTest)

find_package(MbedTLS 3.6 QUIET CONFIG)
if(NOT TARGET MbedTLS::mbedcrypto)
  include(FetchContent)
  set(ENABLE_PROGRAMS OFF)
  set(ENABLE_TESTING OFF)
  FetchContent_Declare(vault_mbedtls
    URL https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.2/mbedtls-3.6.2.tar.bz2
    URL_HASH SHA256=8b54fb9bcf4d5a7078028e0520acddefb7900b3e66fec7f7175bb5b7d85ccdca)
  FetchContent_MakeAvailable(vault_mbedtls)
endif()
target_sources(SdEncryptionTest PRIVATE SdVaultCryptoTest.cpp)
target_link_libraries(SdEncryptionTest PRIVATE MbedTLS::mbedcrypto)
