add_executable(CipherTest CipherTest.cpp)
target_include_directories(CipherTest PRIVATE ../../src)
target_link_libraries(CipherTest PRIVATE crosspoint_test_common GTest::gtest_main)
gtest_discover_tests(CipherTest)
