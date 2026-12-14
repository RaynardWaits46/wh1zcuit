add_executable(BleFormatTest BleFormatTest.cpp)
target_include_directories(BleFormatTest PRIVATE ../../src)
target_link_libraries(BleFormatTest PRIVATE crosspoint_test_common GTest::gtest_main)
gtest_discover_tests(BleFormatTest)
