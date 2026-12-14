add_executable(HostScanTest HostScanTest.cpp)
target_include_directories(HostScanTest PRIVATE ../../src)
target_link_libraries(HostScanTest PRIVATE crosspoint_test_common GTest::gtest_main)
gtest_discover_tests(HostScanTest)
