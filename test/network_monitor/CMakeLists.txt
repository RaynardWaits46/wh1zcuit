add_executable(NetworkMonitorTest NetworkMonitorTest.cpp)
target_include_directories(NetworkMonitorTest PRIVATE ../../src)
target_link_libraries(NetworkMonitorTest PRIVATE crosspoint_test_common GTest::gtest_main)
gtest_discover_tests(NetworkMonitorTest)
