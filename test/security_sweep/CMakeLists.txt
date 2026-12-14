add_executable(SecuritySweepTest SecuritySweepTest.cpp)
target_include_directories(SecuritySweepTest PRIVATE ../../src)
target_link_libraries(SecuritySweepTest PRIVATE crosspoint_test_common GTest::gtest_main)
gtest_discover_tests(SecuritySweepTest)
