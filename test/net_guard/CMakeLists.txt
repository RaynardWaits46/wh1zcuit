add_executable(NetGuardTest NetGuardTest.cpp)
target_include_directories(NetGuardTest PRIVATE ../../src)
target_link_libraries(NetGuardTest PRIVATE crosspoint_test_common GTest::gtest_main)
gtest_discover_tests(NetGuardTest)
