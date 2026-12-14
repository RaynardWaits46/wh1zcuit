add_executable(WardrivingTest WardrivingTest.cpp)
target_include_directories(WardrivingTest PRIVATE ../../src)
target_link_libraries(WardrivingTest PRIVATE crosspoint_test_common GTest::gtest_main)
gtest_discover_tests(WardrivingTest)
