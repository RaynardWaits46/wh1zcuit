add_executable(ApPasswordTest ApPasswordTest.cpp)
target_include_directories(ApPasswordTest PRIVATE ../../src)
target_link_libraries(ApPasswordTest PRIVATE crosspoint_test_common GTest::gtest_main)
gtest_discover_tests(ApPasswordTest)
