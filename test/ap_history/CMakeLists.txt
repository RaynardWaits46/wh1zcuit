add_executable(ApHistoryTest ApHistoryTest.cpp)
target_include_directories(ApHistoryTest PRIVATE ../../src)
target_link_libraries(ApHistoryTest PRIVATE crosspoint_test_common GTest::gtest_main)
gtest_discover_tests(ApHistoryTest)
