add_executable(ReconPromiscuousTest ReconPromiscuousTest.cpp)
target_include_directories(ReconPromiscuousTest PRIVATE ../../src)
target_link_libraries(ReconPromiscuousTest PRIVATE crosspoint_test_common GTest::gtest_main)
gtest_discover_tests(ReconPromiscuousTest)
