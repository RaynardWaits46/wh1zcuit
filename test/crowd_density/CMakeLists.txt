add_executable(CrowdDensityTest CrowdDensityTest.cpp)
target_include_directories(CrowdDensityTest PRIVATE ../../src)
target_link_libraries(CrowdDensityTest PRIVATE crosspoint_test_common GTest::gtest_main)
gtest_discover_tests(CrowdDensityTest)
