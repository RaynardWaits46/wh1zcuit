add_executable(PerimeterWatchTest PerimeterWatchTest.cpp)
target_include_directories(PerimeterWatchTest PRIVATE ../../src)
target_link_libraries(PerimeterWatchTest PRIVATE crosspoint_test_common GTest::gtest_main)
gtest_discover_tests(PerimeterWatchTest)
