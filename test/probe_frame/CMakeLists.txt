add_executable(ProbeFrameTest ProbeFrameTest.cpp)
target_include_directories(ProbeFrameTest PRIVATE ../../src)
target_link_libraries(ProbeFrameTest PRIVATE crosspoint_test_common GTest::gtest_main)
gtest_discover_tests(ProbeFrameTest)
