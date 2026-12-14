add_executable(TrackerDetectTest TrackerDetectTest.cpp)
target_include_directories(TrackerDetectTest PRIVATE ../../src)
target_link_libraries(TrackerDetectTest PRIVATE crosspoint_test_common GTest::gtest_main)
gtest_discover_tests(TrackerDetectTest)
