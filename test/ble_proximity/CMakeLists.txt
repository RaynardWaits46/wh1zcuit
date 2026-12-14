add_executable(BleProximityTest BleProximityTest.cpp)
target_include_directories(BleProximityTest PRIVATE ../../src)
target_link_libraries(BleProximityTest PRIVATE crosspoint_test_common GTest::gtest_main)
gtest_discover_tests(BleProximityTest)
