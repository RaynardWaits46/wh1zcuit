add_executable(BleSpamPayloadTest BleSpamPayloadTest.cpp)
target_include_directories(BleSpamPayloadTest PRIVATE ../../src/activities/apps/offense)
target_link_libraries(BleSpamPayloadTest PRIVATE crosspoint_test_common GTest::gtest_main)
gtest_discover_tests(BleSpamPayloadTest)
