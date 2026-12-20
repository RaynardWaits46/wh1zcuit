add_executable(CaptivePortalLogicTest CaptivePortalLogicTest.cpp)
target_include_directories(CaptivePortalLogicTest PRIVATE ../../src/activities/apps/offense ../../src/activities/apps/recon)
target_link_libraries(CaptivePortalLogicTest PRIVATE crosspoint_test_common GTest::gtest_main)
gtest_discover_tests(CaptivePortalLogicTest)
