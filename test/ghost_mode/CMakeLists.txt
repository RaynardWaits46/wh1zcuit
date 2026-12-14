add_executable(GhostModeTest GhostModeTest.cpp)
target_include_directories(GhostModeTest PRIVATE ../../src)
target_link_libraries(GhostModeTest PRIVATE crosspoint_test_common GTest::gtest_main)
gtest_discover_tests(GhostModeTest)
