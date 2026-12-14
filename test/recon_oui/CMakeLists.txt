add_executable(ReconOuiTest ReconOuiTest.cpp ../../src/activities/apps/recon/ReconOui.cpp)
target_include_directories(ReconOuiTest PRIVATE ../../src/activities/apps/recon)
target_link_libraries(ReconOuiTest PRIVATE crosspoint_test_common GTest::gtest_main)
gtest_discover_tests(ReconOuiTest)
