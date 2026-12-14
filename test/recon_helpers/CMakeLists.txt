add_executable(ReconHelpersTest ReconHelpersTest.cpp)
target_include_directories(ReconHelpersTest PRIVATE stubs ../../src)
target_link_libraries(ReconHelpersTest PRIVATE crosspoint_test_common GTest::gtest_main)
gtest_discover_tests(ReconHelpersTest)
