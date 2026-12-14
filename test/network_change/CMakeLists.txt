add_executable(NetworkChangeTest NetworkChangeTest.cpp)
target_include_directories(NetworkChangeTest PRIVATE ../../src)
target_link_libraries(NetworkChangeTest PRIVATE crosspoint_test_common GTest::gtest_main)
gtest_discover_tests(NetworkChangeTest)
