add_executable(PhoneTetherTest PhoneTetherTest.cpp)
target_include_directories(PhoneTetherTest PRIVATE ../../src)
target_link_libraries(PhoneTetherTest PRIVATE crosspoint_test_common GTest::gtest_main)
gtest_discover_tests(PhoneTetherTest)
