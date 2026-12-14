add_executable(CardFilesTest CardFilesTest.cpp)
target_include_directories(CardFilesTest PRIVATE ../../src)
target_link_libraries(CardFilesTest PRIVATE crosspoint_test_common GTest::gtest_main)
gtest_discover_tests(CardFilesTest)
