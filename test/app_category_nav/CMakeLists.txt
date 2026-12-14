add_executable(AppCategoryNavTest AppCategoryNavTest.cpp)
target_include_directories(AppCategoryNavTest PRIVATE ../../src)
target_link_libraries(AppCategoryNavTest PRIVATE crosspoint_test_common GTest::gtest_main)
gtest_discover_tests(AppCategoryNavTest)
