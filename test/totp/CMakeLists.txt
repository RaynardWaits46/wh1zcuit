add_executable(TotpTest TotpTest.cpp TotpStoreTest.cpp)
target_include_directories(TotpTest PRIVATE ../../src)
target_link_libraries(TotpTest PRIVATE crosspoint_test_common GTest::gtest_main)
gtest_discover_tests(TotpTest)
