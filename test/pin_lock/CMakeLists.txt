add_executable(PinLockTest PinLockTest.cpp PinStoreTest.cpp)
target_include_directories(PinLockTest PRIVATE ../../src)
target_link_libraries(PinLockTest PRIVATE crosspoint_test_common GTest::gtest_main)
gtest_discover_tests(PinLockTest)
