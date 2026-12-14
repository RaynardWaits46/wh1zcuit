add_executable(ReconCsvTest ReconCsvTest.cpp)
target_include_directories(ReconCsvTest PRIVATE ../../src)
target_link_libraries(ReconCsvTest PRIVATE crosspoint_test_common GTest::gtest_main)
gtest_discover_tests(ReconCsvTest)
