# connector 单元/组件测试。测试目标名加 connector_ 前缀，避免与根 tests/ 冲突。
file(GLOB CONNECTOR_TEST_SOURCES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/*_test.cpp")

foreach(test_source IN LISTS CONNECTOR_TEST_SOURCES)
    get_filename_component(test_name "${test_source}" NAME_WE)
    set(test_target "connector_${test_name}")
    if(NOT TARGET ${test_target})
        add_executable(${test_target} "${test_source}")
        target_include_directories(${test_target} PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}
            ${CMAKE_CURRENT_SOURCE_DIR}/../src
        )
        target_link_libraries(${test_target} PRIVATE probe_connector)
        add_test(NAME ${test_target} COMMAND ${test_target})
        set_tests_properties(${test_target} PROPERTIES TIMEOUT 120)
    endif()
endforeach()
