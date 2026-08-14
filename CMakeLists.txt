cmake_minimum_required(VERSION 3.16)
if(DEFINED ESP_PLATFORM AND ESP_PLATFORM EQUAL 1)
    set(EXTRA_COMPONENT_DIRS bootloader_components/bootloader_support)
    # Jade does its own payload CBOR (TinyCBOR) - only the UR transport
    # layer of the cUR component is needed
    set(UR_ENVELOPE_ONLY ON CACHE BOOL "" FORCE)
    include($ENV{IDF_PATH}/tools/cmake/project.cmake)
    idf_build_set_property(DEPENDENCIES_LOCK dependencies.lock.${IDF_TARGET})
    project(jade)
    idf_component_get_property(cbor_component espressif__cbor COMPONENT_LIB)
    target_compile_definitions(${cbor_component} PRIVATE CBOR_PARSER_MAX_RECURSIONS=20)
    # Jade scans a 220x220 crop, which k_quirc would measure the white level
    # over on a 3x3 grid - too coarse to follow a dim corner. Keep in step
    # with libjade/CMakeLists.txt.
    idf_component_get_property(k_quirc_component k_quirc COMPONENT_LIB)
    target_compile_definitions(${k_quirc_component} PRIVATE K_QUIRC_THRESHOLD_GRID=6)
    # k_quirc's flood-fill stack defaults to 8192 entries: 64KB of internal
    # RAM held for the whole scan, enough to leave the camera driver unable
    # to allocate its DMA buffer on Jade v1.0. The stack only has to follow
    # a finder pattern's ring, which in a 220x220 crop takes little over a
    # hundred entries. Keep in step with libjade/CMakeLists.txt.
    target_compile_definitions(${k_quirc_component} PRIVATE QUIRC_FLOOD_FILL_STACK=1024)
else()
    add_subdirectory(libjade)
endif()
