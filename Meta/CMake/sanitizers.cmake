if ((ENABLE_ADDRESS_SANITIZER AND ENABLE_MEMORY_SANITIZER)
    OR (ENABLE_ADDRESS_SANITIZER AND ENABLE_THREAD_SANITIZER)
    OR (ENABLE_MEMORY_SANITIZER AND ENABLE_THREAD_SANITIZER))
    message(FATAL_ERROR "AddressSanitizer, MemorySanitizer, and ThreadSanitizer cannot be enabled together")
endif()

function(get_clang_resource_dir result_dir)
    execute_process(COMMAND ${CMAKE_CXX_COMPILER} -print-resource-dir
        OUTPUT_VARIABLE CLANG_RESOURCE_DIR OUTPUT_STRIP_TRAILING_WHITESPACE
    )
    file(TO_CMAKE_PATH "${CLANG_RESOURCE_DIR}" CLANG_RESOURCE_DIR)
    set(${result_dir} "${CLANG_RESOURCE_DIR}" PARENT_SCOPE)
endfunction()

if (WIN32 AND CMAKE_CXX_COMPILER_ID MATCHES "Clang$")
    if (CMAKE_SYSTEM_PROCESSOR MATCHES "^(ARM64|arm64|aarch64|AARCH64)$")
        set(LADYBIRD_WINDOWS_CLANG_RT_ARCH "aarch64")
    else()
        set(LADYBIRD_WINDOWS_CLANG_RT_ARCH "x86_64")
    endif()
endif()

if (ENABLE_ADDRESS_SANITIZER)
    if (WIN32 AND CMAKE_CXX_COMPILER_ID MATCHES "Clang$")
        add_cxx_compile_options(-fsanitize=address /clang:-fno-omit-frame-pointer)
        # Prevent MSVC STL /failifmismatch errors on annotate_string/annotate_vector when linking against
        # non-ASAN vcpkg libraries (e.g. ICU, Skia) across AK, LibUnicode, and LibGfx.
        add_compile_definitions(_DISABLE_STRING_ANNOTATION _DISABLE_VECTOR_ANNOTATION)
        link_libraries(
            "clang_rt.asan_dynamic-${LADYBIRD_WINDOWS_CLANG_RT_ARCH}.lib"
            "-wholearchive:clang_rt.asan_dynamic_runtime_thunk-${LADYBIRD_WINDOWS_CLANG_RT_ARCH}.lib"
        )
        get_clang_resource_dir(CLANG_RESOURCE_DIR)
        file(COPY "${CLANG_RESOURCE_DIR}/lib/windows/clang_rt.asan_dynamic-${LADYBIRD_WINDOWS_CLANG_RT_ARCH}.dll" DESTINATION "${CMAKE_BINARY_DIR}/bin")
    else()
        add_cxx_compile_options(-fsanitize=address -fno-omit-frame-pointer)
        add_cxx_link_options(-fsanitize=address)
    endif()
endif()

if (ENABLE_MEMORY_SANITIZER)
    add_cxx_compile_options(-fsanitize=memory -fsanitize-memory-track-origins -fno-omit-frame-pointer)
    add_cxx_link_options(-fsanitize=memory -fsanitize-memory-track-origins)
endif()

if (ENABLE_THREAD_SANITIZER)
    add_cxx_compile_options(-fsanitize=thread -fno-omit-frame-pointer)
    add_cxx_link_options(-fsanitize=thread)
endif()

if (ENABLE_UNDEFINED_SANITIZER)
    if (WIN32 AND CMAKE_CXX_COMPILER_ID MATCHES "Clang$")
        add_cxx_compile_options(-fsanitize=undefined)
        link_libraries(
            "clang_rt.ubsan_standalone-${LADYBIRD_WINDOWS_CLANG_RT_ARCH}.lib"
            "clang_rt.ubsan_standalone_cxx-${LADYBIRD_WINDOWS_CLANG_RT_ARCH}.lib"
        )
    else()
        add_cxx_compile_options(-fsanitize=undefined -fno-omit-frame-pointer)
        if (UNDEFINED_BEHAVIOR_IS_FATAL)
            add_cxx_compile_options(-fno-sanitize-recover=undefined)
        endif()
        if (APPLE AND CMAKE_CXX_COMPILER_ID MATCHES "Clang$")
            add_cxx_compile_options(-fno-sanitize=function)
        endif()
        # The LibJS runtime keeps its own class pointer where a C++ cell has its vtable pointer, so vptr checks misfire
        # wherever one of its cells is handled as a GC::Cell.
        add_cxx_compile_options(-fno-sanitize=vptr)
        add_cxx_link_options(-fsanitize=undefined)
    endif()
endif()
