# The valgrind constant-time test. It needs valgrind/memcheck.h, which the
# valgrind package installs. The core it tests has a declassify that tells
# valgrind which values are public.
find_path(VALGRIND_INCLUDE_DIR valgrind/memcheck.h REQUIRED)

pybbs_core_with(pybbs_core_ctime declassify_valgrind.cpp)
target_include_directories(pybbs_core_ctime SYSTEM PRIVATE "${VALGRIND_INCLUDE_DIR}")

add_executable(ctime_test ctime.cpp)
target_include_directories(ctime_test SYSTEM PRIVATE "${VALGRIND_INCLUDE_DIR}")
target_link_libraries(ctime_test PRIVATE pybbs_core_ctime pybbs_flags)
