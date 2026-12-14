cmake_minimum_required(VERSION 3.20)
project(VarchaConsumer LANGUAGES C CXX)
find_package(Varcha CONFIG REQUIRED)
enable_testing()
add_executable(c_client client.c)
target_link_libraries(c_client PRIVATE Varcha::varcha)
if(WIN32)
  # An upgraded SDK can change the DLL without relinking the example.
  add_custom_target(varcha_example_runtime
    COMMAND ${CMAKE_COMMAND} -E make_directory "$<TARGET_FILE_DIR:c_client>"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
      "$<TARGET_FILE:Varcha::varcha>" "$<TARGET_FILE_DIR:c_client>"
    VERBATIM)
  add_dependencies(c_client varcha_example_runtime)
endif()
add_executable(cpp_client client.cpp)
target_compile_features(cpp_client PRIVATE cxx_std_17)
target_link_libraries(cpp_client PRIVATE Varcha::static)
set(parity_file "${CMAKE_CURRENT_SOURCE_DIR}/parity.psv")
set(profile_bits "${CMAKE_CURRENT_SOURCE_DIR}/profile-bits.csv")
add_test(NAME shared_c COMMAND c_client "${parity_file}" "${profile_bits}")
add_test(NAME static_cpp COMMAND cpp_client "${parity_file}" "${profile_bits}")
