if(TARGET Varcha::varcha)
  return()
endif()
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR
   NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(@VARCHA_PROCESSORS@)$" OR
   (DEFINED CMAKE_SIZEOF_VOID_P AND NOT CMAKE_SIZEOF_VOID_P EQUAL 8))
  set(Varcha_FOUND FALSE)
  set(Varcha_NOT_FOUND_MESSAGE "This Varcha SDK requires Linux @VARCHA_CPU@ with glibc")
  return()
endif()
get_filename_component(_varcha_root "${CMAKE_CURRENT_LIST_DIR}/../../.." ABSOLUTE)
add_library(Varcha::varcha SHARED IMPORTED)
set_target_properties(Varcha::varcha PROPERTIES
  IMPORTED_LOCATION "${_varcha_root}/lib/libvarcha.so"
  IMPORTED_NO_SONAME TRUE
  INTERFACE_INCLUDE_DIRECTORIES "${_varcha_root}/include")
add_library(Varcha::static STATIC IMPORTED)
set_target_properties(Varcha::static PROPERTIES
  IMPORTED_LOCATION "${_varcha_root}/lib/libvarcha.a"
  INTERFACE_LINK_LIBRARIES "gcc_s;util;rt;pthread;m;dl;c"
  INTERFACE_INCLUDE_DIRECTORIES "${_varcha_root}/include")
unset(_varcha_root)
