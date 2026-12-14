if(TARGET Varcha::varcha)
  return()
endif()
get_filename_component(_varcha_root "${CMAKE_CURRENT_LIST_DIR}/../../.." ABSOLUTE)
add_library(Varcha::varcha SHARED IMPORTED)
set_target_properties(Varcha::varcha PROPERTIES
  IMPORTED_LOCATION "${_varcha_root}/bin/varcha.dll"
  IMPORTED_IMPLIB "${_varcha_root}/lib/varcha.dll.lib"
  INTERFACE_INCLUDE_DIRECTORIES "${_varcha_root}/include")
add_library(Varcha::static STATIC IMPORTED)
set_target_properties(Varcha::static PROPERTIES
  IMPORTED_LOCATION "${_varcha_root}/lib/varcha.lib"
  INTERFACE_LINK_LIBRARIES "kernel32;ntdll;userenv;ws2_32;dbghelp;synchronization;msvcrt"
  INTERFACE_INCLUDE_DIRECTORIES "${_varcha_root}/include")
unset(_varcha_root)
