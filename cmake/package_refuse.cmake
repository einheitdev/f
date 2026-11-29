# Run by CPack before packaging a tree that was not configured with
# prefix /usr (cmake/package.cmake). A .deb from it would install
# binaries whose compiled-in paths point somewhere else.
message(FATAL_ERROR
  "this build was not configured with CMAKE_INSTALL_PREFIX=/usr, so "
  "its package would not match its binaries. Package from the release "
  "preset: cmake --preset release && cmake --build --preset release")
