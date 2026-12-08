# Crow v1.3.0.0: one WebSocket write at a time.
#
# `send_text` posts each frame to the connection's io_context, where
# `send_data_impl` appends it to `write_buffers_` and calls `do_write`.
# `do_write` swapped `write_buffers_` into `sending_buffers_` whether or
# not an earlier `async_write` was still sending from them: two frames
# sent faster than the socket drains (a run's lines, a terminal's
# output) were sent twice, out of order, or from freed strings. The
# fix is the guard upstream has since added: while a write is in
# flight, new frames wait in `write_buffers_`, and the write's
# completion handler sends them.
#
# Run as the FetchContent PATCH_COMMAND, in Crow's source directory.
# Idempotent; a Crow whose line is not the one this expects stops the
# configure rather than building without the fix.
set(_file include/crow/websocket.h)
file(READ ${_file} _text)
set(_old "if (write_buffers_.empty()) return;")
set(_new "if (write_buffers_.empty() || !sending_buffers_.empty()) return;")
string(FIND "${_text}" "${_new}" _done)
if(_done GREATER -1)
  return()
endif()
string(FIND "${_text}" "${_old}" _at)
if(_at EQUAL -1)
  message(FATAL_ERROR
    "crow_ws_write.cmake: ${_file} has no `${_old}`: this Crow is not "
    "the one the patch was written for; check its do_write by hand")
endif()
string(REPLACE "${_old}" "${_new}" _text "${_text}")
file(WRITE ${_file} "${_text}")
