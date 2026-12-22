ifdef FD_HAS_HOSTED
$(call add-hdrs,fd_jit_tile.h)
$(call add-objs,fd_jit_tile fd_jit_attach,fd_discof)
endif
