$(call add-hdrs,fd_vm_base.h fd_vm.h fd_vm_private.h fd_vm_trjitt.h fd_vm_call.h fd_vm_gpu.h fd_vm_memfd.h fd_vm_jitcode.h fd_vm_taint.h) # FIXME: PRIVATE TEMPORARILY HERE DUE TO SOME MESSINESS IN FD_VM_SYSCALL.H
$(call add-objs,fd_vm fd_vm_interp fd_vm_trace fd_vm_trjitt fd_vm_gpu fd_vm_memfd fd_vm_jitcode fd_vm_taint,fd_flamenco)
$(OBJDIR)/obj/flamenco/vm/fd_vm_interp.o: CFLAGS+=-falign-loops=64

ifdef FD_HAS_HOSTED
$(call add-hdrs,test_vm_util.h)
$(call add-objs,test_vm_util,fd_flamenco_test)

$(call make-unit-test,test_vm_interp,test_vm_interp,fd_flamenco_test fd_flamenco fd_ballet fd_util fd_disco,$(BLST_LIBS))
$(call run-unit-test,test_vm_interp)

$(call make-unit-test,test_vm_trjitt,test_vm_trjitt,fd_flamenco_test fd_flamenco fd_ballet fd_util fd_disco,$(BLST_LIBS))
$(call run-unit-test,test_vm_trjitt)

$(call make-unit-test,test_vm_jitcode,test_vm_jitcode,fd_flamenco fd_ballet fd_util)
$(call run-unit-test,test_vm_jitcode)

$(call make-unit-test,test_vm_taint,test_vm_taint,fd_flamenco fd_ballet fd_util,$(BLST_LIBS))
$(call run-unit-test,test_vm_taint)

$(call make-unit-test,test_vm_gpu,test_vm_gpu,fd_flamenco_test fd_flamenco fd_tango fd_ballet fd_util fd_disco,$(BLST_LIBS))
$(call run-unit-test,test_vm_gpu)

$(call make-unit-test,test_vm_memfd,test_vm_memfd,fd_flamenco_test fd_flamenco fd_ballet fd_util fd_disco,$(BLST_LIBS))
$(call run-unit-test,test_vm_memfd)

$(call make-unit-test,test_sandbox_tile_exec,test_sandbox_tile_exec,fd_flamenco_test fd_flamenco fd_ballet fd_util fd_disco,$(BLST_LIBS))
$(call run-unit-test,test_sandbox_tile_exec)

$(call make-unit-test,test_vm_base,test_vm_base,fd_flamenco fd_ballet fd_util)
$(call run-unit-test,test_vm_base)

$(call make-unit-test,test_vm_instr,test_vm_instr,fd_flamenco fd_ballet fd_util,$(BLST_LIBS))
$(call run-unit-test,test_vm_instr)

$(call make-unit-test,test_pointer_chase,test_pointer_chase,fd_util)
$(call run-unit-test,test_pointer_chase)
endif
