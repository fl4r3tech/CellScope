/* Part of tools/verification/check_bitflow.py: loads every register of a PPU from a
   block of memory, runs the instructions at codebuf and stores every register back.
   r13 holds the address of the block all the time, so the code under test may not use it. */
#include <asm/unistd.h>
/* struct ctx offsets */
#define GPR 0
#define FPR 256
#define VR 512
#define CR 1024
#define XER 1032
#define LR 1040
#define CTR 1048
#define VRSAVE 1056
#define HOST 1088
  .section ".opd","aw"
  .globl run_test
  .align 3
run_test: .quad .run_test,.TOC.@tocbase,0
  .section ".text.rwx","awx",@progbits
  .globl .run_test
.run_test:
  mflr 0
  std 0,16(1)
  addi 4,3,HOST
  .irp r,1,2,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
  std \r,8*\r(4)
  .endr
  mfcr 0
  std 0,0(4)
  .set i,14
  .rept 18
  stfd i,(256+8*i)(4)
  .set i,i+1
  .endr
  li 5,-1
  mtspr 256,5
  addi 6,4,512
  .irp r,20,21,22,23,24,25,26,27,28,29,30,31
  stvx \r,0,6
  addi 6,6,16
  .endr
  mr 13,3
  .irp n,6,7,0,1,2,3,4,5  /* no float exceptions left on by the case before: the enables first */
  mtfsfi \n,0
  .endr
  addi 4,13,VR
  .irp r,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
  lvx \r,0,4
  addi 4,4,16
  .endr
  .irp r,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
  lfd \r,(FPR+8*\r)(13)
  .endr
  lwz 0,VRSAVE(13)
  mtspr 256,0
  ld 0,CTR(13)
  mtctr 0
  ld 0,LR(13)
  mtlr 0
  lwz 0,XER(13)
  mtxer 0
  lwz 0,CR(13)
  mtcrf 255,0
  .irp r,0,1,2,3,4,5,6,7,8,9,10,11,12,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
  ld \r,(8*\r)(13)
  .endr
  b codebuf
  .globl save_state
save_state:
  .irp r,0,1,2,3,4,5,6,7,8,9,10,11,12,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
  std \r,(8*\r)(13)
  .endr
  mfcr 0
  stw 0,CR(13)
  mfxer 0
  stw 0,XER(13)
  mflr 0
  std 0,LR(13)
  mfctr 0
  std 0,CTR(13)
  mfspr 0,256
  stw 0,VRSAVE(13)
  li 5,-1
  mtspr 256,5
  .irp r,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
  stfd \r,(FPR+8*\r)(13)
  .endr
  addi 4,13,VR
  .irp r,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
  stvx \r,0,4
  addi 4,4,16
  .endr
  li 3,0
  b restore
  .globl fault_state
fault_state:
  li 3,1
restore:
  addi 4,13,HOST
  addi 6,4,512
  .irp r,20,21,22,23,24,25,26,27,28,29,30,31
  lvx \r,0,6
  addi 6,6,16
  .endr
  .set i,14
  .rept 18
  lfd i,(256+8*i)(4)
  .set i,i+1
  .endr
  ld 0,0(4)
  mtcrf 255,0
  .irp r,1,2,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,13
  ld \r,8*\r(4)
  .endr
  ld 0,16(1)
  mtlr 0
  blr
  .globl codebuf
  .align 7
codebuf:
  .space 4096
  .section .note.GNU-stack,"",@progbits
