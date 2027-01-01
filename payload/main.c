/*
 * r6smenu launcher - ps5-payload-sdk payload that carries the converted module
 * (dist/r6smenu.so, produced by tools/sprx2so.py) and runs it IN THE PROCESS THE
 * ELF IS LOADED INTO.
 *
 * Flow: validate embedded blob -> write it to R6S_SO_PATH -> dlopen() (SDK rtld_so
 * loader: maps segments, applies relocations, binds imports by name through the
 * DT_NEEDED .sprx libs, runs init_array) -> dlsym("module_start") -> call it.
 *
 * Build-time inputs (set by the Makefile, no defaults on purpose):
 *   R6S_SO_FILE  absolute path of the .so to embed via .incbin
 *   R6S_SO_SIZE  exact size in bytes of that file (integrity check at run time)
 * Optional:
 *   R6S_SO_PATH              where the blob is written (default /data/r6smenu.so)
 *   R6S_RETURN_AFTER_START   return from main() after module_start instead of
 *                            blocking (only for loaders that hijack a live
 *                            process; the SDK crt exits the process when main
 *                            returns in a normal payload process, which would
 *                            kill the module's thread).
 */
#include <dlfcn.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#ifndef R6S_SO_FILE
#error R6S_SO_FILE must be defined (absolute path of the .so to embed)
#endif
#ifndef R6S_SO_SIZE
#error R6S_SO_SIZE must be defined (exact byte size of the embedded .so)
#endif
#ifndef R6S_SO_PATH
#define R6S_SO_PATH "/data/r6smenu.so"
#endif

__asm__(".section .rodata\n"
        ".balign 16\n"
        ".global r6s_so_start\n"
        "r6s_so_start:\n"
        ".incbin \"" R6S_SO_FILE "\"\n"
        ".global r6s_so_end\n"
        "r6s_so_end:\n"
        ".previous\n");

extern const uint8_t r6s_so_start[];
extern const uint8_t r6s_so_end[];

/* Elf64_Ehdr fields we check: e_type at +16, e_machine at +18. */
static int
blob_is_valid(void) {
  size_t size = (size_t)(r6s_so_end - r6s_so_start);
  uint16_t e_type, e_machine;

  if(size != (size_t)R6S_SO_SIZE) {
    printf("[r6smenu] embedded size %zu != expected %zu\n", size, (size_t)R6S_SO_SIZE);
    return 0;
  }
  if(size < 64 || memcmp(r6s_so_start, "\x7f" "ELF", 4) != 0) {
    puts("[r6smenu] embedded blob is not an ELF");
    return 0;
  }
  memcpy(&e_type, r6s_so_start + 16, 2);
  memcpy(&e_machine, r6s_so_start + 18, 2);
  if(e_type != 3 /* ET_DYN */ || e_machine != 62 /* EM_X86_64 */) {
    printf("[r6smenu] unexpected e_type=%u e_machine=%u\n", e_type, e_machine);
    return 0;
  }
  return 1;
}

static int
write_blob(const char *path) {
  size_t size = (size_t)(r6s_so_end - r6s_so_start);
  size_t off = 0;
  int fd;

  if((fd=open(path, O_WRONLY | O_CREAT | O_TRUNC, 0755)) < 0) {
    printf("[r6smenu] open(%s) failed\n", path);
    return -1;
  }
  while(off < size) {
    ssize_t n = write(fd, r6s_so_start + off, size - off);
    if(n <= 0) {
      printf("[r6smenu] write(%s) failed at offset %zu\n", path, off);
      close(fd);
      return -1;
    }
    off += (size_t)n;
  }
  if(close(fd)) {
    printf("[r6smenu] close(%s) failed\n", path);
    return -1;
  }
  return 0;
}

int
main(void) {
  int (*module_start)(size_t, const void*);
  void *h;
  int err;

  if(!blob_is_valid()) {
    return -1;
  }
  if(write_blob(R6S_SO_PATH)) {
    return -1;
  }
  if(!(h=dlopen(R6S_SO_PATH, RTLD_NOW))) {
    printf("[r6smenu] dlopen failed: %s\n", dlerror());
    return -1;
  }
  if(!(module_start=(int (*)(size_t, const void*))dlsym(h, "module_start"))) {
    printf("[r6smenu] dlsym(module_start) failed: %s\n", dlerror());
    return -1;
  }

  /* module_start ignores its arguments (see README: disassembly of RVA 0x2ae30) */
  err = module_start(0, 0);
  printf("[r6smenu] module_start returned %d\n", err);
  if(err) {
    return err;
  }

#ifndef R6S_RETURN_AFTER_START
  for(;;) {
    sleep(3600);
  }
#endif
  return 0;
}
