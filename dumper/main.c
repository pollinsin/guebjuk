/*
 * r6s_dump - ps5-payload-sdk payload: dump the main module image of a RUNNING
 * game from memory (already decrypted there) to /data/r6s_dump/.
 *
 * Nothing build-specific is hard-coded. Inputs (compile-time, override with
 * EXTRA_CFLAGS=-D...):
 *   DUMP_TITLE_ID   title id to look for           (default "PPSA01396")
 *   DUMP_OUT_DIR    output directory               (default "/data/r6s_dump")
 *   DUMP_MAX_BYTES  safety cap for the image       (default 1 GiB)
 *
 * Outputs:
 *   main_module.bin  raw bytes from module base; unreadable 0x4000 pages are
 *                    zero-filled and listed in meta.txt (so "0" never hides
 *                    "unreadable")
 *   vmmap.txt        whole VM map of the process: start end prot path  (RUNTIME VA)
 *   meta.txt         pid, title id, base VA, dumped size, failed pages
 *   param.json       raw copy of the first readable candidate path (UNVERIFIED
 *                    candidates; no parsing) so the game version can be checked
 *
 * The base VA is a runtime address: it changes every launch. Offsets derived
 * later are RVA = VA - base, always relative to the base in meta.txt.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/user.h>
#include <stdarg.h>
#include <unistd.h>

#include <ps5/kernel.h>
#include <ps5/mdbg.h>

#ifndef DUMP_TITLE_ID
#define DUMP_TITLE_ID "PPSA01396"
#endif
#ifndef DUMP_OUT_DIR
#define DUMP_OUT_DIR "/data/r6s_dump"
#endif
#ifndef DUMP_MAX_BYTES
#define DUMP_MAX_BYTES (1ULL << 30)
#endif
#define CHUNK 0x4000u

typedef struct app_info {
  uint32_t app_id;
  uint64_t unknown1;
  uint32_t app_type;
  char     title_id[10];
  char     unknown2[0x3c];
} app_info_t;

int sceKernelGetAppInfo(pid_t pid, app_info_t *info);

/* Same call/struct as the SDK's samples/notify: on-screen console notification. */
typedef struct notify_request {
  char useless1[45];
  char message[3075];
} notify_request_t;

int sceKernelSendNotificationRequest(int, notify_request_t*, size_t, int);

static void
notify(const char *msg) {
  notify_request_t req;
  memset(&req, 0, sizeof req);
  strncpy(req.message, msg, sizeof req.message - 1);
  sceKernelSendNotificationRequest(0, &req, sizeof req, 0);
}

/* Candidates only: none of these paths is verified. The first that opens wins. */
static const char *param_candidates[] = {
  "/user/app/" DUMP_TITLE_ID "/sce_sys/param.json",
  "/system_data/priv/appmeta/" DUMP_TITLE_ID "/param.json",
  "/user/appmeta/" DUMP_TITLE_ID "/param.json",
  0
};

/* Log to stdout AND to DUMP_OUT_DIR/log.txt (append, flushed) so the log survives
 * loaders that do not show stdout. */
static void
say(const char *fmt, ...) {
  char line[512];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(line, sizeof line, fmt, ap);
  va_end(ap);
  fputs(line, stdout);
  fflush(stdout);
  mkdir(DUMP_OUT_DIR, 0777);
  /* on-screen only for start, result and errors (not every step) */
  if(strstr(line, "start:") || strstr(line, "done:") || strstr(line, "failed") ||
     strstr(line, "not running") || strstr(line, "refusing") || strstr(line, "returned 0")) {
    notify(line);
  }
  FILE *f = fopen(DUMP_OUT_DIR "/log.txt", "a");
  if(f) {
    fputs(line, f);
    fclose(f);
  }
}

static pid_t
find_pid(void) {
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0};
  app_info_t ai;
  size_t sz = 0;
  pid_t found = -1;
  char *buf;

  if(sysctl(mib, 4, NULL, &sz, NULL, 0) || !(buf=malloc(sz))) {
    say("%s failed: errno %d\n", "sysctl(KERN_PROC_PROC)", errno);
    return -1;
  }
  if(sysctl(mib, 4, buf, &sz, NULL, 0)) {
    say("%s failed: errno %d\n", "sysctl(KERN_PROC_PROC)", errno);
    free(buf);
    return -1;
  }
  for(char *p=buf; p<buf+sz;) {
    struct kinfo_proc *ki = (struct kinfo_proc*)p;
    p += ki->ki_structsize;
    memset(&ai, 0, sizeof ai);
    if(sceKernelGetAppInfo(ki->ki_pid, &ai)) {
      continue;
    }
    if(!strncmp(ai.title_id, DUMP_TITLE_ID, sizeof ai.title_id)) {
      found = ki->ki_pid;
      break;
    }
  }
  free(buf);
  return found;
}

static void
copy_param(const char *dir) {
  char out[256], data[0x4000];
  for(int i=0; param_candidates[i]; i++) {
    int in = open(param_candidates[i], O_RDONLY);
    if(in < 0) {
      continue;
    }
    ssize_t n = read(in, data, sizeof data);
    close(in);
    if(n <= 0) {
      continue;
    }
    snprintf(out, sizeof out, "%s/param.json", dir);
    int o = open(out, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if(o >= 0) {
      write(o, data, (size_t)n);
      close(o);
      say("param.json copied from candidate %s\n", param_candidates[i]);
      return;
    }
  }
  say("%s\n", "param.json: no candidate path readable (version must be confirmed another way)");
}

int
main(void) {
  char path[256];
  say("r6s_dump start: title %s, out %s\n", DUMP_TITLE_ID, DUMP_OUT_DIR);
  pid_t pid = find_pid();
  if(pid < 0) {
    say("title %s not running - start the game first\n", DUMP_TITLE_ID);
    return -1;
  }

  uintptr_t base = (uintptr_t)kernel_dynlib_mapbase_addr(pid, 0x0); /* handle 0 = main module (as used by elfldr.c) */
  if(!base) {
    say("pid %d: kernel_dynlib_mapbase_addr(0) returned 0\n", pid);
    return -1;
  }

  mkdir(DUMP_OUT_DIR, 0777);

  /* VM map (RUNTIME VA) */
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_VMMAP, pid};
  size_t vsz = 0;
  char *vbuf = 0;
  uintptr_t img_end = 0;
  char base_path[sizeof(((struct kinfo_vmentry*)0)->kve_path)] = "";
  int have_vmmap = !sysctl(mib, 4, NULL, &vsz, NULL, 0) && (vbuf=malloc(vsz + (vsz>>3)));
  if(have_vmmap) {
    vsz += vsz >> 3;
    have_vmmap = !sysctl(mib, 4, vbuf, &vsz, NULL, 0);
  }
  if(!have_vmmap) {
    say("vmmap sysctl failed (errno %d): image size unknown, refusing to guess\n", errno);
    return -1;
  }
  snprintf(path, sizeof path, "%s/vmmap.txt", DUMP_OUT_DIR);
  FILE *vf = fopen(path, "w");
  int in_img = 0;
  for(char *p=vbuf; p<vbuf+vsz;) {
    struct kinfo_vmentry *e = (struct kinfo_vmentry*)p;
    p += e->kve_structsize;
    if(vf) {
      fprintf(vf, "%016lx %016lx %c%c%c %s\n", (unsigned long)e->kve_start, (unsigned long)e->kve_end,
              (e->kve_protection & 1) ? 'r' : '-', (e->kve_protection & 2) ? 'w' : '-',
              (e->kve_protection & 4) ? 'x' : '-', e->kve_path);
    }
    if(!in_img && e->kve_start <= base && base < e->kve_end) {
      in_img = 1;
      img_end = e->kve_end;
      strncpy(base_path, e->kve_path, sizeof base_path - 1);
    } else if(in_img == 1 && e->kve_start == img_end && !strcmp(e->kve_path, base_path) &&
              (e->kve_end - base) <= DUMP_MAX_BYTES) {
      img_end = e->kve_end;   /* contiguous entry with the same path */
    } else if(in_img == 1) {
      in_img = 2;
    }
  }
  if(vf) {
    fclose(vf);
  }
  free(vbuf);
  if(!img_end || img_end <= base) {
    say("%s\n", "base VA not found in vmmap: refusing to guess a size");
    return -1;
  }
  size_t size = img_end - base;
  say("pid %d base %#lx size %#zx (vmmap path '%s')\n", pid, (unsigned long)base, size, base_path);

  snprintf(path, sizeof path, "%s/main_module.bin", DUMP_OUT_DIR);
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if(fd < 0) {
    say("%s failed: errno %d\n", "open main_module.bin", errno);
    return -1;
  }
  snprintf(path, sizeof path, "%s/meta.txt", DUMP_OUT_DIR);
  FILE *mf = fopen(path, "w");
  if(!mf) {
    say("%s failed: errno %d\n", "open meta.txt", errno);
    return -1;
  }
  fprintf(mf, "title_id=%s\npid=%d\nbase_va=%#lx (runtime VA, changes per launch)\nsize=%#zx\n"
              "vmmap_path=%s\nfailed_pages_rva (0x%x each, zero-filled in main_module.bin):\n",
          DUMP_TITLE_ID, pid, (unsigned long)base, size, base_path, CHUNK);

  static uint8_t buf[CHUNK];
  size_t failed = 0;
  for(size_t off=0; off<size; off+=CHUNK) {
    size_t n = size - off < CHUNK ? size - off : CHUNK;
    if(mdbg_copyout(pid, (intptr_t)(base + off), buf, n)) {
      memset(buf, 0, n);
      fprintf(mf, "%#zx\n", off);
      failed++;
    }
    if(write(fd, buf, n) != (ssize_t)n) {
      say("%s failed: errno %d\n", "write main_module.bin", errno);
      return -1;
    }
  }
  close(fd);
  fprintf(mf, "failed_pages=%zu of %zu\n", failed, (size + CHUNK - 1) / CHUNK);
  fclose(mf);
  copy_param(DUMP_OUT_DIR);

  say("done: %s (%zu unreadable page(s), see meta.txt)\n", DUMP_OUT_DIR, failed);
  return 0;
}
