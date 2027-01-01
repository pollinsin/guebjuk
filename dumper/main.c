/*
 * r6s_dump v6 - ps5-payload-sdk payload: dump the main module of a RUNNING game
 * from memory to /data/r6s_dump/ (falls back to USB / /tmp, see out_candidates).
 *
 * Facts this version is built on (all taken from a user-supplied log of another
 * tool run on firmware 0x14420001 with PPSA01396 running, r6s_find_target.log):
 *   - app-info title_id came back as "01396" (the 4-char "PPSA" prefix is not at
 *     the offset the SDK sample struct assumes)  -> match the id anywhere in the
 *     app-info buffer, full or without prefix, and log the raw bytes.
 *   - kernel_dynlib_handle(pid,"eboot.bin") = 0 and kernel_dynlib_mapbase_addr(pid,0)
 *     equals the start of the first vmmap entry.
 *   - every vmmap path is empty -> the image is the chain of entries that touch
 *     each other (start == previous end) beginning at the base.
 *   - the text entry is prot=0x4 (execute-only); a plain read returned all zeros
 *     with rc=0. So execute-only entries are temporarily made readable with
 *     kernel_mprotect(prot|PROT_READ), read, and restored to the original prot.
 *
 * Inputs (compile-time): DUMP_TITLE_ID (default "PPSA01396"), DUMP_OUT_DIR
 * (default "/data/r6s_dump"), DUMP_MAX_BYTES (default 1 GiB).
 * Outputs: main_module.bin (offset in file == RVA from base), vmmap.txt,
 * meta.txt (per-region table, zero-page counts), log.txt, param.json.
 * All VAs are runtime addresses (change per launch); RVA = VA - base_va.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/user.h>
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
#define MAX_REGIONS 64

typedef struct app_info {
  uint32_t app_id;
  uint64_t unknown1;
  uint32_t app_type;
  char     title_id[10];
  char     unknown2[0x3c];
} app_info_t;

int sceKernelGetAppInfo(pid_t pid, app_info_t *info);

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

/* Output dir is chosen at runtime: first candidate where mkdir + creating a file works.
 * errno of each failed candidate is kept and shown in the notification. */
static const char *out_candidates[] = {
  DUMP_OUT_DIR, "/mnt/usb0/r6s_dump", "/mnt/usb1/r6s_dump", "/tmp/r6s_dump", 0
};
static char outdir[64];
static char pathbuf[4][96];
static int pathi;

static const char *
P(const char *name) {
  char *b = pathbuf[pathi++ & 3];
  snprintf(b, 96, "%s/%s", outdir, name);
  return b;
}

/* stdout + <outdir>/log.txt; on-screen notification for key lines. */
static void
say(const char *fmt, ...) {
  char line[512];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(line, sizeof line, fmt, ap);
  va_end(ap);
  fputs(line, stdout);
  fflush(stdout);
  if(strstr(line, "start:") || strstr(line, "done:") || strstr(line, "FAIL")) {
    notify(line);
  }
  FILE *f = outdir[0] ? fopen(P("log.txt"), "a") : 0;
  if(f) {
    fputs(line, f);
    fclose(f);
  }
}

/* Candidates only; none verified. First readable wins. */
static const char *param_candidates[] = {
  "/user/app/" DUMP_TITLE_ID "/sce_sys/param.json",
  "/system_data/priv/appmeta/" DUMP_TITLE_ID "/param.json",
  "/user/appmeta/" DUMP_TITLE_ID "/param.json",
  0
};

static int
has(const uint8_t *buf, size_t len, const char *needle) {
  size_t n = strlen(needle);
  for(size_t i=0; i+n<=len; i++) {
    if(!memcmp(buf+i, needle, n)) {
      return 1;
    }
  }
  return 0;
}

static pid_t
find_pid(void) {
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0};
  static const char title[] = DUMP_TITLE_ID;
  const char *tail = sizeof title > 5 ? &title[4] : title;   /* id without the 4-char prefix */
  app_info_t ai;
  size_t sz = 0;
  pid_t found = -1;
  char *buf;

  if(sysctl(mib, 4, NULL, &sz, NULL, 0) || !(buf=malloc(sz))) {
    say("FAIL sysctl(KERN_PROC_PROC) errno %d\n", errno);
    return -1;
  }
  if(sysctl(mib, 4, buf, &sz, NULL, 0)) {
    say("FAIL sysctl(KERN_PROC_PROC) errno %d\n", errno);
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
    if(has((const uint8_t*)&ai, sizeof ai, DUMP_TITLE_ID) || has((const uint8_t*)&ai, sizeof ai, tail)) {
      char hex[3*48+1];
      for(int i=0; i<48; i++) {
        snprintf(hex+3*i, 4, "%02x ", ((uint8_t*)&ai)[i]);
      }
      say("match pid %d comm %s app_info[0..48]: %s\n", ki->ki_pid, ki->ki_comm, hex);
      if(found < 0) {
        found = ki->ki_pid;
      }
    }
  }
  free(buf);
  return found;
}

static void
copy_param(void) {
  char data[0x4000];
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
    int o = open(P("param.json"), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if(o >= 0) {
      write(o, data, (size_t)n);
      close(o);
      say("param.json copied from candidate %s\n", param_candidates[i]);
      return;
    }
  }
  say("param.json: no candidate path readable (confirm the game version another way)\n");
}

typedef struct region {
  uintptr_t start, end;
  int prot;
} region_t;

/* Runtime VAs (this launch only) of libScePad exports in the game process, and the
 * aligned 8-byte slots in readable image regions whose value equals one of them. */
#define NSYM 2
static const char *pad_syms[NSYM] = {"scePadReadState", "scePadRead"};
static unsigned long pad_addr[NSYM];
#define MAX_HITS 32
static unsigned long hit_rva[NSYM][MAX_HITS];
static int hit_n[NSYM];

int
main(void) {
  static uint8_t buf[CHUNK];
  region_t reg[MAX_REGIONS];
  int nreg = 0;

  char why[256] = "";
  for(int i=0; out_candidates[i]; i++) {
    int e = 0;
    if(mkdir(out_candidates[i], 0777) && errno != EEXIST) {
      e = errno;
    } else {
      char t[96];
      snprintf(t, sizeof t, "%s/.w", out_candidates[i]);
      int o = open(t, O_WRONLY | O_CREAT | O_TRUNC, 0644);
      if(o < 0) {
        e = errno;
      } else {
        close(o);
        unlink(t);
      }
    }
    if(!e) {
      strncpy(outdir, out_candidates[i], sizeof outdir - 1);
      break;
    }
    size_t l = strlen(why);
    snprintf(why + l, sizeof why - l, "%s:errno%d ", out_candidates[i], e);
  }
  if(!outdir[0]) {
    char m[400];
    snprintf(m, sizeof m, "r6s_dump v6 FAIL no writable output dir: %s", why);
    fputs(m, stdout);
    notify(m);
    return -1;
  }
  say("r6s_dump v6 start: out=%s uid=%d (skipped: %s)\n", outdir, (int)getuid(), why[0] ? why : "none");
  say("built %s %s title %s\n", __DATE__, __TIME__, DUMP_TITLE_ID);

  pid_t pid = find_pid();
  if(pid < 0) {
    say("FAIL title %s not running (no process matched) - start the game first\n", DUMP_TITLE_ID);
    return -1;
  }
  uintptr_t base = (uintptr_t)kernel_dynlib_mapbase_addr(pid, 0x0);
  if(!base) {
    say("FAIL pid %d: kernel_dynlib_mapbase_addr(0) returned 0\n", pid);
    return -1;
  }

  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_VMMAP, pid};
  size_t vsz = 0;
  char *vbuf = 0;
  if(sysctl(mib, 4, NULL, &vsz, NULL, 0) || !(vbuf=malloc(vsz + (vsz>>3)))) {
    say("FAIL vmmap sysctl (size) errno %d: image size unknown, not guessing\n", errno);
    return -1;
  }
  vsz += vsz >> 3;
  if(sysctl(mib, 4, vbuf, &vsz, NULL, 0)) {
    say("FAIL vmmap sysctl errno %d: image size unknown, not guessing\n", errno);
    return -1;
  }

  FILE *vf = fopen(P("vmmap.txt"), "w");
  uintptr_t img_end = 0;
  for(char *p=vbuf; p<vbuf+vsz;) {
    struct kinfo_vmentry *e = (struct kinfo_vmentry*)p;
    p += e->kve_structsize;
    if(vf) {
      fprintf(vf, "%016lx %016lx %c%c%c %s\n", (unsigned long)e->kve_start, (unsigned long)e->kve_end,
              (e->kve_protection & 1) ? 'r' : '-', (e->kve_protection & 2) ? 'w' : '-',
              (e->kve_protection & 4) ? 'x' : '-', e->kve_path);
    }
    if(!img_end && e->kve_start == base) {
      reg[nreg++] = (region_t){e->kve_start, e->kve_end, e->kve_protection};
      img_end = e->kve_end;
    } else if(img_end && nreg < MAX_REGIONS && e->kve_start == img_end &&
              (e->kve_end - base) <= DUMP_MAX_BYTES) {
      reg[nreg++] = (region_t){e->kve_start, e->kve_end, e->kve_protection};
      img_end = e->kve_end;
    }
  }
  if(vf) {
    fclose(vf);
  }
  free(vbuf);
  if(!nreg) {
    say("FAIL no vmmap entry starts at base %#lx: not guessing\n", (unsigned long)base);
    return -1;
  }
  size_t size = img_end - base;
  say("pid %d base %#lx size %#zx in %d contiguous regions\n", pid, (unsigned long)base, size, nreg);

  {
    unsigned int h = 0;
    if(kernel_dynlib_handle(pid, "libScePad.sprx", &h) == 0) {
      say("libScePad.sprx handle %u mapbase %#lx (runtime VA)\n", h, kernel_dynlib_mapbase_addr(pid, h));
      for(int k=0; k<NSYM; k++) {
        pad_addr[k] = kernel_dynlib_dlsym(pid, h, pad_syms[k]);
        say("%s = %#lx (runtime VA, 0 = not resolved)\n", pad_syms[k], pad_addr[k]);
      }
    } else {
      say("kernel_dynlib_handle(libScePad.sprx) failed errno %d: pad slot search disabled\n", errno);
    }
  }

  int fd = open(P("main_module.bin"), O_WRONLY | O_CREAT | O_TRUNC, 0644);
  FILE *mf = fopen(P("meta.txt"), "w");
  if(fd < 0 || !mf) {
    say("FAIL cannot create output files (errno %d)\n", errno);
    return -1;
  }
  fprintf(mf, "title_id=%s\npid=%d\nbase_va=%#lx (runtime VA, changes per launch)\nsize=%#zx\n"
              "regions (rva_start rva_end orig_prot skipped_unreadable zero_pages/pages failed_reads):\n",
          DUMP_TITLE_ID, pid, (unsigned long)base, size);

  size_t total_fail = 0, total_zero = 0;
  for(int r=0; r<nreg; r++) {
    size_t rsz = reg[r].end - reg[r].start;
      /* v6: execute-only regions are NOT made readable any more. In the v5 run the code region
     * came back 100% zero even after mprotect(+R) (rc 0), so changing the running game's page
     * protection bought nothing and only added crash risk. They are written as zeros and listed
     * as skipped in meta.txt. */
    int skip = !(reg[r].prot & PROT_READ);
    if(skip) {
      say("region %d: prot %#x not readable, skipped (written as zeros)\n", r, reg[r].prot);
    }
    size_t fail = 0, zero = 0, pages = 0;
    for(size_t off=0; off<rsz; off+=CHUNK) {
      size_t n = rsz - off < CHUNK ? rsz - off : CHUNK;
      if(skip) {
        memset(buf, 0, n);
        zero++;
      } else if(mdbg_copyout(pid, (intptr_t)(reg[r].start + off), buf, n)) {
        memset(buf, 0, n);
        fail++;
      } else {
        for(int k=0; k<NSYM; k++) {
          if(!pad_addr[k]) {
            continue;
          }
          for(size_t i=0; i+8<=n; i+=8) {
            unsigned long v;
            memcpy(&v, buf + i, 8);
            if(v == pad_addr[k] && hit_n[k] < MAX_HITS) {
              hit_rva[k][hit_n[k]++] = (unsigned long)(reg[r].start + off + i - base);
            }
          }
        }
        size_t z = 0;
        while(z < n && !buf[z]) {
          z++;
        }
        zero += (z == n);
      }
      pages++;
      if(write(fd, buf, n) != (ssize_t)n) {
        say("FAIL write main_module.bin errno %d\n", errno);
        return -1;
      }
    }
    fprintf(mf, "%#lx %#lx prot=%#x skipped_unreadable=%d zero=%zu/%zu fail=%zu\n",
            (unsigned long)(reg[r].start - base), (unsigned long)(reg[r].end - base),
            reg[r].prot, skip, zero, pages, fail);
    say("region %d rva %#lx-%#lx prot=%#x skipped_unreadable=%d zero_pages=%zu/%zu failed=%zu\n", r,
        (unsigned long)(reg[r].start - base), (unsigned long)(reg[r].end - base), reg[r].prot, skip,
        zero, pages, fail);
    total_fail += fail;
    total_zero += zero;
  }
  for(int k=0; k<NSYM; k++) {
    fprintf(mf, "%s runtime_va=%#lx (this launch only); slots holding that value (RVA from base):", pad_syms[k],
            pad_addr[k]);
    for(int i=0; i<hit_n[k]; i++) {
      fprintf(mf, " %#lx", hit_rva[k][i]);
    }
    fprintf(mf, "%s\n", hit_n[k] ? "" : " none found");
    say("%s: %d slot(s) in readable image regions hold %#lx\n", pad_syms[k], hit_n[k], pad_addr[k]);
  }
  close(fd);
  fclose(mf);
  copy_param();
  say("done: %d regions, %zu failed reads, %zu all-zero pages - see %s/meta.txt\n", nreg, total_fail,
      total_zero, outdir);
  return 0;
}
