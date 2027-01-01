/* r6s_hello - minimal probe. Does three independent things so we can see which one works
 * from your loader's process: (1) write /data/r6s_hello.txt, (2) console notification,
 * (3) stdout. It touches no other process. */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

typedef struct notify_request {
  char useless1[45];
  char message[3075];
} notify_request_t;
int sceKernelSendNotificationRequest(int, notify_request_t*, size_t, int);

int
main(void) {
  static const char *paths[] = {"/data/r6s_hello.txt", "/mnt/usb0/r6s_hello.txt", "/tmp/r6s_hello.txt", 0};
  char msg[400] = "";
  for(int i=0; paths[i]; i++) {
    int fd = open(paths[i], O_WRONLY | O_CREAT | O_TRUNC, 0644);
    int e = fd < 0 ? errno : 0;
    if(fd >= 0) {
      char l[96];
      int n = snprintf(l, sizeof l, "r6s_hello v2 pid=%d uid=%d\n", (int)getpid(), (int)getuid());
      if(write(fd, l, n) < 0) {
        e = errno;
      }
      close(fd);
    }
    size_t k = strlen(msg);
    snprintf(msg + k, sizeof msg - k, "%s=%s(%d) ", paths[i], e ? "FAIL" : "ok", e);
  }
  char out[480];
  snprintf(out, sizeof out, "r6s_hello v2: pid=%d uid=%d %s", (int)getpid(), (int)getuid(), msg);
  puts(out);
  fflush(stdout);
  notify_request_t req;
  memset(&req, 0, sizeof req);
  strncpy(req.message, out, sizeof req.message - 1);
  sceKernelSendNotificationRequest(0, &req, sizeof req, 0);
  return 0;
}
