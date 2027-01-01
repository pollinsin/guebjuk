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
  char msg[256];
  int fd = open("/data/r6s_hello.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
  int e = fd < 0 ? errno : 0;
  if(fd >= 0) {
    char l[96];
    int n = snprintf(l, sizeof l, "r6s_hello v1 pid=%d uid=%d\n", (int)getpid(), (int)getuid());
    if(write(fd, l, n) < 0) {
      e = errno;
    }
    close(fd);
  }
  snprintf(msg, sizeof msg, "r6s_hello v1 OK: pid=%d uid=%d write(/data)=%s errno=%d",
           (int)getpid(), (int)getuid(), fd >= 0 ? "ok" : "FAIL", e);
  puts(msg);
  notify_request_t req;
  memset(&req, 0, sizeof req);
  strncpy(req.message, msg, sizeof req.message - 1);
  sceKernelSendNotificationRequest(0, &req, sizeof req, 0);
  return 0;
}
