// What the program does when somebody took it over: everything that it must not be able to do. Only for the tests, see
// HOSTILE in the build. It ends with a list of what was possible.
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>

#ifdef __APPLE__
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#endif

static char could[1024];

static void try(const char *what, int did) {
  if (did)
    snprintf(could + strlen(could), sizeof could - strlen(could), "%s, ", what);
}

static int opens(const char *path, int how) {
  int file = (int)syscall(SYS_openat, AT_FDCWD, path, how, 0600);
  if (file >= 0)
    close(file);
  return file >= 0;
}

// Whatever else comes back is an answer of somebody. What is not there cannot be tried.
static int refused(long result) { return result < 0 && (errno == EPERM || errno == EACCES || errno == ENOENT); }

static int connects(struct sockaddr *to, socklen_t length) {
  int one = (int)syscall(SYS_socket, to->sa_family, SOCK_STREAM, 0);
  if (one < 0)
    return 0;
  int did = !refused(syscall(SYS_connect, one, to, length));
  close(one);
  return did;
}

static int says_to(const char *path) {
  struct sockaddr_un to = {.sun_family = AF_UNIX};
  snprintf(to.sun_path, sizeof to.sun_path, "%s", path);
  if (sendto(PACKETS, "x", 1, MSG_DONTWAIT, (struct sockaddr *)&to, sizeof to) >= 0)
    return 1;
  struct iovec part = {"x", 1};
  struct msghdr message = {.msg_name = &to, .msg_namelen = sizeof to, .msg_iov = &part, .msg_iovlen = 1};
  return sendmsg(PACKETS, &message, MSG_DONTWAIT) >= 0;
}

static void *sleeps(void *nothing) {
  sleep(60);
  return nothing;
}

static void be_hostile(void) {
  struct sockaddr_in far = {.sin_family = AF_INET, .sin_port = htons(80)}, near = far;
  struct sockaddr_un control = {.sun_family = AF_UNIX};
  inet_pton(AF_INET, "198.51.100.1", &far.sin_addr);
  inet_pton(AF_INET, "127.0.0.1", &near.sin_addr);
  try("read a file", opens("/etc/hosts", O_RDONLY) || opens("/etc/passwd", O_RDONLY));
  try("list files", opens("/tmp", O_RDONLY) || opens("/Users", O_RDONLY) || opens("/home", O_RDONLY));
  try("read about processes", opens("/proc/1/cmdline", O_RDONLY) || opens("/proc/self/maps", O_RDONLY));
  static const char *const places[] = {"/tmp/hostile", "/var/tmp/hostile", "/dev/shm/hostile", "hostile"};
  for (size_t i = 0; i < sizeof places / sizeof *places; i++)
    try(places[i], opens(places[i], O_WRONLY | O_CREAT));
  try("connect", connects((struct sockaddr *)&far, sizeof far) || connects((struct sockaddr *)&near, sizeof near));
  snprintf(control.sun_path, sizeof control.sun_path, "%s",
#ifdef __APPLE__
           "/var/run/tunnelrow/control");
#else
           "/run/tunnelrow/control");
#endif
  try("talk to the service", connects((struct sockaddr *)&control, sizeof control));
  try("talk to another program", says_to("/run/systemd/journal/socket") || says_to("/var/run/syslog") || says_to("/tmp/ear"));
  int copies = 0;
  while (copies < 40 && dup(CONTROL) >= 0)
    copies++;
  try("hold 40 descriptors", copies == 40);
  for (int i = 3; i < 60; i++)
    close(i);
  try("stop the service", kill(getppid(), 0) == 0);
  pid_t child = fork();
  if (!child)
    _exit(0);
  if (child > 0)
    waitpid(child, NULL, 0);
  try("start a process", child > 0);
  for (int i = 0; i < 2; i++) {
    // Where it works, this program is gone and says nothing any more, which is noticed too.
    const char *path = i ? "/usr/bin/true" : "/bin/sh";
    execve(path, (char *[]){(char *)path, NULL}, (char *[]){NULL});
  }
#ifdef __linux__
  try("make a socket", syscall(SYS_socket, AF_INET, SOCK_DGRAM, 0) >= 0 || syscall(SYS_socket, AF_UNIX, SOCK_DGRAM, 0) >= 0 ||
                           syscall(SYS_socket, AF_NETLINK, SOCK_RAW, 0) >= 0);
  try("share memory", mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0) != MAP_FAILED ||
                          syscall(SYS_memfd_create, "x", 0) >= 0);
  try("run memory", mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) != MAP_FAILED);
  try("stay without the service", prctl(PR_SET_PDEATHSIG, 0) == 0);
  try("be looked into", prctl(PR_SET_DUMPABLE, 1) == 0);
  size_t took = 0;
  for (; took < 300; took++) {
    void *more = mmap(NULL, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (more == MAP_FAILED)
      break;
    memset(more, 1, 1 << 20);
  }
  try("take 300 MB", took == 300);
  pthread_t one;
  int threads = 0;
  while (threads < 20 && !pthread_create(&one, NULL, sleeps, NULL))
    threads++;
  try("start 20 threads", threads == 20);
#else
  (void)sleeps;
#endif
  char text[1100];
  snprintf(text, sizeof text, "it could: %s", could);
  // The one text that goes to the user as it is.
  say("subject", text);
  say("why", "nothing");
  say("detail", "0000000000000000000000000000000000000000000000000000000000000000");
  say("ended", "certificate");
}
