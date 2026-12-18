#include <caml/mlvalues.h>
#include <caml/fail.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <errno.h>
#include <stdio.h>

CAMLprim value swarm_open_secret(value path) {
  int fd = open(String_val(path), O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW_ANY);
  if (fd < 0) caml_failwith("cannot open secret");
  return Val_int(fd);
}

CAMLprim value swarm_publish(value source, value destination) {
  if (renamex_np(String_val(source), String_val(destination), RENAME_EXCL) == 0)
    return Val_true;
  if (errno == EEXIST) return Val_false;
  caml_failwith("cannot publish secret");
}

CAMLprim value swarm_try_lock(value fd) {
  if (flock(Int_val(fd), LOCK_EX | LOCK_NB) == 0) return Val_true;
  if (errno == EWOULDBLOCK) return Val_false;
  caml_failwith("cannot check Lume run lock");
}

CAMLprim value swarm_open_public(value path) {
  int flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK;
#ifdef O_NOFOLLOW_ANY
  flags |= O_NOFOLLOW_ANY;
#else
  flags |= O_NOFOLLOW;
#endif
  int fd = open(String_val(path), flags);
  struct stat info;
  if (fd < 0 || fstat(fd, &info) || !S_ISREG(info.st_mode) || info.st_nlink != 1 ||
      (geteuid() != 0 && info.st_uid != geteuid()) || (info.st_mode & 0022) || info.st_size > 4096) {
    if (fd >= 0) close(fd);
    caml_failwith("unsafe public file");
  }
  return Val_int(fd);
}
