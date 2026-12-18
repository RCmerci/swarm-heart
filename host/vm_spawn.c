#include <caml/fail.h>
#include <caml/mlvalues.h>
#include <crt_externs.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <string.h>
#include <unistd.h>

CAMLprim value swarm_spawn_vm(value args) {
  char *argv[32];
  mlsize_t count = Wosize_val(args);
  if (!count || count >= sizeof(argv) / sizeof(argv[0]))
    caml_invalid_argument("invalid Lume argument count");
  for (mlsize_t i = 0; i < count; ++i) {
    value arg = Field(args, i);
    if (strlen(String_val(arg)) != caml_string_length(arg))
      caml_invalid_argument("invalid Lume argument");
    argv[i] = (char *)String_val(arg);
  }
  argv[count] = NULL;

  posix_spawnattr_t attr;
  posix_spawn_file_actions_t files;
  pid_t pid;
  sigset_t empty, defaults;
  sigemptyset(&empty);
  sigemptyset(&defaults);
  sigaddset(&defaults, SIGPIPE);
  if (posix_spawnattr_init(&attr))
    caml_failwith("cannot initialize VM attributes");
  if (posix_spawn_file_actions_init(&files)) {
    posix_spawnattr_destroy(&attr);
    caml_failwith("cannot initialize VM descriptors");
  }

  /* Create the group at exec time. launchd cleans up the daemon's group on exit. */
  short flags = POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_CLOEXEC_DEFAULT |
                POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF;
  int failed = posix_spawnattr_setflags(&attr, flags) ||
               posix_spawnattr_setpgroup(&attr, 0) ||
               posix_spawnattr_setsigmask(&attr, &empty) ||
               posix_spawnattr_setsigdefault(&attr, &defaults) ||
               posix_spawn_file_actions_addopen(&files, STDIN_FILENO, "/dev/null", O_RDWR, 0) ||
               posix_spawn_file_actions_adddup2(&files, STDIN_FILENO, STDOUT_FILENO) ||
               posix_spawn_file_actions_adddup2(&files, STDIN_FILENO, STDERR_FILENO) ||
               posix_spawnp(&pid, argv[0], &files, &attr, argv, *_NSGetEnviron());
  posix_spawn_file_actions_destroy(&files);
  posix_spawnattr_destroy(&attr);
  if (failed) caml_failwith("cannot spawn Lume");
  return Val_int(pid);
}
