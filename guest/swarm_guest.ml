open Identity
let home = "/var/root"

let run program args =
  let env = [| "HOME=" ^ home; "USER=root"; "LOGNAME=root"; "SHELL=/bin/sh";
               "PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"; "NO_COLOR=1";
               "LANG=en_US.UTF-8"; "LC_ALL=en_US.UTF-8" |] in
  let null = Unix.openfile "/dev/null" [Unix.O_RDWR; Unix.O_CLOEXEC] 0 in
  let reader, writer = Unix.pipe ~cloexec:true () in
  let pid = Fun.protect ~finally:(fun () -> Unix.close null; Unix.close writer)
      (fun () -> Unix.create_process_env program (Array.of_list (program :: args))
          env null writer writer) in
  let channel = Unix.in_channel_of_descr reader in
  let output = Fun.protect ~finally:(fun () -> close_in_noerr channel)
      (fun () -> In_channel.input_all channel) in
  (snd (Unix.waitpid [] pid) = Unix.WEXITED 0, String.trim output)

let receipt = "/private/var/run/swarm-heart-restored"

let check_binding mode alias =
  let uid = (Unix.getpwnam "lume").pw_uid in
  require (uid <> 0 && Unix.getuid () = uid && Unix.geteuid () = uid &&
           not (Unix.isatty Unix.stdin) && Sys.getenv_opt "SSH_CONNECTION" <> None)
    "lume SSH required";
  require (read_receipt ~owner:0 receipt = mode ^ " " ^ alias ^ "\n") "clone binding mismatch";
  print_endline "ready"

let bootstrap () =
  let state = "/private/etc/swarm" and shared = "/Volumes/My Shared Files" in
  let checked program args =
    let ok, output = run program args in
    require ok "bootstrap command failed";
    output in
  let verify () =
    let expected = String.trim (read (state ^ "/sshd.expected")) in
    let sshd args =
      require (checked "/usr/sbin/sshd" args = expected) "system sshd policy mismatch" in
    ignore (checked "/bin/launchctl" ["print"; "system/com.openssh.sshd"]);
    sshd ["-G"];
    ignore (checked "/usr/sbin/sshd" ["-t"]);
    sshd ["-T"; "-C"; "user=lume,host=localhost,addr=127.0.0.1"] in
  Identity.bootstrap ~state ~shared ~receipt ~keygen:(checked "/usr/bin/ssh-keygen") ~verify

let bootstrap_locked () =
  require (Unix.getuid () = 0 && Unix.geteuid () = 0) "root required";
  ignore (Unix.umask 0o077);
  Unix.chdir home;
  let lock = Unix.openfile "/private/var/run/swarm-heart.lock" [Unix.O_CREAT; Unix.O_RDWR; Unix.O_CLOEXEC] 0o600 in
  Fun.protect ~finally:(fun () -> Unix.close lock)
    (fun () -> Unix.lockf lock Unix.F_LOCK 0; bootstrap ())

let main () = match Sys.argv with
  | [| _; "bootstrap" |] -> bootstrap_locked ()
  | [| _; "check-binding"; mode; alias |] -> check_binding mode alias
  | [| _; "status" |] ->
      ignore (read_receipt ~owner:0 receipt);
      print_endline "ready"
  | _ -> raise (Failure_reason "usage: swarm-guest bootstrap | status | check-binding <mode> <alias>")

let () =
  try main () with
  | Failure_reason reason -> prerr_endline reason; exit 1
  | _ -> prerr_endline "guest operation failed"; exit 1
