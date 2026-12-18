let home = "/var/root"
exception Failure_reason of string
let require condition reason = if not condition then raise (Failure_reason reason)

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

external open_public : string -> Unix.file_descr = "swarm_open_public"

let state_path name = "/private/etc/swarm/" ^ name
let unbound = state_path "mode-unbound"
let candidate = state_path "auto-candidate"
let binding = state_path "auto-bound"
let cua_binding = state_path "cua26-bound"
let restored_path = "/private/var/run/swarm-heart-restored"

let private_file path = match Unix.lstat path with
  | stat ->
      require (stat.st_kind = Unix.S_REG && stat.st_uid = 0 && stat.st_nlink = 1 &&
               stat.st_perm = 0o600) "unsafe clone state";
      true
  | exception Unix.Unix_error (Unix.ENOENT,_,_) -> false

let read path = In_channel.with_open_bin path In_channel.input_all

let identity ?(previous=false) file =
  let keygen args =
    let ok, text = run "/usr/bin/ssh-keygen" args in
    require ok "invalid SSH key";
    text in
  let fingerprint path = List.nth (String.split_on_char ' ' (keygen ["-lf";path])) 1 in
  let ca = state_path "host_ca.pub" in
  let signer =
    if private_file ca then fingerprint ca
    else (
      let cert = state_path "host_ed25519-cert.pub" in
      require (private_file cert) "missing Host CA";
      let lines = keygen ["-Lf";cert] |> String.split_on_char '\n' in
      match String.trim (List.nth lines 3) |> String.split_on_char ' ' with
      | ["Signing"; "CA:"; "ED25519"; fingerprint; "(using"; "ssh-ed25519)"] -> fingerprint
      | _ -> raise (Failure_reason "invalid legacy signer")) in
  Identity.parse ~previous ~signer ~key:(fingerprint (state_path "host_ed25519.pub")) (keygen ["-Lf";file])

let receipt = "/private/var/run/swarm-heart-auto"

let check_auto alias =
  let uid = (Unix.getpwnam "lume").pw_uid in
  require (uid <> 0 && Unix.getuid () = uid && Unix.geteuid () = uid &&
           not (Unix.isatty Unix.stdin) && Sys.getenv_opt "SSH_CONNECTION" <> None &&
           private_file restored_path && Identity.valid_alias alias) "registered lume SSH required";
  let stat = Unix.lstat receipt in
  require (stat.st_kind = Unix.S_REG && stat.st_uid = 0 && stat.st_nlink = 1 &&
           stat.st_perm = 0o444 && read receipt = alias) "auto binding mismatch";
  print_endline "auto-v1"

let finish_binding cert =
  match identity cert with
  | Identity.Auto, alias ->
      require (not (private_file cua_binding) && private_file candidate <> private_file binding)
        "ambiguous auto state";
      let source = if private_file candidate then candidate else binding in
      require (read source = alias) "clone alias changed";
      if source = candidate then Unix.rename candidate binding;
      let temp = Filename.temp_file ~temp_dir:(Filename.dirname receipt) "auto" ".tmp" in
      Fun.protect ~finally:(fun () -> if Sys.file_exists temp then Unix.unlink temp) (fun () ->
        Out_channel.with_open_bin temp (fun channel -> output_string channel alias);
        Unix.chmod temp 0o444;
        Unix.rename temp receipt)
  | (Standard | Cua26), _ -> ()

let check_binding previous cert temp =
  let mode, alias = identity temp in
  if previous <> None then require (identity ~previous:true cert = (mode, alias)) "clone identity changed";
  let auto = private_file candidate || private_file binding in
  let cua = private_file cua_binding in
  if private_file unbound then (
    require (previous = None && not auto && not cua) "already registered";
    match mode with
    | Identity.Standard -> Unix.unlink unbound
    | Auto | Cua26 ->
        Out_channel.with_open_bin unbound (fun channel -> output_string channel alias);
        Unix.rename unbound (if mode = Auto then candidate else cua_binding))
  else (
    require ((mode = Auto) = auto && (mode = Cua26) = cua) "certificate mode changed";
    List.iter (fun path ->
      if private_file path then require (read path = alias) "clone alias changed")
      [candidate; binding; cua_binding])

let bootstrap () =
  let state = "/private/etc/swarm" and exchange = "/Volumes/My Shared Files/exchange" in
  let key = state ^ "/host_ed25519" in
  let cert = key ^ "-cert.pub" in
  let checked program args =
    let ok, output = run program args in
    require ok "bootstrap command failed"; output in
  let keygen = checked "/usr/bin/ssh-keygen" in
  let regular path = match Unix.lstat path with
    | stat -> require (stat.st_kind = Unix.S_REG && stat.st_nlink = 1) "unsafe file"; true
    | exception Unix.Unix_error (Unix.ENOENT,_,_) -> false in
  require (Unix.realpath exchange = exchange && (Unix.lstat exchange).st_kind = Unix.S_DIR)
    "waiting for Lume exchange";
  if not (regular key) then (
    require (private_file unbound && private_file (state_path "host_ca.pub")) "unsealed image";
    ignore (keygen ["-q";"-t";"ed25519";"-C";"";"-N";"";"-f";key]));
  let public = keygen ["-y";"-f";key] in
  require (String.length public = 80 && String.starts_with ~prefix:"ssh-ed25519 " public)
    "invalid host key";
  let request = exchange ^ "/host.pub" in
  if not (regular request) then (
    let temp, channel = Filename.open_temp_file ~temp_dir:exchange "request" ".tmp" in
    output_string channel (public ^ "\n"); close_out channel; Unix.rename temp request);
  let channel = Unix.in_channel_of_descr (open_public (exchange ^ "/host-cert.pub")) in
  let data = Fun.protect ~finally:(fun () -> close_in_noerr channel) (fun () ->
    let bytes = Bytes.create 4097 in
    let rec read offset =
      require (offset < Bytes.length bytes) "oversized certificate";
      match input channel bytes offset (Bytes.length bytes - offset) with
      | 0 -> Bytes.sub_string bytes 0 offset | count -> read (offset + count) in read 0) in
  let previous = if regular cert then Some (In_channel.with_open_bin cert In_channel.input_all) else None in
  let changed = previous <> Some data in
  let marker = "/private/var/run/swarm-heart-restored" in
  let restored = private_file marker in
  if changed || not restored then (
    if restored then Unix.unlink marker;
    if regular receipt then Unix.unlink receipt);
  let verify args =
    let expected = In_channel.with_open_bin (state ^ "/sshd.expected") In_channel.input_all in
    require (checked "/usr/sbin/sshd" args = String.trim expected) "system sshd policy mismatch" in
  if changed || not restored then (
    ignore (checked "/bin/launchctl" ["print";"system/com.openssh.sshd"]);
    verify ["-G"]);
  if changed then (
    require (String.starts_with ~prefix:"ssh-ed25519-cert-v01@openssh.com " data &&
             not (String.contains (String.trim data) '\n')) "invalid certificate";
    let temp, output = Filename.open_temp_file ~temp_dir:state "cert" ".pub" in
    Fun.protect ~finally:(fun () -> close_out_noerr output; if Sys.file_exists temp then Unix.unlink temp)
      (fun () ->
        output_string output data; close_out output;
        check_binding previous cert temp;
        Unix.rename temp cert));
  if changed || not restored then (
    try
      ignore (checked "/usr/sbin/sshd" ["-t"]);
      verify ["-T"; "-C"; "user=lume,host=localhost,addr=127.0.0.1"]
    with exn ->
      if changed then (
        match previous with
        | None -> Unix.unlink cert
        | Some old ->
            let temp = Filename.temp_file ~temp_dir:state "restore" ".pub" in
            Out_channel.with_open_bin temp (fun output -> output_string output old);
            Unix.rename temp cert);
      raise exn);
  if changed || not restored then (
    if not changed then check_binding previous cert cert;
    finish_binding cert;
    let fd = Unix.openfile marker [Unix.O_WRONLY; Unix.O_CREAT; Unix.O_EXCL] 0o600 in
    Unix.close fd)

let bootstrap_locked () =
  require (Unix.getuid () = 0 && Unix.geteuid () = 0) "root required";
  ignore (Unix.umask 0o077);
  Unix.chdir home;
  let lock = Unix.openfile "/private/var/run/swarm-heart.lock" [Unix.O_CREAT; Unix.O_RDWR; Unix.O_CLOEXEC] 0o600 in
  Fun.protect ~finally:(fun () -> Unix.close lock)
    (fun () -> Unix.lockf lock Unix.F_LOCK 0; bootstrap ())

let main () = match Sys.argv with
  | [| _; "bootstrap" |] -> bootstrap_locked ()
  | [| _; "check-auto"; alias |] -> check_auto alias
  | [| _; "status" |] ->
      require (private_file restored_path) "SSH not registered";
      print_endline "ready"
  | _ -> raise (Failure_reason "usage: swarm-guest bootstrap | status | check-auto <alias>")

let () =
  try main () with
  | Failure_reason reason -> prerr_endline reason; exit 1
  | _ -> prerr_endline "guest operation failed"; exit 1
