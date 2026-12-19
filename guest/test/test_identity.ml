open Identity

let alias = "sh-vm-demo-" ^ String.make 32 'a' ^ ".swarm"

let reject f = match f () with
  | exception Failure_reason _ -> ()
  | _ -> assert false

let keygen args =
  let program = "/usr/bin/ssh-keygen" in
  let input = Unix.open_process_args_in program (Array.of_list (program :: args)) in
  let result = String.trim (In_channel.input_all input) in
  assert (Unix.close_process_in input = Unix.WEXITED 0);
  result

let test mode =
  let owner = Unix.geteuid () in
  let shared = Unix.realpath "." ^ "/" ^ mode in
  let state = shared ^ "/state" and receipt = shared ^ "/receipt" in
  let unbound = state ^ "/mode-unbound" and binding = state ^ "/identity" in
  let offer = shared ^ "/binding/identity" and request = shared ^ "/exchange/host.pub" in
  let boot ?(verify=fun () -> ()) () = bootstrap ~state ~shared ~receipt ~keygen ~verify in
  List.iter (fun path -> Unix.mkdir path 0o700)
    [shared; state; shared ^ "/exchange"; shared ^ "/binding"];
  write ~perm:0o600 unbound "";
  write ~perm:0o600 offer "";
  reject boot;
  let staged = state ^ "/host_ed25519" in
  let original = read staged in
  let second = state ^ "/second" in
  Unix.link staged second;
  reject boot;
  assert (read staged = original);
  Unix.unlink second;
  Unix.rename staged second;
  Unix.symlink second staged;
  reject boot;
  assert ((Unix.lstat staged).st_kind = Unix.S_LNK);
  Unix.unlink staged;
  Unix.rename second staged;
  Unix.chmod state 0o755;
  reject boot;
  Unix.chmod state 0o700;
  List.iter (fun path -> Unix.chmod path 0o644) [staged; staged ^ ".pub"];
  reject boot;
  List.iter (fun path -> assert (owned_file ~owner ~perm:0o600 path)) [staged; staged ^ ".pub"];
  assert (read staged = original);
  let public = keygen ["-y"; "-f"; state ^ "/host_ed25519"] ^ "\n" in
  assert (read request = public);
  let header = mode ^ " " ^ alias ^ "\n" in
  let data = header ^ public in
  let send = write ~perm:0o600 offer in
  List.iter (fun invalid ->
    send invalid;
    reject boot;
    assert (read unbound = "" && not (Sys.file_exists binding || Sys.file_exists receipt)))
    [data ^ "\n"; header ^ String.trim public; header ^ public ^ public;
     header ^ String.trim public ^ " comment\n"; mode ^ "  " ^ alias ^ "\n" ^ public;
     mode ^ " bad\n" ^ public; "unknown " ^ alias ^ "\n" ^ public];
  send data;
  let fail_policy () = raise (Failure_reason "policy") in
  reject (boot ~verify:fail_policy);
  assert (read unbound = "" && not (Sys.file_exists binding || Sys.file_exists receipt));
  boot ();
  assert (read binding = data && not (Sys.file_exists unbound));
  assert (read_receipt ~owner receipt = header);
  reject (fun () -> read_receipt ~owner:(owner + 1) receipt);
  Unix.chmod receipt 0o644;
  reject (fun () -> read_receipt ~owner receipt);
  Unix.unlink receipt;
  boot ();
  boot ~verify:fail_policy ();
  assert (read_receipt ~owner receipt = header);
  Unix.unlink receipt;
  reject (boot ~verify:fail_policy);
  assert (not (Sys.file_exists receipt));
  let other_mode = if mode = "auto" then "standard" else "auto" in
  List.iter (fun different ->
    send data; boot ();
    send different; reject boot;
    assert (not (Sys.file_exists receipt) && read binding = data))
    [other_mode ^ " " ^ alias ^ "\n" ^ public;
     mode ^ " sh-vm-other-" ^ String.make 32 'a' ^ ".swarm\n" ^ public;
     header ^ String.map (function 'A' -> 'B' | ch -> ch) public];
  send data;
  Unix.chmod staged 0o644;
  reject boot;
  assert ((Unix.stat staged).st_perm = 0o644);
  Unix.unlink staged;
  reject boot;
  assert (not (Sys.file_exists (state ^ "/host_ed25519")))

let () =
  ignore (Unix.umask 0o077);
  Sys.chdir (Filename.temp_dir "guest" "");
  List.iter test ["standard"; "auto"; "cua26"]
