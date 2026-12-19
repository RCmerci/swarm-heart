open Command
open Config

let error message = `Assoc ["error",`String message]
let dispatch line =
  let fields = match Yojson.Basic.from_string line with
    | `Assoc fields -> fields | _ -> fail "invalid request" in
  let string key = match List.assoc_opt key fields with
    | Some (`String value) -> value | _ -> fail "invalid request" in
  let target () = match string "target" with "*" -> "*" | name -> slug name in
  match string "op" with
  | ("authorize" | "revoke") as op ->
      exact fields ["op";"target";"public_key"];
      Fleet.update_ssh_keys (target ()) (if op = "authorize" then `Authorize else `Revoke) (string "public_key")
  | "list_ssh_keys" -> exact fields ["op";"target"]; Fleet.list_ssh_keys (target ())
  | "list" -> exact fields ["op"]; Fleet.list ()
  | "blueprints" -> exact fields ["op"];
      `Assoc ["blueprints",`List (List.map (fun (name,_) -> `String name) (blueprints ()))]
  | "create" ->
      let blueprint = if List.mem_assoc "blueprint" fields then (
        exact fields ["op";"name";"blueprint"]; slug (string "blueprint"))
      else (exact fields ["op";"name"]; "auto") in
      Fleet.change "create" (slug (string "name")) blueprint
  | ("start" | "stop" | "reset" | "delete") as op -> exact fields ["op";"name"];
      Fleet.change op (slug (string "name")) ""
  | _ -> fail "invalid operation"

let receive fd timeout limit =
  let deadline = now () +. timeout in
  let buffer = Bytes.create limit in
  let rec read offset =
    check (offset < limit) "line too long";
    let remaining = deadline -. now () in
    check (remaining > 0. && Unix.select [fd] [] [] remaining <> ([],[],[])) "timeout";
    let count = Unix.read fd buffer offset (limit - offset) in
    match Bytes.index_from_opt buffer offset '\n' with
    | Some index -> Bytes.sub_string buffer 0 index
    | None when count = 0 -> Bytes.sub_string buffer 0 offset
    | None -> read (offset + count)
  in read 0

let send fd line =
  let text = line ^ "\n" in
  let rec write offset =
    let left = String.length text - offset in
    if left > 0 then write (offset + Unix.write_substring fd text offset left)
  in write 0

let serve client =
  Fun.protect ~finally:(fun () -> close client) (fun () ->
    let result = try dispatch (receive client 5. 4096) with
      | Error message -> error message
      | Yojson.Json_error _ -> error "invalid JSON"
      | _ -> error "operation failed" in
    Unix.setsockopt_float client Unix.SO_SNDTIMEO 5.;
    send client (Yojson.Basic.to_string result))

let private_directory () =
  check (String.for_all (function 'a'..'z' | 'A'..'Z' | '0'..'9' | '/' | '.' | '-' | '_' -> true | _ -> false) root) "unsafe host path";
  Enrollment.check_dir root

let daemon () =
  check (Unix.geteuid () <> 0) "run as login user";
  (try Unix.mkdir root 0o700 with Unix.Unix_error (Unix.EEXIST,_,_) -> ());
  private_directory ();
  (match Unix.lstat (root ^ "/lock") with
   | exception Unix.Unix_error (Unix.ENOENT,_,_) -> ()
   | _ -> Enrollment.check_file ~secret:true (root ^ "/lock"));
  let lock = Unix.openfile (root ^ "/lock") [Unix.O_CREAT;Unix.O_RDWR;Unix.O_CLOEXEC] 0o600 in
  Unix.lockf lock Unix.F_TLOCK 0;
  ignore (Thread.create Vm_process.reap ());
  Fleet.restore (try catalog () with Error _ -> []);
  (match Unix.lstat socket with
   | stat -> check (stat.st_kind = Unix.S_SOCK) "socket path occupied"; Unix.unlink socket
   | exception Unix.Unix_error (Unix.ENOENT,_,_) -> ());
  let server = Unix.socket ~cloexec:true Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  Unix.bind server (Unix.ADDR_UNIX socket);
  Unix.chmod socket 0o600;
  Unix.listen server 16;
  let worker () =
    while true do
      try let client,_ = Unix.accept ~cloexec:true server in serve client
      with _ -> Thread.delay 0.05
    done in
  for _ = 1 to 3 do ignore (Thread.create worker ()) done;
  worker ()

let request request =
  private_directory ();
  let stat = Unix.lstat socket in
  check (stat.st_kind = Unix.S_SOCK && stat.st_uid = Unix.geteuid () && stat.st_perm land 0o077 = 0) "unsafe socket";
  let client = Unix.socket ~cloexec:true Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  Fun.protect ~finally:(fun () -> close client) (fun () ->
    Unix.connect client (Unix.ADDR_UNIX socket);
    send client request;
    let result = receive client 780. 65536 in
    check (result <> "") "empty response";
    result)

let () =
  ignore (Unix.umask 0o077);
  Sys.set_signal Sys.sigpipe Sys.Signal_ignore;
  match Sys.argv with
  | [|_;"daemon"|] ->
      (try daemon () with
       | Error message -> prerr_endline message; exit 1
       | _ -> prerr_endline "daemon startup failed"; exit 1)
  | [|_;"rpc"|] ->
      (try print_endline (request (receive Unix.stdin 5. 4096)) with _ -> print_endline (Yojson.Basic.to_string (error "RPC failed")))
  | _ -> prerr_endline "usage: swarm-host daemon | rpc"; exit 2
