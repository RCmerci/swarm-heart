open Unix
open Command

type interface = file_descr -> inet_addr option

external exists : string -> bool = "swarm_interface_exists"
external address : string -> file_descr -> inet_addr option = "swarm_interface_address"

let interface name = if exists name then Some (address name) else None

let max_sessions = 8

let forward client (ip, port) =
  clear_nonblock client;
  spawn client client ["/usr/bin/nc"; "-n"; "-G"; "5"; string_of_inet_addr ip; string_of_int port]

let allowed interface tail client =
  match getsockname client with
  | ADDR_INET (local, _) -> interface client = Some local || (tail && local = inet_addr_loopback)
  | ADDR_UNIX _ -> false

let serve server interface publish stop target =
  let command = Option.bind target (fun _ -> publish) in
  let process = ref None and retry = ref 0. in
  let supervise args =
    Option.iter (fun pid -> if fst (wait pid [WNOHANG]) <> 0 then process := None) !process;
    if !process = None && now () >= !retry then (
      retry := now () +. 10.;
      try process := Some (spawn null null args)
      with Unix_error _ -> prerr_endline "cannot start Tailscale Serve") in
  let children = ref [] in
  let accept_one () =
    let client, _ = accept ~cloexec:true server in
    Fun.protect ~finally:(fun () -> close client) (fun () ->
      match target with
      | Some dest when List.length !children < max_sessions && allowed interface (Option.is_some command) client ->
          children := forward client dest :: !children
      | _ -> ()) in
  let rec loop () =
    Option.iter supervise command;
    let timeout = if !children <> [] then 0.25 else if command = None then -1. else 1. in
    match select [server; stop] [] [] timeout with
    | ready, _, _ ->
        if not (List.mem stop ready) then (
          children := List.filter (fun pid -> fst (wait pid [WNOHANG]) = 0) !children;
          if List.mem server ready then
            (try accept_one () with
             | Unix_error ((EMFILE | ENFILE | EAGAIN),_,_) -> Thread.delay 0.05
             | Unix_error _ -> ());
          loop ())
    | exception Unix_error (EINTR,_,_) -> loop () in
  Fun.protect ~finally:(fun () -> Option.iter terminate !process; List.iter terminate !children; close stop) loop

type worker = { cancel:file_descr; thread:Thread.t; target:(inet_addr * int) option }
type state = Reserved | Serving of worker | Released
type t = { server:file_descr; interface:interface; publish:string list option; mutable state:state }

let stop t = match t.state with
  | Serving w -> close w.cancel; Thread.join w.thread; t.state <- Reserved
  | Reserved | Released -> ()

let set_target t target = match t.state with
  | Released -> ()
  | Serving w when w.target = target -> ()
  | Reserved | Serving _ ->
      stop t;
      (try for _ = 1 to max_sessions do
         close (fst (accept ~cloexec:true t.server))
       done with Unix_error _ -> ());
      let rd, cancel = pipe ~cloexec:true () in
      match ignore (select [t.server; rd] [] [] 0.); Thread.create (serve t.server t.interface t.publish rd) target with
      | thread -> t.state <- Serving {cancel; thread; target}
      | exception exn -> close rd; close cancel; raise exn

let release t =
  if t.state <> Released then (stop t; close t.server; t.state <- Released)

let bind_socket ip port =
  let fd = socket ~cloexec:true PF_INET SOCK_STREAM 0 in
  try
    setsockopt fd SO_REUSEADDR true;
    bind fd (ADDR_INET (ip, port));
    fd
  with exn -> close fd; raise exn

let reserve ~shared ~interface ~port =
  let publish =
    let admin = Sys.getenv_opt "SWARM_TAILSCALE_ADMIN" = Some "1" in
    match (shared || admin), Sys.getenv_opt "SWARM_TAILSCALE_SOCKET" with
    | true, Some socket when socket <> "" ->
        Some ["tailscale"; "--socket=" ^ socket; "serve"; Printf.sprintf "--tcp=%d" port;
              Printf.sprintf "tcp://127.0.0.1:%d" port]
    | _ -> None in
  let server = bind_socket inet_addr_any port in
  try
    (* On macOS a wildcard SO_REUSEADDR bind can coexist with a specific listener. *)
    Option.iter (fun ip -> close (bind_socket ip port)) (interface server);
    if Option.is_some publish then close (bind_socket inet_addr_loopback port);
    set_nonblock server;
    listen server max_sessions;
    let t = {server; interface; publish; state=Reserved} in
    set_target t None;
    t
  with exn -> close server; raise exn
