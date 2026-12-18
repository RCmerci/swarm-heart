open Unix

let ip = inet_addr_loopback
let socket () = socket ~cloexec:true PF_INET SOCK_STREAM 0
let address port = ADDR_INET (ip, port)
let using fd f = Fun.protect ~finally:(fun () -> close fd) (fun () -> f fd)

let listener f =
  using (socket ()) (fun fd ->
    bind fd (address 0);
    listen fd 4;
    match getsockname fd with
    | ADDR_INET (_, port) -> f fd port
    | ADDR_UNIX _ -> assert false)

let readable fd =
  if select [fd] [] [] 3. = ([],[],[]) then failwith "read timed out"

let closed fd =
  readable fd;
  match read fd (Bytes.create 1) 0 1 with
  | 0 | exception Unix_error (ECONNRESET,_,_) -> ()
  | _ -> failwith "connection still active"

let client port f =
  using (socket ()) (fun fd ->
    connect fd (address port);
    f fd)

let session port server f =
  client port (fun c ->
    readable server;
    using (fst (accept ~cloexec:true server)) (f c))

let transfer src dst data =
  let len = Bytes.length data in
  let buf = Bytes.create len in
  let rec receive off =
    if off < len then (
      readable dst;
      let n = read dst buf off (len - off) in
      if n = 0 then failwith "unexpected EOF";
      receive (off + n)) in
  if write src data 0 len <> len then failwith "short write";
  receive 0;
  assert (buf = data)

let backpressure fd =
  set_nonblock fd;
  let data = Bytes.make 65536 'x' in
  let rec fill () =
    match single_write fd data 0 (Bytes.length data) with
    | exception Unix_error ((EAGAIN | EWOULDBLOCK),_,_) -> ()
    | _ -> fill () in
  fill ();
  clear_nonblock fd

let () =
  let port = listener (fun _ port -> port) in
  let local = Option.get (Ssh_forward.interface "lo0") in
  let address = Atomic.make None in
  let interface fd = match Atomic.get address with
    | None -> None
    | Some lookup -> lookup fd in
  let fw = Ssh_forward.reserve ~shared:false ~interface ~port in
  listener (fun server p ->
    Ssh_forward.set_target fw (Some (ip, p));
    let rejected () =
      client port closed;
      assert (select [server] [] [] 0. = ([], [], [])) in
    let accepted () =
      session port server (fun c g -> transfer c g (Bytes.of_string "permitted")) in
    rejected ();
    Atomic.set address (Some local);
    accepted ();
    Atomic.set address (Some (fun _ -> Some (inet_addr_of_string "192.0.2.1")));
    rejected ();
    Atomic.set address None;
    rejected ();
    Atomic.set address (Some local);
    accepted ());
  Ssh_forward.release fw;
  let reserve () = Ssh_forward.reserve ~shared:false ~interface:local ~port in
  using (socket ()) (fun specific ->
    setsockopt specific SO_REUSEADDR true;
    bind specific (ADDR_INET (ip, port));
    listen specific 1;
    match reserve () with
    | exception Unix_error (EADDRINUSE,_,_) -> ()
    | other -> Ssh_forward.release other; failwith "shadowed a specific listener");
  using (socket ()) (fun wildcard ->
    setsockopt wildcard SO_REUSEADDR true;
    bind wildcard (ADDR_INET (inet_addr_any, port));
    listen wildcard 1;
    match reserve () with
    | exception Unix_error (EADDRINUSE,_,_) -> ()
    | other -> Ssh_forward.release other; failwith "shadowed a wildcard listener");
  let fw = reserve () in
  let target p = Ssh_forward.set_target fw (Some (ip, p)) in
  let disable () = Ssh_forward.set_target fw None in
  let occupied () =
    match reserve () with
    | exception Unix_error (EADDRINUSE,_,_) -> ()
    | _ -> failwith "reserved port reused" in
  occupied ();
  client port closed;
  target (listener (fun _ p -> p));
  client port closed;
  listener (fun server p ->
    target p;
    session port server (fun c g ->
      backpressure c;
      transfer g c (Bytes.of_string "still duplex");
      session port server (fun a b -> transfer a b (Bytes.of_string "parallel"));
      disable ()));
  listener (fun first p ->
    target p;
    session port first (fun c g ->
      target p;
      transfer c g (Bytes.init 65536 (fun i -> Char.chr (i mod 251)));
      shutdown c SHUTDOWN_SEND;
      closed g;
      transfer g c (Bytes.of_string "trailer");
      shutdown g SHUTDOWN_SEND;
      closed c);
    session port first (fun c g ->
      listener (fun second q ->
        target q;
        closed c;
        closed g;
        session port second (fun c g ->
          transfer g c (Bytes.of_string "second");
          disable ();
          closed c;
          closed g);
        occupied ();
        client port closed;
        target q;
        session port second (fun c g ->
          Ssh_forward.release fw;
          let next = reserve () in
          Ssh_forward.release fw;
          occupied ();
          Ssh_forward.release next;
          closed c;
          closed g))))

let () =
  let dir = Filename.temp_dir "swarm" "serve" in
  let cli = dir ^ "/tailscale" and log = dir ^ "/invocation" in
  let port = listener (fun _ p -> p) in
  let args = Printf.sprintf "--socket=%s/control.sock serve --tcp=%d tcp://127.0.0.1:%d" dir port port in
  Out_channel.with_open_text cli (fun out ->
    output_string out {|#!/bin/sh
echo "$$ $*" > "$TEST_SERVE"
exec sleep 60
|});
  chmod cli 0o700;
  putenv "PATH" (dir ^ ":" ^ Sys.getenv "PATH");
  putenv "TEST_SERVE" log;
  putenv "SWARM_TAILSCALE_ADMIN" "0";
  putenv "SWARM_TAILSCALE_SOCKET" (dir ^ "/control.sock");
  let interface _ = None in
  let reserve shared = Ssh_forward.reserve ~shared ~interface ~port in
  let private_vm = reserve false in
  listener (fun _ p ->
    Ssh_forward.set_target private_vm (Some (ip, p));
    client port closed;
    assert (not (Sys.file_exists log)));
  Ssh_forward.release private_vm;
  let shared = reserve true in
  client port closed;
  assert (not (Sys.file_exists log));
  listener (fun server p ->
    Ssh_forward.set_target shared (Some (ip, p));
    session port server (fun c g -> transfer c g (Bytes.of_string "shared"));
    let rec started n =
      if n = 0 then failwith "Tailscale Serve did not start";
      if not (Sys.file_exists log) || (stat log).st_size = 0
      then (Thread.delay 0.02; started (n-1))
      else In_channel.with_open_text log In_channel.input_all in
    let invocation = String.trim (started 150) in
    let pid, command = String.split_on_char ' ' invocation |> function
      | pid :: rest -> int_of_string pid, String.concat " " rest
      | [] -> assert false in
    assert (command = args);
    Ssh_forward.set_target shared None;
    client port closed;
    (match kill pid 0 with
     | exception Unix_error (ESRCH,_,_) -> ()
     | () -> failwith "stale Serve process"));
  Ssh_forward.release shared;
  let next = reserve false in
  listener (fun _ p ->
    Ssh_forward.set_target next (Some (ip, p));
    client port closed);
  Ssh_forward.release next;
  unlink log;
  putenv "SWARM_TAILSCALE_ADMIN" "1";
  let admin = reserve false in
  listener (fun server p ->
    Ssh_forward.set_target admin (Some (ip, p));
    session port server (fun c g -> transfer g c (Bytes.of_string "admin")));
  Ssh_forward.release admin;
  if Sys.file_exists log then unlink log;
  unlink cli;
  rmdir dir
