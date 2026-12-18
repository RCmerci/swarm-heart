exception Error of string
let fail message = raise (Error message)
let check condition message = if not condition then fail message
let close fd = try Unix.close fd with Unix.Unix_error _ -> ()
let now = Unix.gettimeofday
let null = Unix.openfile "/dev/null" [Unix.O_RDWR; Unix.O_CLOEXEC] 0

(* Drain large enrollment payloads concurrently with the SSH subprocess. *)
let with_stdin data use =
  let rd, wr = Unix.pipe ~cloexec:true () in
  let writer = Thread.create (fun () ->
    let output = Unix.out_channel_of_descr wr in
    Fun.protect ~finally:(fun () -> close_out_noerr output) (fun () ->
      try output_string output data with Sys_error _ -> ())) () in
  Fun.protect ~finally:(fun () -> close rd; Thread.join writer) (fun () -> use rd)

let spawn input output = function
  | [] -> invalid_arg "empty command"
  | exe :: _ as args -> Unix.create_process exe (Array.of_list args) input output null

let rec wait pid flags =
  try Unix.waitpid flags pid with Unix.Unix_error (Unix.EINTR, _, _) -> wait pid flags

let terminate pid =
  (try Unix.kill pid Sys.sigkill with Unix.Unix_error _ -> ());
  ignore (wait pid [])

let run ?(raw=false) ?(limit=65536) ?(timeout=15.) ?(input=null) ?env ?(merge=false) ?output message args =
  let rd, wr = Unix.pipe ~cloexec:true () in
  Fun.protect ~finally:(fun () -> close rd; close wr) (fun () ->
    let deadline = now () +. timeout in
    let buf = Bytes.create 4096 and result = Buffer.create 128 in
    Unix.set_nonblock rd;
    let out = Option.value ~default:wr output in
    let pid = match env with
      | None -> spawn input out args
      | Some env -> Unix.create_process_env (List.hd args) (Array.of_list args) env input out (if merge then out else null) in
    let finished = ref false in
    Fun.protect ~finally:(fun () -> if not !finished then terminate pid) (fun () ->
      let rec drain () =
        match Unix.read rd buf 0 (Bytes.length buf) with
        | 0 -> ()
        | n -> check (Buffer.length result + n <= limit) message;
               Buffer.add_subbytes result buf 0 n; drain ()
        | exception Unix.Unix_error ((Unix.EAGAIN | Unix.EWOULDBLOCK), _, _) -> ()
      in
      let rec poll () =
        drain ();
        match wait pid [Unix.WNOHANG] with
        | 0, _ -> check (now () < deadline) message; Thread.delay 0.05; poll ()
        | _, status -> finished := true;
                       check (status = Unix.WEXITED 0) message;
                       drain (); let data = Buffer.contents result in
                       if raw then data else String.trim data
      in poll ()))
