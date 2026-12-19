exception Failure_reason of string
let require condition reason = if not condition then raise (Failure_reason reason)

let valid_alias alias =
  let pattern = Str.regexp {|^sh-vm-\([a-z0-9-]+\)-\([0-9a-f]+\)\.swarm$|} in
  Str.string_match pattern alias 0 && Str.match_end () = String.length alias &&
  let name = Str.matched_group 1 alias and id = Str.matched_group 2 alias in
  String.length id = 32 && String.length name <= 48 &&
  name.[0] <> '-' && name.[String.length name - 1] <> '-'

let validate_header header =
  match String.split_on_char ' ' header with
  | [("standard" | "auto" | "cua26"); alias] when valid_alias alias -> ()
  | _ -> raise (Failure_reason "invalid clone mode or alias")

let parse ~public data =
  match String.split_on_char '\n' data with
  | [header; key; ""] when key = public ->
      validate_header header;
      header ^ "\n"
  | _ -> raise (Failure_reason "invalid clone binding or host key")

external open_public : string -> Unix.file_descr = "swarm_open_public"

let read_public path =
  let channel = Unix.in_channel_of_descr (open_public path) in
  Fun.protect ~finally:(fun () -> close_in_noerr channel) (fun () ->
    let data = Bytes.create 4097 in
    let rec loop offset =
      require (offset < Bytes.length data) "oversized public file";
      match input channel data offset (Bytes.length data - offset) with
      | 0 -> Bytes.sub_string data 0 offset
      | count -> loop (offset + count) in
    loop 0)

let owned_file ~owner ~perm path = match Unix.lstat path with
  | stat ->
      require (stat.st_kind = Unix.S_REG && stat.st_uid = owner &&
               stat.st_nlink = 1 && stat.st_perm = perm) "unsafe clone state";
      true
  | exception Unix.Unix_error (Unix.ENOENT,_,_) -> false

let read path = In_channel.with_open_bin path In_channel.input_all

let write ~perm path data =
  let temp, channel = Filename.open_temp_file ~temp_dir:(Filename.dirname path) "swarm" ".tmp" in
  Fun.protect ~finally:(fun () ->
    close_out_noerr channel;
    if Sys.file_exists temp then Unix.unlink temp) (fun () ->
      output_string channel data;
      close_out channel;
      Unix.chmod temp perm;
      Unix.rename temp path)

let read_receipt ~owner path =
  require (owned_file ~owner ~perm:0o444 path) "SSH not registered";
  let data = read path in
  match String.split_on_char '\n' data with
  | [header; ""] -> validate_header header; data
  | _ -> raise (Failure_reason "invalid boot receipt")

let adopt_staged_key ~owner path =
  match Unix.lstat path with
  | exception Unix.Unix_error (Unix.ENOENT,_,_) -> ()
  | stat ->
      require (stat.st_kind = Unix.S_REG && stat.st_nlink = 1 && stat.st_size <= 4096)
        "unsafe staged key";
      if stat.st_uid <> owner || stat.st_perm <> 0o600 then write ~perm:0o600 path (read path)

let bootstrap ~state ~shared ~receipt ~keygen ~verify =
  let owner = Unix.geteuid () in
  let private_file = owned_file ~owner ~perm:0o600 in
  let unbound = state ^ "/mode-unbound" and binding = state ^ "/identity" in
  let key = state ^ "/host_ed25519" and exchange = shared ^ "/exchange" in
  let request = exchange ^ "/host.pub" in
  try
    require (Unix.realpath exchange = exchange && (Unix.lstat exchange).st_kind = Unix.S_DIR)
      "waiting for Lume exchange";
    let dir = Unix.lstat state in
    require (dir.st_kind = Unix.S_DIR && dir.st_uid = owner && dir.st_perm = 0o700)
      "unsafe clone directory";
    let fresh = private_file unbound and bound = private_file binding in
    require (fresh || bound) "unsealed image";
    if fresh then require (read unbound = "") "invalid unbound marker";
    if fresh && not bound then List.iter (adopt_staged_key ~owner) [key; key ^ ".pub"];
    if not (private_file key) then (
      require (not bound) "missing registered host key";
      ignore (keygen ["-q"; "-t"; "ed25519"; "-C"; ""; "-N"; ""; "-f"; key]));
    require (private_file key && private_file (key ^ ".pub")) "incomplete host key pair";
    let public = keygen ["-y"; "-f"; key] in
    require (String.length public = 80 && String.starts_with ~prefix:"ssh-ed25519 " public)
      "invalid host key";
    (match Unix.lstat request with
     | exception Unix.Unix_error (Unix.ENOENT,_,_) -> write ~perm:0o600 request (public ^ "\n")
     | _ -> require (read_public request = public ^ "\n") "published host key changed");
    let data = read_public (shared ^ "/binding/identity") in
    let header = parse ~public data in
    if bound then require (read binding = data) "clone identity changed";
    if not (bound && not fresh && owned_file ~owner ~perm:0o444 receipt && read receipt = header) then (
      verify ();
      if not bound then write ~perm:0o600 binding data;
      if fresh then Unix.unlink unbound;
      write ~perm:0o444 receipt header)
  with exn ->
    (try Unix.unlink receipt with Unix.Unix_error (Unix.ENOENT,_,_) -> ());
    raise exn
