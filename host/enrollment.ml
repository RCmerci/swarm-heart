open Command
open Config

external open_public : string -> Unix.file_descr = "swarm_open_public"
external publish_new : string -> string -> bool = "swarm_publish"

let validate key =
  let invalid = "invalid SSH public key" in
  check
    (String.length key = 80 && String.starts_with ~prefix:"ssh-ed25519 " key)
    invalid;
  let blob = String.sub key 12 68 in
  match Base64.decode blob with
  | Ok data
    when String.length data = 51
         && String.starts_with
              ~prefix:"\000\000\000\011ssh-ed25519\000\000\000\032" data
         && Base64.encode_exn data = blob ->
      ()
  | _ -> fail invalid

let read path =
  let channel = Unix.in_channel_of_descr (open_public path) in
  Fun.protect ~finally:(fun () -> close_in_noerr channel) (fun () ->
    let length = in_channel_length channel in
    check (length <= 4096) "oversized public file";
    let data = really_input_string channel length in
    check (In_channel.input_char channel = None) "public file changed";
    data)

let check_dir path =
  let stat = Unix.lstat path in
  check (stat.st_kind = Unix.S_DIR && stat.st_uid = Unix.geteuid () &&
         stat.st_perm = 0o700 && Unix.realpath path = path) "unsafe private directory"

let check_file ?(secret=false) path =
  let stat = Unix.lstat path in
  check (stat.st_kind = Unix.S_REG && stat.st_uid = Unix.geteuid () &&
         stat.st_nlink = 1 && stat.st_perm land (if secret then 0o077 else 0o022) = 0)
    "unsafe host file"

let generation id =
  check (String.length id = 32 && String.for_all (function
    | 'a'..'f' | '0'..'9' -> true | _ -> false) id) "invalid clone ID";
  id

let create () =
  let id = run "UUID failed" ["/usr/bin/uuidgen"] |> String.lowercase_ascii
    |> String.split_on_char '-' |> String.concat "" |> generation in
  Unix.mkdir (root ^ "/" ^ id) 0o700;
  Unix.mkdir (root ^ "/" ^ id ^ "/exchange") 0o700;
  Unix.mkdir (root ^ "/" ^ id ^ "/binding") 0o700;
  id

let directory id name =
  let dir = root ^ "/" ^ generation id in
  check_dir dir;
  let path = dir ^ "/" ^ name in
  check_dir path;
  path

let exchange id = directory id "exchange"
let binding id = directory id "binding"
let alias name id = "sh-vm-" ^ slug name ^ "-" ^ generation id ^ ".swarm"

let pinned ~mode name id =
  let path = binding id ^ "/identity" in
  match Unix.lstat path with
  | exception Unix.Unix_error (Unix.ENOENT, _, _) -> None
  | _ ->
      match String.split_on_char '\n' (read path) with
      | [header; key; ""] when header = mode ^ " " ^ alias name id ->
          validate key;
          Some key
      | _ -> fail "invalid VM binding"

let offered id =
  let request = exchange id ^ "/host.pub" in
  match Unix.lstat request with
  | exception Unix.Unix_error (Unix.ENOENT, _, _) -> None
  | _ ->
      match String.split_on_char '\n' (read request) with
      | [key; ""] -> validate key; Some key
      | _ -> fail "invalid host key"

let enroll ~mode name id =
  match offered id with
  | None -> None
  | Some key ->
      let pin () = pinned ~mode name id in
      let current = match pin () with
      | Some _ as existing -> existing
      | None ->
        let dir = binding id in
        let temp, channel = Filename.open_temp_file ~temp_dir:dir ~perms:0o600 "bind" ".tmp" in
        Fun.protect ~finally:(fun () ->
          close_out_noerr channel;
          try Unix.unlink temp with Unix.Unix_error (Unix.ENOENT, _, _) -> ()) (fun () ->
          Printf.fprintf channel "%s %s\n%s\n" mode (alias name id) key;
          flush channel;
          Unix.fsync (Unix.descr_of_out_channel channel);
          close_out channel;
          ignore (publish_new temp (dir ^ "/identity")));
        pin () in
      check (current = Some key) "clone key changed";
      Some key
