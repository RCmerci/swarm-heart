open Command
open Config

external open_public : string -> Unix.file_descr = "swarm_open_public"

let read path =
  let channel = Unix.in_channel_of_descr (open_public path) in
  Fun.protect ~finally:(fun () -> close_in_noerr channel) (fun () ->
    let data = really_input_string channel 80 in
    check (input_char channel = '\n' && In_channel.input_char channel = None) "invalid key length";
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
  id

let share id =
  let dir = root ^ "/" ^ generation id in
  check_dir dir;
  check_dir (dir ^ "/exchange");
  dir ^ "/exchange"

let principal name id = "sh-vm-" ^ slug name ^ "-" ^ generation id ^ ".swarm"

let fingerprint key =
  match String.split_on_char ' ' key with
  | "ssh-ed25519" :: blob :: _ ->
      let digest = Digestif.SHA256.(to_raw_string (digest_string (Base64.decode_exn blob))) in
      "SHA256:" ^ Base64.encode_exn ~pad:false digest
  | _ -> fail "expected an Ed25519 key"

let certificate ?(verify=fun _ -> true) path =
  match Unix.lstat path with
  | exception Unix.Unix_error (Unix.ENOENT,_,_) -> None
  | stat ->
      check_file path;
      if stat.st_size > 4096 then None else
      let input = open_public path in
      let channel = Unix.in_channel_of_descr input in
      Fun.protect ~finally:(fun () -> close_in_noerr channel) (fun () ->
        let length = in_channel_length channel in
        check (length <= 4096) "oversized certificate";
        let data = really_input_string channel length in
        if String.starts_with ~prefix:"ssh-ed25519-cert-v01@openssh.com " data &&
           not (String.contains (String.trim data) '\n') && verify input
        then Some data else None)

let reusable ~key ~signer ~alias ~key_id input =
  (* Rewind the descriptor for ssh-keygen so it checks the same file we read. *)
  ignore (Unix.lseek input 0 Unix.SEEK_SET);
  match run ~input "invalid host certificate" ["ssh-keygen";"-Lf";"-"] with
  | exception Error _ -> false
  | info ->
      match String.split_on_char '\n' info |> List.map String.trim with
      | [_; "Type: ssh-ed25519-cert-v01@openssh.com host certificate"; public; signing; id;
         _; "Valid: forever"; "Principals:"; principal; "Critical Options: (none)"; "Extensions: (none)"] ->
          public = "Public key: ED25519-CERT " ^ fingerprint key &&
          signing = "Signing CA: ED25519 " ^ fingerprint signer ^ " (using ssh-ed25519)" &&
          id = "Key ID: \"" ^ key_id ^ "\"" && principal = alias
      | _ -> false

let publish ~mode ~signer id name =
  let dir = root ^ "/" ^ generation id in
  let exchange = share id in
  let request = exchange ^ "/host.pub" in
  match Unix.lstat request with
  | exception Unix.Unix_error (Unix.ENOENT,_,_) -> false
  | _ ->
    let key = read request in
    check (String.length key = 80 && String.starts_with ~prefix:"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" key &&
           String.for_all (function 'A'..'Z' | 'a'..'z' | '0'..'9' | '+' | '/' -> true | _ -> false)
             (String.sub key 12 68)) "invalid host key";
    let pin = dir ^ "/host.pub" in
    (match Unix.lstat pin with
     | exception Unix.Unix_error (Unix.ENOENT,_,_) ->
         let temp, channel = Filename.open_temp_file ~temp_dir:dir "pin" ".pub" in
         Fun.protect ~finally:(fun () -> close_out_noerr channel; if Sys.file_exists temp then Unix.unlink temp) (fun () ->
           output_string channel (key ^ "\n"); close_out channel;
           ignore (run "invalid host key" ["ssh-keygen";"-lf";temp]);
           Unix.rename temp pin)
     | _ -> check (read pin = key) "clone key changed");
    let ca = root ^ "/host_ca" and alias = principal name id in
    let key_id = match mode with
      | `Auto -> "auto-v1:" ^ alias
      | `Cua26 -> "cua26-v1:" ^ alias
      | `Standard -> alias in
    check_file ~secret:true ca;
    let cert = dir ^ "/host-cert.pub" in
    let target = exchange ^ "/host-cert.pub" in
    let current = certificate target in
    let data = match certificate ~verify:(reusable ~key ~signer ~alias ~key_id) cert with
    | Some data -> data
    | _ ->
      let temp = dir ^ "/sign.pub" and signed = dir ^ "/sign-cert.pub" in
      List.iter (fun path -> match Unix.lstat path with
        | exception Unix.Unix_error (Unix.ENOENT,_,_) -> ()
        | _ -> check_file path; Unix.unlink path) [temp;signed];
      Out_channel.with_open_text temp (fun channel -> output_string channel (key ^ "\n"));
      ignore (run "host signing failed" ["ssh-keygen";"-q";"-s";ca;"-h";"-I";key_id;
        "-n";alias;"-V";"always:forever";temp]);
      Unix.unlink temp;
      Unix.rename signed cert;
      In_channel.with_open_bin cert In_channel.input_all in
    if current <> Some data then (
      let temp, channel = Filename.open_temp_file ~temp_dir:dir "publish" ".pub" in
      output_string channel data;
      close_out channel;
      Unix.rename temp target);
    true
