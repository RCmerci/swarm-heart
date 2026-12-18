type mode = Standard | Auto | Cua26

let valid_alias alias =
  let pattern = Str.regexp {|^sh-vm-\([a-z0-9-]+\)-\([0-9a-f]+\)\.swarm$|} in
  Str.string_match pattern alias 0 &&
  let name = Str.matched_group 1 alias and id = Str.matched_group 2 alias in
  String.length id = 32 && String.length name <= 48 &&
  name.[0] <> '-' && name.[String.length name - 1] <> '-'

let parse ?(previous=false) ~signer ~key text =
  match String.split_on_char '\n' (String.trim text) |> List.map String.trim with
  | [_; "Type: ssh-ed25519-cert-v01@openssh.com host certificate"; public; signing; id;
     _; validity; "Principals:"; alias; "Critical Options: (none)"; "Extensions: (none)"]
    when (validity = "Valid: forever" || (previous && String.starts_with ~prefix:"Valid: " validity)) &&
         valid_alias alias && public = "Public key: ED25519-CERT " ^ key &&
         signing = "Signing CA: ED25519 " ^ signer ^ " (using ssh-ed25519)" ->
      let matches prefix = id = "Key ID: \"" ^ prefix ^ alias ^ "\"" in
      let mode = if matches "" then Standard else if matches "auto-v1:" then Auto
        else if matches "cua26-v1:" then Cua26 else invalid_arg "wrong key ID" in
      mode, alias
  | _ -> invalid_arg "untrusted host certificate"
