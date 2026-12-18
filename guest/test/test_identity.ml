open Identity

let alias = "sh-vm-demo-" ^ String.make 32 'a' ^ ".swarm"
let parse ?(key="key") ?(principal=alias) ?(signer="ca") id =
  parse ~signer ~key (String.concat "\n" ["cert:";
    "Type: ssh-ed25519-cert-v01@openssh.com host certificate";
    "Public key: ED25519-CERT key"; "Signing CA: ED25519 ca (using ssh-ed25519)";
    "Key ID: \"" ^ id ^ "\""; "Serial: 0"; "Valid: forever"; "Principals:";
    principal; "Critical Options: (none)"; "Extensions: (none)"])

let reject f = match f () with exception Invalid_argument _ -> () | _ -> assert false
let () =
  assert (parse alias = (Standard, alias));
  assert (parse ("auto-v1:" ^ alias) = (Auto, alias));
  assert (parse ("cua26-v1:" ^ alias) = (Cua26, alias));
  reject (fun () -> parse ~signer:"other" alias);
  reject (fun () -> parse ~key:"other" alias);
  reject (fun () -> parse ~principal:(alias ^ "\nextra") alias);
  reject (fun () -> parse ~principal:"bad" "bad");
  reject (fun () -> parse ("unknown:" ^ alias));
  reject (fun () -> parse ("auto-v1:other"))
