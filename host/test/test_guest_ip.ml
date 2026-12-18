let reject f =
  match f () with
  | exception Command.Error _ -> ()
  | _ -> failwith "unsafe address accepted"

let () =
  let ip = "192.168.64.2" in
  assert (Guest_ip.resolve (`String ip) = ip);
  List.iter (fun value -> reject (fun () -> Guest_ip.resolve value))
    [`Null; `Bool true; `String ""; `String "bad"; `String "::1"];
  List.iter (fun address -> reject (fun () -> Guest_ip.resolve (`String address)))
    ["192.0.2.024"; "192.0.2.256"; "192.0.2.24x"; "0.0.0.0"; "127.0.0.1";
     "224.0.0.1"; "255.255.255.255"; "192.0.2.24)"]
