open Command

let validate ip =
  let addr = try Unix.inet_addr_of_string ip with Failure _ -> fail "invalid address" in
  check (Unix.string_of_inet_addr addr = ip && String.contains ip '.' && not (String.contains ip ':'))
    "invalid address";
  let first = int_of_string (List.hd (String.split_on_char '.' ip)) in
  check (first > 0 && first <> 127 && first < 224) "invalid Guest address";
  ip

let resolve = function
  | `String ip -> validate ip
  | _ -> fail "Guest address unavailable"
