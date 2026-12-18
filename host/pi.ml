open Command

let private_json name limit =
  let dir = Config.root ^ "/pi" in
  Config.trusted_dir dir;
  let path = dir ^ "/" ^ name in
  let fd = Config.open_config path in
  let input = Unix.in_channel_of_descr fd in
  Fun.protect ~finally:(fun () -> close_in_noerr input) (fun () ->
    let st = Unix.fstat fd in
    check (st.st_kind = Unix.S_REG && st.st_nlink = 1 && st.st_uid = Unix.geteuid () &&
           st.st_perm land 0o077 = 0 && st.st_size > 0 && st.st_size <= limit)
      "unsafe Host Pi file";
    let data = really_input_string input st.st_size in
    check (In_channel.input_char input = None &&
           {(Unix.lstat path) with st_atime = st.st_atime} = st) "Host Pi file changed";
    let invalid = "invalid Host Pi " ^ name in
    match Yojson.Basic.from_string data with
    | `Assoc fields -> fields
    | _ -> fail invalid
    | exception Yojson.Json_error _ -> fail invalid)

let payload () =
  let invalid = "invalid Host Pi credentials" in
  let key = match private_json "auth.json" 4096 with
    | ["fireworks", `Assoc fields] ->
        Config.exact fields ["type"; "key"];
        (match List.assoc "type" fields, List.assoc "key" fields with
         | `String "api_key", `String key when String.starts_with ~prefix:"fw_" key &&
             String.length key > 3 && String.length key <= 256 &&
             String.for_all (function 'A'..'Z'|'a'..'z'|'0'..'9'|'_'|'-' -> true | _ -> false) key -> key
         | _ -> fail invalid)
    | _ -> fail invalid in
  let settings = private_json "settings.json" 65536 in
  let mcp = private_json "mcp.json" 65536 in
  (match List.assoc_opt "mcpServers" mcp with
   | Some (`Assoc _) -> ()
   | _ -> fail "invalid Host Pi mcp.json");
  Yojson.Basic.to_string (`List [`String key; `Assoc settings; `Assoc mcp])

let initialize ssh =
  let guest input length =
    run ~input ~limit:64 ~timeout:140. "Guest Pi initialization failed"
      (ssh @ ["/opt/homebrew/opt/python@3.11/bin/python3.11"; "-I"; "-c";
              Filename.quote Pi_guest.script; string_of_int length]) in
  let preserved = "existing Guest Pi authorization preserved" in
  match guest null 0 with
  | "preserved" -> preserved
  | "empty" ->
      let data = try payload () with End_of_file -> fail "Host Pi file changed" in
      with_stdin data (fun rd ->
        match guest rd (String.length data) with
        | "installed" -> "Guest Pi settings and MCP installed, Fireworks login verified"
        | "preserved" -> preserved
        | _ -> fail "unexpected Guest Pi login response")
  | _ -> fail "unexpected Guest Pi login status"
