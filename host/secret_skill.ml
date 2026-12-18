open Command

let share () =
  let path = Config.root ^ "/swarm-secrets" in
  (try Unix.mkdir path 0o700 with Unix.Unix_error (Unix.EEXIST, _, _) -> ());
  Enrollment.check_dir path;
  path

let read path mode =
  let fd = Config.open_config path in
  let input = Unix.in_channel_of_descr fd in
  Fun.protect ~finally:(fun () -> close_in_noerr input) (fun () ->
    let stat = Unix.fstat fd in
    check (stat.st_kind = Unix.S_REG && stat.st_uid = Unix.geteuid () &&
           stat.st_nlink = 1 && stat.st_perm = mode && stat.st_size > 0 && stat.st_size <= 65536)
      "unsafe secrets-inspect file";
    let data = really_input_string input stat.st_size in
    check (In_channel.input_char input = None &&
           {(Unix.lstat path) with st_atime = stat.st_atime} = stat)
      "secrets-inspect file changed";
    data)

let install ssh =
  let skills = Config.root ^ "/skills" in
  let directory = skills ^ "/secrets-inspect" in
  match Unix.lstat directory with
  | exception Unix.Unix_error (Unix.ENOENT, _, _) -> ()
  | _ ->
      Config.trusted_dir skills;
      Config.trusted_dir directory;
      let skill = read (directory ^ "/SKILL.md") 0o600 in
      let cli = read (directory ^ "/secrets-inspect") 0o700 in
      let data = Yojson.Basic.to_string (`Assoc ["skill", `String skill; "cli", `String cli]) in
      let error = "secrets-inspect installation failed" in
      with_stdin data (fun input ->
        let reply = run ~input ~limit:64 error
          (ssh @ ["/opt/homebrew/opt/python@3.11/bin/python3.11"; "-I"; "-c";
                  Filename.quote Secret_guest.script]) in
        check (reply = "installed") error)
