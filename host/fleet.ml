open Command
open Config

type key_status = [ `Unset | `Applied | `Policy_required | `Failed ]
type state = Stopped | Provisioning | Ready of {ip:string; host_key:string; sync:key_status}
           | Failed | Enrolling | Retrying
type mode = Auto | Managed | Shared | Cua26 | Gui | Terminal
type vm = {
  name:string; mode:mode; mutable spec:blueprint option; identity:string; id:string;
  port:int; mutable forward:Ssh_forward.t option;
  lock:Mutex.t; mutable epoch:int; mutable state:state; keys:Mutex.t
}

let state vm = Mutex.protect vm.lock (fun () -> vm.state)
let current_epoch vm epoch = Mutex.protect vm.lock (fun () -> vm.epoch = epoch)

let set_state vm state =
  let target = match state with
    | Ready {sync; _} when vm.mode = Shared && sync <> `Applied -> None
    | Ready {ip; _} -> Some (Unix.inet_addr_of_string ip, 22)
    | _ -> None in
  Option.iter (fun relay -> Ssh_forward.set_target relay target) vm.forward;
  vm.state <- state

let new_epoch vm state =
  Mutex.protect vm.lock (fun () ->
    vm.epoch <- vm.epoch + 1;
    set_state vm state;
    vm.epoch)

let desktop vm = vm.mode = Managed || vm.mode = Shared || vm.mode = Cua26 || vm.mode = Gui
let shared_spec = {image="base-image"; gui=true; init=Vm_only}

let check_shared spec =
  let valid =
    try
      trusted_dir directory;
      spec = Some shared_spec && load (Filename.concat directory "shared-desktop.yaml") = shared_spec
    with Error _ | Failure _ | Unix.Unix_error _ | Sys_error _ | End_of_file -> false in
  check valid "VM requires shared-desktop blueprint"

let binding_mode vm = match vm.mode with
  | Auto -> "auto" | Cua26 -> "cua26"
  | Managed | Shared | Gui | Terminal -> "standard"

let pinned vm =
  match Enrollment.pinned ~mode:(binding_mode vm) vm.name vm.id with
  | Some key -> key
  | None -> fail "VM not enrolled"

let fleet = Atomic.make []
let writer = Mutex.create ()
let physical name = "sh-vm-" ^ name
let record name = root ^ "/" ^ name ^ ".vm"
let location name = storage ^ "/" ^ physical name
let absent path = match Unix.lstat path with
  | _ -> false | exception Unix.Unix_error (Unix.ENOENT,_,_) -> true

let identity name =
  trusted_dir storage;
  let path = location name in
  trusted_dir path;
  let stat = Unix.lstat path in
  check (stat.st_uid = Unix.geteuid ()) "invalid VM directory";
  Printf.sprintf "lume:%d:%d" stat.st_dev stat.st_ino

let marker name = location name ^ "/.swarm-id"
let owned vm =
  check (vm.identity = identity vm.name) "VM ownership changed";
  Enrollment.check_file (marker vm.name);
  check (In_channel.with_open_text (marker vm.name) In_channel.input_all = vm.id) "wrong clone"

let lume vm command options =
  owned vm;
  ["lume";command;physical vm.name;"--storage";storage] @ options

external try_lock : Unix.file_descr -> bool = "swarm_try_lock"

let with_lock name action =
  let path = storage ^ "/" ^ name ^ "/config.json" in
  Enrollment.check_file path;
  let fd = Unix.openfile path [Unix.O_RDONLY;Unix.O_CLOEXEC] 0 in
  Fun.protect ~finally:(fun () -> close fd) (fun () -> action (try_lock fd))

let details name =
  let data = run "cannot query Lume" ["lume";"get";name;"--storage";storage;"--format";"json"] in
  let open Yojson.Basic.Util in
  match Yojson.Basic.from_string data with
  | `List [item] when member "name" item = `String name &&
                      member "locationName" item = `String storage &&
                      member "os" item = `String "macOS" && member "savedState" item = `Bool false ->
      (match member "status" item with
       | `String "running" -> true, item
       | `String "stopped" -> false, `Null
       | _ -> fail "unsupported Lume state")
  | _ -> fail "unexpected Lume VM"

let inspect vm =
  owned vm;
  let name = physical vm.name in
  let active, item = details name in
  with_lock name (fun free -> check (active <> free) "inconsistent Lume run lock");
  active, item

let running vm = fst (inspect vm)

let guest_ip item = Guest_ip.resolve (Yojson.Basic.Util.member "ipAddress" item)

let address vm = match inspect vm with
  | true, item -> guest_ip item
  | _ -> fail "VM stopped"

let ssh vm ip =
  owned vm;
  let alias = Enrollment.alias vm.name vm.id and key = pinned vm in
  Enrollment.check_file ~secret:true (root ^ "/identity");
  ["ssh"; "-F"; "/dev/null"; "-T"; "-i"; root ^ "/identity";
   "-oBatchMode=yes"; "-oPubkeyAcceptedAlgorithms=ssh-ed25519";
   "-oPreferredAuthentications=publickey"; "-oIdentitiesOnly=yes"; "-oIdentityAgent=none";
   "-oClearAllForwardings=yes"; "-oEscapeChar=none"; "-oUpdateHostKeys=no";
   "-oStrictHostKeyChecking=yes"; "-oGlobalKnownHostsFile=/dev/null";
   "-oUserKnownHostsFile=/dev/null"; "-oVerifyHostKeyDNS=no"; "-oConnectTimeout=5";
   "-oHostKeyAlgorithms=ssh-ed25519"; "-oHostKeyAlias=" ^ alias;
   "-oKnownHostsCommand=/bin/echo " ^ alias ^ " " ^ key; "lume@" ^ Guest_ip.validate ip]

let check_binding vm ip =
  let args = ["/usr/local/bin/swarm-guest"; "check-binding"; binding_mode vm;
              Enrollment.alias vm.name vm.id] in
  check (run ~raw:true "VM binding refused" (ssh vm ip @ args) = "ready\n")
    "VM binding mismatch"

let ready vm ip =
  check (run ~raw:true "SSH unavailable" (ssh vm ip @ ["/usr/bin/id";"-un"]) = "lume\n")
    "unexpected SSH identity";
  check_binding vm ip;
  address vm = ip

let persist path write =
  let temp, channel = Filename.open_temp_file ~temp_dir:(Filename.dirname path) ~perms:0o600 "vm" ".new" in
  Fun.protect ~finally:(fun () ->
    close_out_noerr channel;
    try Unix.unlink temp with Unix.Unix_error (Unix.ENOENT,_,_) -> ()) (fun () ->
    write channel;
    flush channel;
    Unix.fsync (Unix.descr_of_out_channel channel);
    close_out channel;
    Sys.rename temp path)

let registration vm blueprint spec =
  let mode = match vm.mode with
    | Auto -> "auto-v1" | Managed -> "desktop-v1" | Shared -> "shared-desktop-v1" | Cua26 -> "cua26-v1"
    | Gui -> "gui" | Terminal -> "terminal" in
  Printf.sprintf "%s\n%s\n%s\n%s\n%s\n" blueprint vm.identity vm.id mode (snapshot spec)

let save vm blueprint spec =
  persist (record vm.name) (fun channel -> output_string channel (registration vm blueprint spec))

let check_shared_vm vm =
  check (vm.mode = Shared) "VM requires shared-desktop blueprint";
  check_shared vm.spec;
  let path = record vm.name in
  Enrollment.check_file path;
  let expected = registration vm "shared-desktop" shared_spec in
  check ((Unix.lstat path).st_size = String.length expected &&
         In_channel.with_open_text path In_channel.input_all = expected)
    "VM requires shared-desktop blueprint"

let first_port = 2201
let last_port = 2299

let port_file id =
  let dir = root ^ "/" ^ Enrollment.generation id in
  Enrollment.check_dir dir;
  dir ^ "/ssh-port"

let read_port id =
  let path = port_file id in
  if absent path then None else (
    Enrollment.check_file ~secret:true path;
    check ((Unix.lstat path).st_size <= 6) "invalid SSH port file";
    let text = In_channel.with_open_text path In_channel.input_all in
    match int_of_string_opt (String.trim text) with
    | Some port when port >= first_port && port <= last_port && text = Printf.sprintf "%d\n" port ->
        Some port
    | _ -> fail "invalid SSH port file")

let save_port id port =
  persist (port_file id) (fun channel -> Printf.fprintf channel "%d\n" port)

let assigned vms port = List.exists (fun vm -> vm.port = port) vms

let allocate ~shared interface vms =
  let rec reserve port =
    check (port <= last_port) "no free SSH port";
    if assigned vms port then reserve (port + 1) else
    match Ssh_forward.reserve ~shared ~interface ~port with
    | relay -> port, relay
    | exception Unix.Unix_error (Unix.EADDRINUSE, _, _) -> reserve (port + 1)
    | exception Unix.Unix_error _ -> fail "cannot bind SSH port" in
  reserve first_port

(* Consume the grant on disk before sending anything. A restart or logout
   must never turn monitoring into another login attempt. *)
let initialize vm epoch ip =
  match vm.spec with
  | Some ({init=Once {devin; pi}; _} as spec) ->
      let blueprint = match vm.mode with
        | Auto -> "auto" | Managed -> "desktop"
        | _ -> fail "invalid initialization mode" in
      Mutex.protect writer (fun () ->
        check (current_epoch vm epoch) "VM changed";
        owned vm;
        let consumed = {spec with init=Vm_only} in
        save vm blueprint consumed;
        vm.spec <- Some consumed);
      let login name initialize =
        let result =
          try
            check (List.assoc_opt blueprint (blueprints ()) = Some spec) "blueprint grant changed";
            check (current_epoch vm epoch && address vm = ip) "VM changed";
            initialize (ssh vm ip)
          with
          | Error message -> message
          | Failure _ | Sys_error _ | Unix.Unix_error _ -> name ^ " initialization unavailable" in
        Printf.eprintf "%s: %s\n%!" vm.name result in
      if pi then login "Pi" Pi.initialize;
      if devin then login "Devin" (Devin.initialize ~desktop:(vm.mode = Managed))
  | _ -> ()

let sync_keys vm ip =
  let clone = if vm.mode = Shared then Some vm.id else None in
  try (Ssh_keys.apply ~clone (ssh vm ip) :> key_status)
  with _ -> Printf.eprintf "%s: SSH key installation failed\n%!" vm.name; `Failed

let monitor vm epoch =
  let active () = current_epoch vm epoch in
  let skill_installed = ref false in
  let update state = Mutex.protect vm.lock (fun () ->
    check (vm.epoch = epoch) "VM changed";
    set_state vm state;
    if state = Stopped then vm.epoch <- epoch + 1) in
  let next = ref 0. in
  while active () do
    (try
       match inspect vm with
       | false, _ -> update Stopped
       | true, item ->
         (match state vm with
          | Retrying -> next := 0.
          | Ready {ip; _} when guest_ip item <> ip ->
              update Retrying; next := 0.
          | _ -> ());
         if active () && now () >= !next then (
           (match Enrollment.enroll ~mode:(binding_mode vm) vm.name vm.id with
           | None -> update Enrolling
           | Some host_key ->
             let ip = address vm in
             check (ready vm ip && running vm) "not ready";
             if not !skill_installed then (
               check (active ()) "VM changed";
               (try Secret_skill.install (ssh vm ip)
                with exn ->
                  Printf.eprintf "%s: secrets-inspect installation failed, retrying\n%!" vm.name;
                  raise exn);
               skill_installed := true);
             initialize vm epoch ip;
             Mutex.protect vm.keys (fun () ->
               check (active ()) "VM changed";
               let sync = match state vm with
                 | Ready {sync=(`Applied | `Policy_required | `Unset) as status; _} -> status
                 | _ -> sync_keys vm ip in
               check (address vm = ip) "VM address changed";
               update (Ready {ip; host_key; sync})));
           next := now () +. 20.)
     with _ ->
       next := 0.;
       if active () then (try update Retrying with Error _ -> ()));
    if active () then Thread.delay 5.
  done

let start vm =
  check (not (running vm)) "already running";
  let epoch = new_epoch vm Provisioning in
  try
    Mutex.protect vm.lock (fun () ->
      if Option.is_none vm.forward then
        try vm.forward <- Some (Ssh_forward.reserve ~shared:(vm.mode = Shared)
                                  ~interface:(ssh_interface ()) ~port:vm.port)
        with Unix.Unix_error _ -> fail "cannot bind SSH port");
    let display = if desktop vm then ["--display";"native"] else ["--no-display"] in
    Vm_process.launch (lume vm "run" (display @ ["--vnc";"disabled";
      "--shared-dir";Enrollment.exchange vm.id ^ ":rw";
      "--shared-dir";Enrollment.binding vm.id ^ ":ro";
      "--shared-dir";Secret_skill.share () ^ ":ro";"--network";network]));
    (* Do not let a second start or a stop race the first run lock. *)
    let deadline = now () +. 15. in
    let rec confirm () =
      if not (try running vm with Error _ -> false) then (
        check (now () < deadline) "Lume startup not confirmed";
        Thread.delay 0.2;
        confirm ()) in
    confirm ();
    ignore (Thread.create (monitor vm) epoch)
  with exn -> ignore (new_epoch vm Failed); raise exn

let stop vm =
  let epoch = new_epoch vm Retrying in
  try
    if running vm then ignore (run ~timeout:60. "stop failed" (lume vm "stop" []));
    check (not (running vm)) "still running";
    ignore (new_epoch vm Stopped)
  with exn ->
    if Option.is_some vm.forward then ignore (Thread.create (monitor vm) epoch)
    else ignore (new_epoch vm Failed);
    raise exn

let check_image image =
  trusted_dir storage;
  check (not (Filename.is_relative storage)) "absolute Lume storage required";
  trusted_dir (storage ^ "/" ^ image);
  check (absent (storage ^ "/" ^ image ^ "/.swarm-id")) "cannot clone a VM";
  check (not (fst (details image))) "base image running"

let reset vm =
  owned vm;
  let spec = match vm.spec with Some spec -> spec | None -> fail "missing VM snapshot" in
  if vm.mode = Shared then check_shared vm.spec;
  check_image spec.image;
  let pin = pinned vm in
  let check_pin () =
    check (pinned vm = pin) "clone key changed";
    Option.iter (fun key -> check (key = pin) "clone key changed") (Enrollment.offered vm.id) in
  check_pin ();
  let identity = root ^ "/identity" in
  Enrollment.check_file ~secret:true identity;
  let management = run "invalid management key" ["ssh-keygen"; "-y"; "-P"; ""; "-f"; identity] in
  let management = match String.split_on_char ' ' management with
    | algorithm :: blob :: _ -> algorithm ^ " " ^ blob
    | _ -> fail "invalid management key" in
  Enrollment.validate management;
  let image = storage ^ "/" ^ spec.image ^ "/disk.img" in
  let disk = location vm.name ^ "/disk.img" in
  let disk_id path =
    Enrollment.check_file path;
    let st = Unix.LargeFile.lstat path in
    st.st_dev, st.st_ino, st.st_size in
  let source = disk_id image and original = disk_id disk in
  let _, _, size = source and _, _, capacity = original in
  check (size = capacity) "disk size mismatch";
  let was_running = running vm in
  with_lock spec.image (fun free ->
    check free "base image locked";
    stop vm;
    try
      with_lock (physical vm.name) (fun free ->
        check free "VM locked";
        owned vm;
        let temp = location vm.name ^ "/.reset-" ^ run "UUID failed" ["/usr/bin/uuidgen"] in
        Unix.mkdir temp 0o700;
        let staged = temp ^ "/disk.img" in
        Fun.protect ~finally:(fun () ->
          (try Unix.unlink staged with Unix.Unix_error _ -> ());
          (try Unix.rmdir temp with Unix.Unix_error _ -> ())) (fun () ->
          ignore (run ~timeout:180. "disk reset failed" ["/usr/bin/python3";"-I";"-c";
            Reset_disk.script;image;disk;staged;pin;management]);
          owned vm;
          Enrollment.check_file ~secret:true staged;
          check_pin ();
          check (disk_id disk = original && disk_id image = source) "disk reset failed";
          Unix.rename staged disk))
    with exn ->
      if was_running then (try start vm with _ -> fail "reset aborted and restart failed");
      raise exn);
  if was_running then (try start vm with _ -> fail "disk reset complete but start failed")

let register name mode spec identity id port forward =
  {name; mode; spec; identity; id; port; forward; lock=Mutex.create (); epoch=0;
   state=(if Option.is_some forward then Provisioning else Failed); keys=Mutex.create ()}

let restore specs =
  let load file =
    let name = slug (Filename.chop_extension file) in
    Enrollment.check_file (record name);
    let fields = In_channel.with_open_text (record name) (fun channel ->
      check (In_channel.length channel <= 8192L) "VM record too large";
      In_channel.input_lines channel) in
    let blueprint, identity, id, marker, extra = match fields with
      | bp :: identity :: id :: rest ->
          let marker, extra = match rest with [] -> "", [] | marker :: extra -> marker, extra in
          slug bp, identity, Enrollment.generation id, marker, extra
      | _ -> fail "invalid VM record" in
    check ((blueprint = "cua26") = (marker = "cua26-v1")) "Cua registration mismatch";
    check ((blueprint = "shared-desktop") = (marker = "shared-desktop-v1")) "shared registration mismatch";
    let mode = match marker with
      | "cua26-v1" -> Cua26
      | "shared-desktop-v1" -> Shared
      | "auto-v1" when blueprint = "auto" -> Auto
      | "desktop-v1" when blueprint <> "auto" -> Managed
      | "gui" when blueprint <> "auto" -> Gui
      | ("" | "terminal") when blueprint = "devin" -> Terminal
      | "" when blueprint <> "auto" -> Gui
      | _ -> fail "invalid VM mode" in
    let gui = mode = Gui || mode = Managed || mode = Shared || mode = Cua26 in
    let spec = match extra with
      | [] when mode <> Cua26 && mode <> Shared ->
          (* Older records only stored the blueprint name. Never infer a new mode. *)
          (match List.assoc_opt blueprint specs with
           | Some (spec : blueprint) when spec.gui = gui -> Some {spec with init=Vm_only}
           | _ -> None)
      | [line] when marker <> "" ->
          check (mode <> Shared || line = snapshot shared_spec) "invalid shared snapshot";
          let spec = parse_snapshot line in
          check_init blueprint spec;
          check (spec.init = Vm_only || mode = Auto || mode = Managed) "invalid initialization mode";
          check ((mode = Cua26) = (spec.image = "cua26")) "Cua snapshot mismatch";
          check (spec.gui = gui) "VM snapshot mode mismatch";
          Some spec
      | _ -> fail "invalid VM snapshot" in
    id, mode = Shared, fun port forward ->
      let vm = register name mode spec identity id port forward in
      (match extra, spec with
       | [], Some spec ->
           (try owned vm; save vm blueprint spec
            with Error _ | Sys_error _ | Unix.Unix_error _ ->
              prerr_endline ("could not persist runtime configuration for " ^ name))
       | _ -> ());
      vm in
  let interface = ssh_interface () in
  let entries = Sys.readdir root |> Array.to_list |> List.sort compare
    |> List.filter_map (fun file ->
      if not (Filename.check_suffix file ".vm") then None
      else try Some (load file) with
        | Error _ | Unix.Unix_error _ | Sys_error _ | Failure _ ->
            prerr_endline "skipping invalid VM registration"; None) in
  let saved, pending = List.partition_map (fun (id, shared, make) ->
    match read_port id with
    | Some port -> Either.Left (port, shared, make)
    | None -> Either.Right (id, shared, make)) entries in
  let restored = List.fold_left (fun vms (port, shared, make) ->
    check (not (assigned vms port)) "duplicate SSH port";
    let relay = try Some (Ssh_forward.reserve ~shared ~interface ~port)
      with Unix.Unix_error (Unix.EADDRINUSE, _, _) ->
        Printf.eprintf "SSH port %d is in use\n%!" port;
        None in
    make port relay :: vms) [] saved in
  let vms = List.fold_left (fun vms (id, shared, make) ->
    let port, relay = allocate ~shared interface vms in
    save_port id port;
    make port (Some relay) :: vms) restored pending in
  Atomic.set fleet vms;
  List.iter (fun vm ->
    if Option.is_some vm.forward then ignore (Thread.create (monitor vm) 0)) vms

let verify_target vm ip =
  let unchanged () = match vm.state with Ready current -> current.ip = ip | _ -> false in
  try
    check (address vm = ip) "VM address changed";
    check_binding vm ip;
    check (Mutex.protect vm.lock unchanged) "VM not ready"
  with exn ->
    Mutex.protect vm.lock (fun () -> if unchanged () then set_state vm Retrying);
    raise exn

let key_status = function
  | `Unset -> "unconfigured" | `Applied -> "applied"
  | `Policy_required -> "policy_required" | `Failed -> "failed"

let destination vm ip host_key =
  ["ip", `String ip; "alias", `String (Enrollment.alias vm.name vm.id); "host_key", `String host_key]

let sync_vm ~revoke vm =
  let result status fields =
    `Assoc (("name", `String vm.name) :: ("port", `Int vm.port) :: ("status", `String status) :: fields) in
  try Mutex.protect vm.keys (fun () ->
    if revoke && vm.mode = Shared then
      Mutex.protect vm.lock (fun () -> match vm.state with
        | Ready data -> set_state vm (Ready {data with sync=`Failed})
        | _ -> ());
    match state vm with
    | Ready {ip; host_key; _} as target ->
        verify_target vm ip;
        let sync = sync_keys vm ip in
        Mutex.protect vm.lock (fun () ->
          check (vm.state == target) "VM changed";
          set_state vm (Ready {ip; host_key; sync}));
        (match sync with
         | `Unset -> result "failed" []
         | `Policy_required | `Failed -> result (key_status sync) []
         | `Applied ->
             result "applied" (destination vm ip host_key))
    | Stopped | Provisioning | Enrolling | Retrying | Failed ->
        owned vm;
        result "pending" [])
  with _ -> result "failed" []

let with_scope ?(authorize=false) target action =
  check (Mutex.try_lock writer) "busy";
  Fun.protect ~finally:(fun () -> Mutex.unlock writer) (fun () ->
    let current = Atomic.get fleet in
    if target = "*" then action Ssh_keys.Global current
    else match List.find_opt (fun vm -> vm.name = target) current with
      | None -> fail "unknown VM"
      | Some vm ->
          owned vm;
          if authorize then check_shared_vm vm;
          action (Ssh_keys.Clone vm.id) [vm])

let list_ssh_keys target =
  with_scope target (fun scope _ ->
    let keys = List.map (fun key -> `String key) (Ssh_keys.list scope) in
    `Assoc ["scope", `String target; "keys", `List keys])

let update_ssh_keys target op key =
  with_scope ~authorize:(op = `Authorize) target (fun scope vms ->
    let clones = List.filter_map (fun vm -> if vm.mode = Shared then Some vm.id else None) vms in
    Ssh_keys.update ~persist ~clones scope op key;
    (* Independent SSH timeouts must fit within one MCP request. *)
    let jobs = List.map (fun vm ->
      let result = ref `Null in
      let worker = Thread.create (fun () -> result := sync_vm ~revoke:(op = `Revoke) vm) () in
      worker, result) vms in
    let rows = List.map (fun (worker, result) -> Thread.join worker; !result) jobs in
    `Assoc ["scope", `String target; "vms", `List rows])

let list () =
  let describe vm =
    let offline status = ["state", `String status; "ip", `String ""] in
    let fields = match state vm with
      | Ready {ip; host_key; sync} ->
          ["ssh_keys", `String (key_status sync); "state", `String "ready"] @ destination vm ip host_key
      | Enrolling -> offline "enrolling"
      | Retrying -> offline "retrying"
      | Failed -> offline "failed"
      | Stopped -> offline "stopped"
      | Provisioning -> offline "provisioning" in
    let mode = match vm.mode with
      | Auto -> "auto" | Shared -> "shared-desktop" | Terminal -> "terminal"
      | Managed | Gui | Cua26 -> "desktop" in
    `Assoc (["mode", `String mode; "name", `String vm.name; "port", `Int vm.port] @ fields) in
  `Assoc ["vms", `List (List.map describe (Atomic.get fleet))]

let change op name blueprint =
  check (Mutex.try_lock writer) "busy";
  Fun.protect ~finally:(fun () -> Mutex.unlock writer) (fun () ->
    let current = Atomic.get fleet in
    let success vm = `Assoc ["ok", `Bool true; "port", `Int vm.port] in
    match op, List.find_opt (fun vm -> vm.name = name) current with
    | "create", None ->
        let config = match List.assoc_opt blueprint (blueprints ()) with
          | Some config -> config | None -> fail "unknown blueprint" in
        let mode = match blueprint with
          | "auto" -> Auto
          | "cua26" -> Cua26
          | "shared-desktop" -> check_shared (Some config); Shared
          | _ -> Managed in
        check_image config.image;
        check (List.length current < 32) "VM limit reached";
        check (absent (location name) && absent (record name)) "Lume name occupied";
        let port, relay = allocate ~shared:(mode = Shared) (ssh_interface ()) current in
        let vm = try
          with_lock config.image (fun free ->
            check free "base image locked";
            ignore (run ~timeout:180. "clone failed" ["lume";"clone";config.image;physical name;
              "--source-storage";storage;"--dest-storage";storage]));
          let vm = register name mode (Some config) (identity name) (Enrollment.create ()) port (Some relay) in
          Out_channel.with_open_gen [Open_wronly;Open_creat;Open_excl] 0o600 (marker name)
            (fun channel -> output_string channel vm.id);
          save_port vm.id port;
          save vm blueprint config;
          vm
        with exn -> Ssh_forward.release relay; raise exn in
        Atomic.set fleet (vm :: current);
        start vm;
        success vm
    | "create", Some _ -> fail "already exists"
    | _, None -> fail "unknown VM"
    | "start", Some vm -> start vm; success vm
    | "stop", Some vm -> stop vm; success vm
    | "reset", Some vm -> reset vm; success vm
    | "delete", Some vm ->
        stop vm;
        with_lock (physical name) (fun free ->
          check free "VM locked";
          ignore (run ~timeout:60. "delete failed" (lume vm "delete" ["--force"])));
        check (absent (location name)) "VM still present";
        if vm.mode = Shared then Ssh_keys.remove vm.id;
        Sys.remove (record name);
        Atomic.set fleet (List.filter (fun other -> other != vm) current);
        Option.iter Ssh_forward.release vm.forward;
        `Assoc ["ok", `Bool true]
    | _ -> fail "invalid operation")
