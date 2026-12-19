open Command

let env key default = Option.value ~default (Sys.getenv_opt key)
let home = Sys.getenv "HOME"
let root = env "SWARM_HOST_DIR" (home ^ "/.swarm-heart")
let socket = root ^ "/host.sock"
let storage = env "SWARM_LUME_STORAGE" (home ^ "/.lume")
let directory = env "SWARM_BLUEPRINTS" "blueprints"

let ssh_interface () =
  match Ssh_forward.interface (env "SWARM_SSH_INTERFACE" "lo0") with
  | Some interface -> interface
  | None -> fail "SWARM_SSH_INTERFACE must name a network interface"

let slug text =
  let valid = function 'a'..'z' | '0'..'9' -> true | _ -> false in
  let len = String.length text in
  check (len > 0 && len <= 48 && valid text.[0] && valid text.[len-1]
         && String.for_all (fun ch -> valid ch || ch = '-') text) "invalid name";
  text

let exact fields keys =
  check (List.sort compare (List.map fst fields) = List.sort compare keys) "invalid fields"

type initialization = Vm_only | Once of { devin:bool; pi:bool }
type blueprint = { image:string; gui:bool; init:initialization }
let network = "nat"

let check_init name spec =
  if spec.init <> Vm_only then
    check ((name = "auto" || name = "desktop") && spec.image = "base-image" &&
           spec.gui = (name = "desktop")) "unexpected login target"

let trusted_dir path =
  let absolute = if Filename.is_relative path then Filename.concat (Sys.getcwd ()) path else path in
  let stat = Unix.lstat absolute in
  check (stat.st_kind = Unix.S_DIR && Unix.realpath absolute = absolute &&
         (stat.st_uid = Unix.geteuid () || stat.st_uid = 0) && stat.st_perm land 0o022 = 0)
    "unsafe directory"

let decode data =
  match Yaml.of_string data with
  | Ok (`O fields) ->
      let legacy = match List.assoc_opt "credentialRef" fields with
        | None -> []
        | Some (`String value) -> ["credentialRef", `String (slug value)]
        | Some _ -> fail "invalid legacy reference" in
      let grant key = match List.assoc_opt key fields with
        | None -> false, []
        | Some (`Bool enabled) when legacy = [] -> enabled, [key]
        | _ -> fail ("invalid " ^ key) in
      let devin, devin_keys = grant "devinAuth" in
      let pi, pi_keys = grant "piAuth" in
      let init = if devin || pi then Once {devin; pi} else Vm_only in
      let keys = ["image"; "network"] @ devin_keys @ pi_keys @ List.map fst legacy in
      let gui = match List.assoc_opt "gui" fields with
        | None -> exact fields keys; false
        | Some (`Bool enabled) -> exact fields ("gui" :: keys); enabled
        | Some _ -> fail "expected boolean gui" in
      let field key = match List.assoc key fields with
        | `String text -> slug text
        | _ -> fail "invalid blueprint value" in
      let image = field "image" in
      check (not (String.starts_with ~prefix:"sh-vm-" image)) "reserved image name";
      check (field "network" = network) "expected NAT networking";
      { image; gui; init }, legacy
  | _ -> fail "invalid blueprint"

let parse data = fst (decode data)

let encode spec legacy =
  let fields = ["image", `String spec.image; "network", `String network] @ legacy @
               ["gui", `Bool spec.gui] @
               (match spec.init with
                | Vm_only -> []
                | Once {devin; pi} ->
                    (if devin then ["devinAuth", `Bool true] else []) @
                    (if pi then ["piAuth", `Bool true] else [])) in
  "snapshot-v1 " ^ Yojson.Basic.to_string (`Assoc fields)

let snapshot spec = encode spec []

let parse_snapshot line =
  match String.index_opt line ' ' with
  | None -> fail "invalid VM snapshot"
  | Some space ->
      let spec, legacy = decode (String.sub line (space + 1) (String.length line - space - 1)) in
      check (encode spec legacy = line) "invalid VM snapshot";
      spec

external open_config : string -> Unix.file_descr = "swarm_open_secret"

let load path =
  let fd = open_config path in
  let channel = Unix.in_channel_of_descr fd in
  Fun.protect ~finally:(fun () -> close_in_noerr channel) (fun () ->
    let stat = Unix.fstat fd in
    check (stat.st_kind = Unix.S_REG && stat.st_nlink = 1 &&
           (stat.st_uid = Unix.geteuid () || stat.st_uid = 0) && stat.st_perm land 0o022 = 0)
      "unsafe blueprint";
    check (stat.st_size <= 8192) "blueprint too large";
    let data = really_input_string channel stat.st_size in
    check (In_channel.input_char channel = None) "blueprint changed";
    parse data)

let scan () =
  trusted_dir directory;
  Sys.readdir directory |> Array.to_list |> List.sort compare
  |> List.filter_map (fun file ->
    if Filename.check_suffix file ".yaml" && file <> "shared-desktop.yaml" then (
      let name = slug (Filename.chop_extension file) in
      let spec = load (Filename.concat directory file) in
      check_init name spec;
      check ((name = "cua26") = (spec.image = "cua26")) "Cua image requires its dedicated blueprint";
      check (match name with "auto" | "devin" -> not spec.gui | _ -> spec.gui)
        "invalid blueprint mode";
      Some (name, spec))
    else None)

let catalog =
  let lock = Mutex.create () and current = ref None in
  fun () -> Mutex.protect lock (fun () ->
    try
      let next = scan () in
      check (scan () = next) "blueprints changed during read";
      current := Some next;
      next
    with Error _ | Failure _ | Unix.Unix_error _ | Sys_error _ | End_of_file ->
      match !current with
      | Some specs when List.exists (fun (_, s) -> s.init <> Vm_only) specs ->
          fail "cannot authorize from stale blueprints"
      | Some specs -> specs
      | None -> fail "blueprints unavailable")

(* The historical terminal blueprint may supply an old registration's first snapshot. *)
let blueprints () = List.filter (fun (name, _) -> name <> "devin") (catalog ())
