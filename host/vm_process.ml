external spawn : string array -> int = "swarm_spawn_vm"

(* Only reap our own children. VM lifecycle decisions use storage identity and Lume. *)
let children = ref []
let lock = Mutex.create ()

let launch args =
  Mutex.protect lock (fun () ->
    let pid = try spawn (Array.of_list args) with Failure _ -> Command.fail "cannot launch Lume" in
    children := pid :: !children)

let rec reap () =
  let pending pid =
    try fst (Command.wait pid [Unix.WNOHANG]) = 0
    with Unix.Unix_error (Unix.ECHILD, _, _) -> false in
  Mutex.protect lock (fun () -> children := List.filter pending !children);
  Thread.delay 1.;
  reap ()
