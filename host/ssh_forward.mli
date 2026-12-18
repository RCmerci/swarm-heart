type t

type interface = Unix.file_descr -> Unix.inet_addr option

val interface : string -> interface option
(** Look up the interface's current IPv4 address using an open socket. *)

val reserve : shared:bool -> interface:interface -> port:int -> t
(** Hold a TCP port and reject connections until the VM is ready. *)

val set_target : t -> (Unix.inet_addr * int) option -> unit
(** Disconnect existing sessions only when the destination changes.
    The caller serializes updates and release for each reservation. *)

val release : t -> unit
(** Close all sessions and free the port before returning. *)
