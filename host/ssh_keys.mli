val host_ca : unit -> string

type scope = Global | Clone of string

val list : scope -> string list
val update : persist:(string -> (out_channel -> unit) -> unit) -> clones:string list ->
  scope -> [ `Authorize | `Revoke ] -> string -> unit
val remove : string -> unit
val apply : clone:string option -> string list -> [ `Unset | `Applied | `Policy_required ]
