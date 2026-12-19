val list : unit -> string list
val update : persist:(string -> (out_channel -> unit) -> unit) ->
  [ `Authorize | `Revoke ] -> string -> unit
val apply : string list -> [ `Unset | `Applied | `Policy_required ]
