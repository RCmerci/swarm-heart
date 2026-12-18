open Command

(* The CLI prints a negative status with exit code zero too. Never log its output. *)
let authenticated output =
  match String.split_on_char '\n' output with
  | "Logged in (via Devin)." :: _ -> true
  | _ -> false

let with_source send =
  let base = match Sys.getenv_opt "XDG_DATA_HOME" with
    | Some path when path <> "" -> path
    | _ -> Config.home ^ "/.local/share" in
  let dir = base ^ "/devin" in
  check (not (Filename.is_relative base)) "invalid Devin data directory";
  Config.trusted_dir base;
  Config.trusted_dir dir;
  let path = dir ^ "/credentials.toml" in
  let fd = Config.open_config path in
  Fun.protect ~finally:(fun () -> close fd) (fun () ->
    let st = Unix.fstat fd in
    check (st.st_kind = Unix.S_REG && st.st_nlink = 1 && st.st_uid = Unix.geteuid () &&
           st.st_perm land 0o077 = 0 && st.st_size > 0 && st.st_size <= 65536)
      "unsafe Host Devin file";
    let status = run "Host Devin status unavailable"
      ["devin"; "auth"; "status"; "--process-model"; "in-process"] in
    check (authenticated status) "Host Devin login required";
    let current = Unix.lstat path in
    check (st.st_dev = current.st_dev && st.st_ino = current.st_ino &&
           st.st_size = current.st_size && st.st_ctime = current.st_ctime)
      "Host Devin file changed";
    send fd st.st_size)

let read_file fd size =
  let input = Unix.in_channel_of_descr fd in
  Fun.protect ~finally:(fun () -> close_in_noerr input) (fun () ->
    match In_channel.really_input_string input size with
    | Some data when In_channel.input_char input = None -> data
    | _ -> fail "Host Devin file changed")

let desktop_template () =
  let dir = Config.root ^ "/devin" in
  let path = dir ^ "/config.json" in
  match Config.trusted_dir dir; Unix.lstat path with
  | exception Unix.Unix_error (Unix.ENOENT, _, _) -> "{}"
  | before ->
      let fd = Config.open_config path in
      Fun.protect ~finally:(fun () -> close fd) (fun () ->
        let st = Unix.fstat fd in
        check (st.st_dev = before.st_dev && st.st_ino = before.st_ino &&
               st.st_kind = Unix.S_REG && st.st_nlink = 1 &&
               st.st_uid = Unix.geteuid () && st.st_perm land 0o022 = 0 &&
               st.st_size > 0 && st.st_size <= 65536) "unsafe Host Devin config";
        let data = read_file (Unix.dup ~cloexec:true fd) st.st_size in
        let current = Unix.lstat path in
        check ({current with st_atime = st.st_atime} = st) "Host Devin config changed";
        data)

let send_desktop guest fd size =
  let template = Printf.sprintf "[%s,%s]" Devin_defaults.json (desktop_template ()) in
  let credentials = read_file (Unix.dup ~cloexec:true fd) size in
  with_stdin (credentials ^ template) (fun rd -> guest rd size (String.length template))

let guest_script ~desktop =
  (if desktop then "use constant DESKTOP => 1;" else "use constant DESKTOP => 0;") ^ {|
use strict;
use File::Temp qw(tempdir);
use JSON::PP;
use Fcntl qw(O_RDONLY O_NOFOLLOW O_NONBLOCK);
umask 0077;
sub finish { print "$_[0]\n"; exit 0 }
my $home = $ENV{HOME};
die unless $home eq "/Users/lume" && getpwuid($>) eq "lume" && $> == $<;
die unless -x "/opt/cua/bin/cua-local-install" && -f "$home/.config/devin/mcp_config.json";
my $base = $ENV{XDG_DATA_HOME} || "$home/.local/share";
die unless $base =~ m{\A\Q$home\E/[^/]+(?:/[^/]+)*\z};
my $dir = "$base/devin";
my $path = "$dir/credentials.toml";
my $parent = $home;
for my $part ("", split m{/}, substr($dir, length($home)+1)) {
    die if $part eq "." || $part eq "..";
    $parent .= "/$part" if length $part;
    mkdir $parent, 0700 unless lstat $parent;
    my @s = lstat $parent;
    die unless @s && -d _ && $s[4] == $> && !($s[2] & 0022);
}
sub status {
    open my $cli, "-|", "/opt/homebrew/bin/devin", "auth", "status", "--process-model", "in-process" or die;
    my $first = <$cli> // "";
    1 while <$cli>;
    close $cli or die;
    return $first;
}
finish("preserved") if lstat $path;
die unless $!{ENOENT};
my $size = shift;
if (!$size) {
    my $result = status();
    finish("preserved") if $result eq "Logged in (via Devin).\n";
    die unless $result eq "Not logged in.\n";
    finish("empty");
}
die unless $size > 0 && $size <= 65536;
my $length = shift // 0;
die unless DESKTOP ? ($length > 0 && $length <= 131072) : $length == 0;
my $total = $size + $length;
my $stage = tempdir(".swarm-XXXXXXXX", DIR => $dir, CLEANUP => 1);
mkdir "$stage/devin", 0700 or die;
my $file = "$stage/devin/credentials.toml";
open my $out, ">", $file or die;
my $bytes = "";
while (length($bytes) <= $total) {
    my $n = read STDIN, $bytes, $total + 1 - length($bytes), length($bytes);
    die unless defined $n;
    last unless $n;
}
die unless length($bytes) == $total;
sub overlay {
    my ($base, $updates) = @_;
    for my $key (keys %$updates) {
        my $value = $updates->{$key};
        if (ref $value eq "HASH" && ref $base->{$key} eq "HASH") {
            overlay($base->{$key}, $value);
        } else {
            $base->{$key} = $value;
        }
    }
}
my ($config, $settings, @before);
my $json;
if (DESKTOP) {
    my $pair = decode_json(substr($bytes, $size, $length, ""));
    die unless ref $pair eq "ARRAY" && @$pair == 2;
    my ($defaults, $template) = @$pair;
    die unless ref $template eq "HASH";
    $config = "$home/.config";
    die unless ($ENV{XDG_CONFIG_HOME} || $config) eq $config;
    for my $folder ($config, "$config/devin") {
        my @info = lstat $folder;
        die unless @info && -d _ && $info[4] == $> && !($info[2] & 0022);
    }
    $settings = "$config/devin/config.json";
    @before = lstat $settings;
    my $data = {};
    if (@before) {
        die unless -f _ && $before[3] == 1 && $before[4] == $> && !($before[2] & 0022)
            && $before[7] <= 65536;
        sysopen my $input, $settings, O_RDONLY | O_NOFOLLOW | O_NONBLOCK or die;
        my @opened = stat $input;
        die unless @opened && $opened[0] == $before[0] && $opened[1] == $before[1];
        my $raw;
        my $count = read $input, $raw, 65537;
        die unless defined $count && $count == $before[7];
        close $input or die;
        $data = decode_json($raw);
        die unless ref $data eq "HASH";
    } else {
        die unless $!{ENOENT};
    }
    overlay($defaults, $data);
    overlay($defaults, $template);
    die unless ref $defaults->{agent} eq "HASH"
        && encode_json($defaults->{agent}{model}) =~ /^".+"/
        && encode_json($defaults->{permission_mode}) =~ /^".+"/
        && JSON::PP::is_bool($defaults->{skip_workspace_trust});
    $json = encode_json($defaults);
    die if length($json) > 65536;
}
print $out $bytes or die;
close $out or die;
{
    local $ENV{XDG_DATA_HOME} = $stage;
    finish("manual") unless status() eq "Logged in (via Devin).\n";
}
link $file, $path or ($!{EEXIST} ? finish("preserved") : die);
unlink $file or die;
finish("manual") unless status() eq "Logged in (via Devin).\n";
if (DESKTOP) {
    my $tmp = tempdir(".swarm-XXXXXXXX", DIR => "$config/devin", CLEANUP => 1);
    open my $output, ">", "$tmp/config.json" or die;
    print $output $json or die;
    close $output or die;
    if (@before) {
        my @now = lstat $settings;
        die unless @now && join(":", @now[0,1,7,9,10]) eq join(":", @before[0,1,7,9,10]);
        rename "$tmp/config.json", $settings or die;
    } else {
        link "$tmp/config.json", $settings or die;
    }
}
finish("installed");
|}

let initialize ~desktop ssh =
  let guest_script = guest_script ~desktop in
  let guest input size length =
    run ~input ~limit:64 ~timeout:60. "Guest Devin initialization failed"
      (ssh @ ["/usr/bin/perl"; "-e"; Filename.quote guest_script; string_of_int size]
       @ (if desktop then [string_of_int length] else [])) in
  match guest null 0 0 with
  | "preserved" -> "existing Guest authorization preserved"
  | "empty" ->
      with_source (fun input size ->
        match (if desktop then send_desktop guest input size else guest input size 0) with
        | "installed" -> "Guest Devin login verified"
        | "preserved" -> "existing Guest authorization preserved"
        | "manual" -> fail "manual Guest login required"
        | _ -> fail "unexpected Guest installation response")
  | _ -> fail "unexpected Guest login status"
