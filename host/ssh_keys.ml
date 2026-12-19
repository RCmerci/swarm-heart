open Command

type scope = Global | Clone of string

let registry scope =
  let directory = match scope with
    | Global -> Config.root
    | Clone id -> Config.root ^ "/" ^ Enrollment.generation id in
  Enrollment.check_dir directory;
  directory ^ "/authorized-ssh-keys"

let limit = 50

let read scope =
  let path = registry scope in
  match Unix.lstat path with
  | exception Unix.Unix_error (Unix.ENOENT, _, _) -> None
  | _ ->
      let fd = Config.open_config path in
      let channel = Unix.in_channel_of_descr fd in
      Fun.protect ~finally:(fun () -> close_in_noerr channel) (fun () ->
        let stat = Unix.fstat fd in
        check (stat.st_kind = Unix.S_REG && stat.st_nlink = 1 &&
               stat.st_uid = Unix.geteuid () && stat.st_perm land 0o077 = 0 &&
               stat.st_size <= limit * 81) "unsafe SSH key registry";
        let keys = In_channel.input_lines channel in
        List.iter Enrollment.validate keys;
        check (List.length keys <= limit && List.length (List.sort_uniq compare keys) = List.length keys)
          "invalid SSH key registry";
        Some keys)

let list scope = Option.value (read scope) ~default:[]

let update ~persist ~clones scope op key =
  Enrollment.validate key;
  let previous = read scope in
  let keys = Option.value previous ~default:[] in
  let next = match op with
    | `Authorize -> if List.mem key keys then keys else keys @ [key]
    | `Revoke -> List.filter ((<>) key) keys in
  let check_other other =
    let other_keys = list other in
    check (not (List.mem key other_keys)) "SSH key belongs to another scope";
    if op = `Authorize then
      check (List.length next + List.length other_keys <= limit) "too many SSH keys" in
  check (List.length next <= limit) "too many SSH keys";
  (match scope with
   | Global -> List.iter (fun id -> check_other (Clone id)) clones
   | Clone _ -> check_other Global);
  if previous <> Some next then
    persist (registry scope) (fun out -> List.iter (Printf.fprintf out "%s\n") next)

let remove id =
  try Unix.unlink (registry (Clone id)) with Unix.Unix_error (Unix.ENOENT, _, _) -> ()

let install_script =
  {|
use strict;
use Fcntl qw(O_RDONLY O_NOFOLLOW O_NONBLOCK);
use File::Temp qw(tempfile);
umask 0077;
my $home = $ENV{HOME};
die unless $home eq "/Users/lume" && getpwuid($>) eq "lume" && $> == $<;
open my $policy, "-|", "/usr/sbin/sshd", "-G" or die;
my %settings;
while (<$policy>) { chomp; my ($name, $value) = split / /, $_, 2; $settings{$name} = $value }
close $policy or die;
unless ($settings{authorizedkeysfile} eq "/private/etc/ssh/swarm_management.pub .ssh/authorized_keys" &&
        $settings{pubkeyacceptedalgorithms} eq 'ssh-ed25519') {
    print "policy_required\n";
    exit 0;
}
my $dir = "$home/.ssh";
my $path = "$dir/authorized_keys";
for my $directory ($home, $dir) {
    mkdir $directory, 0700 if $directory eq $dir && !lstat $directory;
    my @s = lstat $directory;
    die unless @s && -d _ && $s[4] == $> && !($s[2] & 0022);
}
my @keys;
my @before = lstat $path;
if (@before) {
    die unless -f _ && $before[3] == 1 && $before[4] == $> && !($before[2] & 0077) && $before[7] <= 65536;
    sysopen my $old, $path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK or die;
    my @opened = stat $old;
    die unless $opened[0] == $before[0] && $opened[1] == $before[1];
    @keys = <$old>;
    close $old or die;
} else {
    die unless $!{ENOENT};
}
my @new = <STDIN>;
die unless @new == $count;
for (@new) {
    chomp;
    die unless /\Assh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-P][A-Za-z0-9+\/]{42}\z/;
}
my $contents = join "", map { "$_\n" } @new;
if (join("", @keys) ne $contents) {
    my ($file, $temp) = tempfile(".swarm-XXXXXXXX", DIR => $dir, UNLINK => 1);
    print $file $contents or die;
    close $file or die;
    rename $temp, $path or die;
}
print "applied\n";
|}

let apply ~clone ssh =
  match read Global, Option.bind clone (fun id -> read (Clone id)) with
  | None, None -> `Unset
  | global, scoped ->
    let keys = Option.value global ~default:[] @ Option.value scoped ~default:[] in
    check (List.length keys <= limit && List.length (List.sort_uniq compare keys) = List.length keys)
      "invalid combined SSH keys";
    let input, output = Unix.pipe ~cloexec:true () in
    Fun.protect ~finally:(fun () -> close input) (fun () ->
      Fun.protect ~finally:(fun () -> close output) (fun () ->
        Unix.set_nonblock output;
        let data = String.concat "" (List.map (fun k -> k ^ "\n") keys) in
        let len = String.length data in
        check (Unix.write_substring output data 0 len = len) "cannot write SSH keys");
      let script = Printf.sprintf "my $count = %d;\n%s" (List.length keys) install_script in
      match run ~input ~timeout:10. ~limit:64 "SSH key installation failed"
              (ssh @ [ "/usr/bin/perl"; "-e"; Filename.quote script ]) with
      | "applied" -> `Applied
      | "policy_required" -> `Policy_required
      | _ -> fail "invalid SSH key response")
