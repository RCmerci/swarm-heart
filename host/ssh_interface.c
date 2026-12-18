#include <caml/alloc.h>
#include <caml/socketaddr.h>
#include <net/if.h>
#include <string.h>
#include <sys/ioctl.h>

CAMLprim value swarm_interface_exists(value name) {
    return Val_bool(if_nametoindex(String_val(name)) != 0);
}

CAMLprim value swarm_interface_address(value name, value fd) {
    struct ifreq req = {0};
    if (strlcpy(req.ifr_name, String_val(name), IFNAMSIZ) >= IFNAMSIZ ||
        ioctl(Int_val(fd), SIOCGIFADDR, &req) != 0 || req.ifr_addr.sa_family != AF_INET)
        return Val_none;

    struct sockaddr_in *addr = (struct sockaddr_in *)&req.ifr_addr;
    return caml_alloc_some(caml_unix_alloc_inet_addr(&addr->sin_addr));
}
