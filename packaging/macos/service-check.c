// Developer-only check. Exercise the actual macOS peer verification and the
// status exchange in a private directory without launchd or a utun interface.
#define main pagalink_helper_main
#include "tunnel.c"
#undef main

int main(int argc, char **argv) {
    char hash[HASH_SIZE], other[HASH_SIZE];
    if (!getuid() || getuid() != geteuid() || argc != 2 || !signing_hash(argv[0],false,hash)) return 1;
    strlcpy(other,hash,sizeof(other));
    other[0] = hash[0] == 'a' ? '0' : 'a';
    struct sockaddr_un addr = {.sun_len = sizeof(addr), .sun_family = AF_UNIX};
    if (strlcpy(addr.sun_path,argv[1],sizeof(addr.sun_path)) >= sizeof(addr.sun_path)) return 2;
    int listener = socket(AF_UNIX,SOCK_STREAM,0);
    int client = socket(AF_UNIX,SOCK_STREAM,0);
    umask(077);
    if (listener < 0 || client < 0 ||
        bind(listener,(struct sockaddr *)&addr,sizeof(addr)) || listen(listener,1) ||
        connect(client,(struct sockaddr *)&addr,sizeof(addr))) return 3;
    int peer = accept(listener,NULL,NULL);
    if (peer < 0 || !console_user(getuid())) return 4;
    if (peer_allowed(peer,0,hash) || peer_allowed(peer,getuid(),other)) return 5;
    if (!peer_allowed(peer,getuid(),hash)) return 6;
    char reply = 0;
    if (write(client,"?",1) != 1 || serve_connection(peer,getuid(),hash) ||
        read(client,&reply,1) != 1 || reply != 'K') return 7;
    close(peer);
    close(client);
    close(listener);
    return unlink(addr.sun_path) != 0;
}
