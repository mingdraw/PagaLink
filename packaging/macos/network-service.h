// On-demand launchd transport. No operation on the socket installs software,
// invokes a caller-supplied path, writes a system preference or changes trust.
#include <Security/Security.h>
#include <launch.h>
#include <mach-o/dyld.h>
#include <poll.h>
#include <sys/file.h>

#define SERVICE_ID "app.pagalink.vpn.network"
#define HELPER_DIR "/Library/PrivilegedHelperTools"
#define DAEMON_DIR "/Library/LaunchDaemons"
#define HELPER_PATH HELPER_DIR "/" SERVICE_ID
#define JOB_PATH DAEMON_DIR "/" SERVICE_ID ".plist"
#define SERVICE_DIR HELPER_DIR "/" SERVICE_ID ".d"
#define SOCKET_PATH SERVICE_DIR "/network.sock"
#define LOCK_PATH SERVICE_DIR "/network.lock"
#define JOB_TARGET "system/" SERVICE_ID
#define HASH_SIZE 41
#define JOB_SIZE 2048

static bool valid_hash(const char *hash) {
    return hash && strlen(hash) == 40 && strspn(hash, "0123456789abcdef") == 40;
}

static bool parse_owner(const char *text, uid_t *uid) {
    if (!text || !*text || strlen(text) > 10 || strspn(text, "0123456789") != strlen(text)) return false;
    unsigned long value = strtoul(text, NULL, 10);
    if (!value || value >= UINT32_MAX) return false;
    *uid = (uid_t)value;
    return true;
}

static bool console_user(uid_t uid) {
    uid_t current = 0;
    CFStringRef user = SCDynamicStoreCopyConsoleUser(NULL, &current, NULL);
    if (!user) return false;
    CFRelease(user);
    return uid != 0 && uid == current;
}

static bool signing_hash(const char *path, bool bundle, char output[HASH_SIZE]) {
    CFURLRef url = CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8 *)path, strlen(path), bundle);
    SecStaticCodeRef code = NULL;
    CFDictionaryRef info = NULL;
    bool ok = false;
    if (!url || SecStaticCodeCreateWithPath(url, kSecCSDefaultFlags, &code) ||
        SecStaticCodeCheckValidity(code, kSecCSStrictValidate | (bundle ? kSecCSCheckNestedCode : 0), NULL) ||
        SecCodeCopySigningInformation(code, kSecCSDefaultFlags, &info)) goto out;
    CFStringRef identifier = CFDictionaryGetValue(info, kSecCodeInfoIdentifier);
    CFDataRef data = CFDictionaryGetValue(info, kSecCodeInfoUnique);
    if (!identifier || (bundle && !CFEqual(identifier, CFSTR("app.pagalink.vpn"))) ||
        !data || CFGetTypeID(data) != CFDataGetTypeID() || CFDataGetLength(data) != 20) goto out;
    const UInt8 *bytes = CFDataGetBytePtr(data);
    for (size_t i = 0; i < 20; ++i) snprintf(output + 2*i, 3, "%02x", bytes[i]);
    ok = true;
out:
    if (info) CFRelease(info);
    if (code) CFRelease(code);
    if (url) CFRelease(url);
    return ok;
}

static bool matches_code(SecCodeRef code, const char *hash, bool client) {
    if (!valid_hash(hash)) return false;
    CFStringRef rule = CFStringCreateWithFormat(NULL, NULL, CFSTR("%scdhash H\"%s\""),
        client ? "identifier \"app.pagalink.vpn\" and " : "", hash);
    SecRequirementRef requirement = NULL;
    bool ok = rule && SecRequirementCreateWithString(rule, kSecCSDefaultFlags, &requirement) == errSecSuccess &&
        SecCodeCheckValidity(code, kSecCSDefaultFlags, requirement) == errSecSuccess;
    if (requirement) CFRelease(requirement);
    if (rule) CFRelease(rule);
    return ok;
}

static bool matches_self(const char *path) {
    char hash[HASH_SIZE];
    SecCodeRef current = NULL;
    if (!signing_hash(path, false, hash) || SecCodeCopySelf(kSecCSDefaultFlags, &current)) return false;
    bool ok = matches_code(current,hash,false);
    CFRelease(current);
    return ok;
}

// Pin the actual connecting process, not a path, client-declared PID or
// bundle identifier alone. This also works for locally ad-hoc signed builds.
static bool peer_allowed(int fd, uid_t owner, const char *hash) {
    uid_t uid;
    gid_t gid;
    audit_token_t token;
    socklen_t size = sizeof(token);
    if (getpeereid(fd, &uid, &gid) || uid != owner || !console_user(owner) ||
        getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &size) || size != sizeof(token)) return false;
    CFDataRef data = CFDataCreate(NULL, (const UInt8 *)&token, size);
    if (!data) return false;
    const void *keys[] = {kSecGuestAttributeAudit}, *values[] = {data};
    CFDictionaryRef attributes = CFDictionaryCreate(NULL, keys, values, 1,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    SecCodeRef guest = NULL;
    bool ok = attributes && SecCodeCopyGuestWithAttributes(NULL, attributes, kSecCSDefaultFlags, &guest) == errSecSuccess &&
        matches_code(guest,hash,true);
    if (guest) CFRelease(guest);
    if (attributes) CFRelease(attributes);
    CFRelease(data);
    return ok;
}

static bool job_plist(uid_t uid, const char *hash, char out[JOB_SIZE]) {
    if (!valid_hash(hash) || !uid) return false;
    int len = snprintf(out,JOB_SIZE,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<plist version=\"1.0\"><dict>\n"
        "<key>Label</key><string>" SERVICE_ID "</string>\n"
        "<key>AssociatedBundleIdentifiers</key><string>app.pagalink.vpn</string>\n"
        "<key>ProgramArguments</key><array><string>" HELPER_PATH "</string>"
        "<string>--serve</string><string>%u</string><string>%s</string></array>\n"
        "<key>ThrottleInterval</key><integer>1</integer>\n"
        "<key>Sockets</key><dict><key>Network</key><dict>\n"
        "<key>SockPathName</key><string>" SOCKET_PATH "</string>\n"
        "<key>SockPathOwner</key><integer>%u</integer>\n"
        "<key>SockPathMode</key><integer>384</integer>\n"
        "</dict></dict></dict></plist>\n",uid,hash,uid);
    return len > 0 && len < JOB_SIZE;
}

static bool protected_dir(const char *path) {
    struct stat st;
    char resolved[PATH_MAX];
    return !lstat(path,&st) && S_ISDIR(st.st_mode) && !st.st_uid && !(st.st_mode & 0022) &&
        realpath(path,resolved) && !strcmp(path,resolved);
}

static bool safe_file(const char *path, bool missing_ok) {
    struct stat st;
    if (lstat(path,&st)) return missing_ok && errno == ENOENT;
    return S_ISREG(st.st_mode) && !st.st_uid && !(st.st_mode & 0022) && st.st_nlink == 1;
}

static bool ready_socket(uid_t uid) {
    struct stat st;
    return !lstat(SOCKET_PATH,&st) && S_ISSOCK(st.st_mode) && st.st_uid == uid &&
        (st.st_mode & 0777) == 0600;
}

static bool job_matches(uid_t uid, const char *hash) {
    char expected[JOB_SIZE], actual[JOB_SIZE];
    if (!job_plist(uid,hash,expected) || !safe_file(JOB_PATH,false)) return false;
    int fd = open(JOB_PATH,O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t n = read(fd,actual,sizeof(actual));
    close(fd);
    return n == (ssize_t)strlen(expected) && !memcmp(expected,actual,(size_t)n);
}

// Only the unprivileged, bundled helper accepts a path to the app for inspection.
static int inspect_service(const char *bundle, const char *self) {
    char app_hash[HASH_SIZE], helper_hash[HASH_SIZE];
    if (geteuid() == 0 || !signing_hash(bundle,true,app_hash) ||
        !signing_hash(self,false,helper_hash) || !matches_self(self)) return 1;
    uid_t uid = getuid();
    const char *state = "missing";
    struct stat st;
    if (!lstat(HELPER_PATH,&st) || !lstat(JOB_PATH,&st)) {
        state = protected_dir(HELPER_DIR) && protected_dir(DAEMON_DIR) && protected_dir(SERVICE_DIR) &&
            safe_file(HELPER_PATH,false) && job_matches(uid,app_hash) &&
            matches_self(HELPER_PATH) && ready_socket(uid) ? "ready" : "update";
    }
    printf("%s %u %s %s\n",state,uid,app_hash,helper_hash);
    return 0;
}

static int usage_lock(bool installer) {
    if (!protected_dir(SERVICE_DIR)) return -1;
    int fd = open(LOCK_PATH, O_RDWR | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK |
        (installer ? O_CREAT | O_EXLOCK : O_SHLOCK),0600);
    if (fd < 0) return -1;
    if (!safe_file(LOCK_PATH,false)) {close(fd); return -1;}
    return fd;
}

static bool detach_job(void) {
    if (!command((char *[]){"/bin/launchctl","print",JOB_TARGET,NULL}) &&
        command((char *[]){"/bin/launchctl","bootout",JOB_TARGET,NULL})) return false;
    // launchd may leave the socket node after unloading.
    struct stat st;
    if (!lstat(SOCKET_PATH,&st)) return S_ISSOCK(st.st_mode) && !unlink(SOCKET_PATH);
    return errno == ENOENT;
}

static bool attach_job(void) {
    return !command((char *[]){"/bin/launchctl","bootstrap","system",JOB_PATH,NULL});
}

static bool write_job(int fd, const char *bytes) {
    size_t left = strlen(bytes);
    while (left) {
        ssize_t n = write(fd,bytes,left);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        left -= (size_t)n;
        bytes += n;
    }
    return !fchmod(fd,0644) && !fsync(fd);
}

// Only root-controlled directories and fixed job paths participate. Backups
// survive until launchd accepts the new service and creates the private socket.
static int manage_service(bool remove, uid_t uid, const char *hash) {
    char plist[JOB_SIZE];
    if (!console_user(uid) || !job_plist(uid,hash,plist)) return 2;
    if (!protected_dir("/Library") || !protected_dir(DAEMON_DIR) ||
        (mkdir(HELPER_DIR,0755) && errno != EEXIST) || !protected_dir(HELPER_DIR) ||
        (mkdir(SERVICE_DIR,0755) && errno != EEXIST)) return 4;
    int lock = usage_lock(true);
    if (lock < 0) return 3;
    if (!safe_file(JOB_PATH,true) || !safe_file(HELPER_PATH,true)) return 4;
    bool had_helper = safe_file(HELPER_PATH,false), had_job = safe_file(JOB_PATH,false);
    if (remove) {
        if (!detach_job() || (had_job && unlink(JOB_PATH)) || (had_helper && unlink(HELPER_PATH))) return 5;
        unlink(LOCK_PATH);
        close(lock);
        (void)rmdir(SERVICE_DIR);
        return 0;
    }
    char self[PATH_MAX], next_helper[] = HELPER_PATH ".XXXXXX", next_job[] = JOB_PATH ".XXXXXX";
    uint32_t len = sizeof(self);
    if (_NSGetExecutablePath(self,&len) || !safe_file(self,false)) return 6;
    int exe = mkstemp(next_helper);
    if (exe < 0) return 7;
    close(exe);
    int job = mkstemp(next_job);
    if (job < 0) {unlink(next_helper); return 7;}
    bool ok = write_job(job,plist);
    close(job);
    int result = 8;
    if (!ok || command((char *[]){"/usr/bin/install","-o","root","-g","wheel","-m","755",self,next_helper,NULL}) ||
        !safe_file(next_helper,false) || !matches_self(next_helper) || !detach_job()) goto out;
    bool replaced_helper = !renamex_np(next_helper,HELPER_PATH,had_helper ? RENAME_SWAP : RENAME_EXCL);
    bool replaced_job = replaced_helper && !renamex_np(next_job,JOB_PATH,had_job ? RENAME_SWAP : RENAME_EXCL);
    if (replaced_job && attach_job()) {
        for (int i=0; i<40; i++) {
            if (ready_socket(uid)) {result = 0; goto out;}
            usleep(50000);
        }
        if (!detach_job()) return 9;
    }
    if (replaced_job && (had_job ? rename(next_job,JOB_PATH) : unlink(JOB_PATH))) return 9;
    if (replaced_helper && (had_helper ? rename(next_helper,HELPER_PATH) : unlink(HELPER_PATH))) return 9;
    if (had_job) (void)attach_job();
out:
    unlink(next_helper);
    unlink(next_job);
    close(lock);
    return result;
}

static int activate_listener(void) {
    int *fds = NULL;
    size_t count = 0;
    if (launch_activate_socket("Network",&fds,&count)) return -1;
    int fd = count == 1 ? fds[0] : -1;
    if (fd < 0) for (size_t i=0; i<count; i++) close(fds[i]);
    free(fds);
    if (fd < 0 || fcntl(fd,F_SETFD,FD_CLOEXEC) || fcntl(fd,F_SETFL,O_NONBLOCK)) {
        if (fd >= 0) close(fd);
        return -1;
    }
    return fd;
}

static bool service_tests(void) {
    char hash[HASH_SIZE] = "0123456789abcdef0123456789abcdef01234567";
    char plist[JOB_SIZE];
    uid_t uid;
    if (!parse_owner("501",&uid) || uid!=501 || parse_owner("0",&uid) || parse_owner("-1",&uid) ||
        parse_owner("123;who",&uid) || parse_owner("4294967297",&uid) || valid_hash("dead") ||
        job_plist(0,hash,plist) || job_plist(501,"bad",plist) || !job_plist(501,hash,plist)) return false;
    CFDataRef bytes = CFDataCreate(NULL,(const UInt8 *)plist,strlen(plist));
    if (!bytes) return false;
    CFPropertyListRef parsed = CFPropertyListCreateWithData(NULL,bytes,kCFPropertyListImmutable,NULL,NULL);
    CFRelease(bytes);
    bool ok = parsed && CFGetTypeID(parsed) == CFDictionaryGetTypeID() &&
        CFEqual(CFDictionaryGetValue(parsed,CFSTR("Label")),CFSTR(SERVICE_ID));
    if (parsed) CFRelease(parsed);
    return ok;
}
