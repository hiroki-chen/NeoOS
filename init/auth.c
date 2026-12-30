// NeoOS local account tools. Only the immutable sysfs copy can enter with
// elevated effective UID. Neither argv[0] nor the environment proves identity.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <shadow.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>

#define SECRET 256
static char *clean_env[] = {"PATH=/bin:/sbin:/usr/bin:/usr/sbin",
                            "HOME=/root",
                            "USER=root",
                            "LOGNAME=root",
                            "SHELL=/bin/ash",
                            "TERM=xterm-256color",
                            NULL};

static void fail(const char *msg) {
    fprintf(stderr, "%s\n", msg);
    exit(1);
}

static void interrupted(int sig) { (void)sig; }

// Read only from the controlling terminal. Never accept a password in
// argv, the environment, or a redirected stdin.
static bool prompt(const char *text, char secret[SECRET], bool echo) {
    int tty = open("/dev/tty", O_RDWR | O_NOCTTY | O_CLOEXEC);
    struct termios old;
    if (tty < 0 || tcgetattr(tty, &old))
        fail("a controlling terminal is required");
    struct termios mode = old;
    mode.c_lflag |= ICANON;
    if (echo)
        mode.c_lflag |= ECHO;
    else
        mode.c_lflag &= ~(ECHO | ECHONL);
    const int signals[] = {SIGINT, SIGQUIT, SIGTSTP, SIGHUP, SIGTERM};
    struct sigaction saved[5], act = {.sa_handler = interrupted};
    for (int i = 0; i < 5; ++i)
        if (sigaction(signals[i], &act, &saved[i]))
            fail("cannot protect terminal input");
    if (tcsetattr(tty, TCSAFLUSH, &mode))
        fail("cannot set terminal echo");
    ssize_t n = -1;
    if (write(tty, text, strlen(text)) == (ssize_t)strlen(text))
        n = read(tty, secret, SECRET);
    if (tcsetattr(tty, TCSAFLUSH, &old))
        fail("cannot restore terminal");
    if (!echo)
        write(tty, "\n", 1);
    close(tty);
    for (int i = 0; i < 5; ++i)
        sigaction(signals[i], &saved[i], NULL);
    if (n < 2 || secret[n - 1] != '\n' || memchr(secret, 0, n - 1))
        return false;
    secret[n - 1] = 0;
    return true;
}

static bool trusted(const char *path, bool private) {
    struct stat st;
    return !lstat(path, &st) && S_ISREG(st.st_mode) && st.st_uid == 0 &&
           !(st.st_mode & (private ? 077 : 022));
}

static bool trusted_directory(const char *path) {
    struct stat st;
    return !lstat(path, &st) && S_ISDIR(st.st_mode) && st.st_uid == 0 && !(st.st_mode & 022);
}

static bool member(const struct passwd *pw) {
    struct group *group = getgrnam("sudo");
    if (!group)
        return false;
    if (group->gr_gid == pw->pw_gid)
        return true;
    for (char **p = group->gr_mem; p && *p; ++p)
        if (!strcmp(*p, pw->pw_name))
            return true;
    return false;
}

static bool authenticate(const struct passwd *pw, const char *text, bool console) {
    struct spwd *sp = NULL;
    if (pw && !strcmp(pw->pw_passwd, "x") && trusted("/etc/shadow", true))
        sp = getspnam(pw->pw_name);
    bool usable = sp && !strncmp(sp->sp_pwdp, "$6$", 3);
    // Give unknown users and locked accounts the same console prompts.
    if (!usable && !console)
        return false;
    char input[SECRET] = {0};
    bool ok = prompt(text, input, false);
    char *hash = ok && usable ? crypt(input, sp->sp_pwdp) : NULL;
    explicit_bzero(input, sizeof input);
    if (!hash || hash[0] != '$')
        return false;
    // Root may have changed or locked the account during the prompt.
    sp = trusted("/etc/shadow", true) ? getspnam(pw->pw_name) : NULL;
    bool valid = sp && strlen(sp->sp_pwdp) == strlen(hash);
    volatile unsigned diff = 0;
    if (valid) {
        for (size_t i = 0; hash[i]; ++i)
            diff |= hash[i] ^ sp->sp_pwdp[i];
    }
    explicit_bzero(hash, strlen(hash));
    return valid && diff == 0;
}

// Rewrite a single field, keeping unrelated accounts and aging fields.
// An exclusive temporary file serializes local password changes.
static void update(const char *path, const char *name, const char *value, bool shadow) {
    const char *tmp = "/etc/.neoos-passwd.tmp";
    int fd = open(tmp, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    if (fd < 0)
        fail("passwd: account database busy");
    FILE *out = fdopen(fd, "w");
    FILE *in = fopen(path, "r");
    bool ok = out && (in ? trusted(path, shadow) : (shadow && errno == ENOENT));
    bool found = false;
    char *line = NULL;
    size_t cap = 0;
    while (ok && in && getline(&line, &cap, in) >= 0) {
        char *colon = strchr(line, ':');
        if (colon && (size_t)(colon - line) == strlen(name) && !memcmp(line, name, strlen(name))) {
            char *rest = strchr(colon + 1, ':');
            if (!rest || found) {
                ok = false;
                break;
            }
            found = true;
            ok = fprintf(out, "%s:%s%s", name, value, rest) >= 0;
        } else {
            ok = fputs(line, out) >= 0;
        }
    }
    if (in) {
        if (!feof(in) || ferror(in))
            ok = false;
        fclose(in);
    }
    free(line);
    if (ok && !found)
        ok = shadow && fprintf(out, "%s:%s:::::::\n", name, value) >= 0;
    if (ok)
        ok = !fflush(out) && !fchmod(fd, shadow ? 0600 : 0644) && !fsync(fd);
    if (out && fclose(out))
        ok = false;
    if (!ok || rename(tmp, path)) {
        unlink(tmp);
        fail("passwd: cannot update account database");
    }
}

static int password(int argc, char **argv) {
    if (getuid() || geteuid())
        fail("passwd: only root can change passwords");
    bool lock = argc == 3 && !strcmp(argv[1], "-l");
    if (!lock && argc > 2)
        fail("usage: passwd [-l] [user]");
    const char *name = argc == 1 ? "root" : argv[argc - 1];
    struct passwd *pw = getpwnam(name);
    if (!pw || !*name || strchr(name, ':') || strchr(name, '\n'))
        fail("passwd: unknown user");
    bool migrate = strcmp(pw->pw_passwd, "x") != 0;
    if (lock) {
        update("/etc/shadow", name, "!", true);
    } else {
        char a[SECRET] = {0}, b[SECRET] = {0};
        if (!prompt("New password: ", a, false) || !prompt("Retype password: ", b, false) ||
            strcmp(a, b)) {
            explicit_bzero(a, sizeof a);
            explicit_bzero(b, sizeof b);
            fail("passwd: passwords must be nonempty and match");
        }
        unsigned char random[16];
        if (getrandom(random, sizeof random, 0) != sizeof random)
            fail("passwd: no entropy");
        char salt[] = "$6$rounds=100000$................$";
        char *p = salt + sizeof(salt) - 18;
        for (size_t i = 0; i < sizeof random; ++i)
            p[i] =
                "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"[random[i] & 63];
        char *hash = crypt(a, salt);
        explicit_bzero(a, sizeof a);
        explicit_bzero(b, sizeof b);
        if (!hash || strncmp(hash, "$6$", 3))
            fail("passwd: hashing failed");
        update("/etc/shadow", name, hash, true);
        explicit_bzero(hash, strlen(hash));
    }
    if (migrate)
        update("/etc/passwd", name, "x", false);
    sync();
    puts("passwd: account updated");
    return 0;
}

static int start_shell(const struct passwd *pw, bool login, const char *command) {
    if (pw->pw_uid == (uid_t)-1 || pw->pw_gid == (gid_t)-1)
        fail("invalid account IDs");
    const char *shell = pw->pw_shell;
    if (!shell || *shell != '/')
        fail("su: invalid login shell");
    if (initgroups(pw->pw_name, pw->pw_gid) || setresgid(pw->pw_gid, pw->pw_gid, pw->pw_gid) ||
        setresuid(pw->pw_uid, pw->pw_uid, pw->pw_uid))
        fail("su: cannot switch credentials");
    environ = (char **)clean_env;
    if (setenv("USER", pw->pw_name, 1) || setenv("LOGNAME", pw->pw_name, 1) ||
        setenv("SHELL", shell, 1) || setenv("HOME", pw->pw_dir, 1))
        fail("su: cannot set up environment");
    if (login && chdir(pw->pw_dir))
        fail("su: cannot enter home directory");
    const char *arg0 = strrchr(shell, '/') + 1;
    char *login_name = NULL;
    if (login) {
        if (asprintf(&login_name, "-%s", arg0) < 0)
            fail("su: out of memory");
        arg0 = login_name;
    }
    if (command)
        execl(shell, arg0, "-c", command, (char *)NULL);
    else
        execl(shell, arg0, (char *)NULL);
    perror("su");
    return 1;
}

static int console_login(void) {
    if (getuid() != 0 || getppid() != 1)
        fail("login: only init may start console login");

    // Enroll a stock, never-configured disk exactly once. A locked password
    // or a damaged existing shadow file must never reopen enrollment.
    struct stat st;
    if (lstat("/etc/shadow", &st) < 0 && errno == ENOENT &&
        trusted("/etc/.neoos-accounts", false)) {
        struct passwd *root = getpwnam("root");
        if (root && root->pw_uid == 0 && !strcmp(root->pw_passwd, "!")) {
            puts("First boot. Set a root password before signing in.");
            char *args[] = {"passwd", "root", NULL};
            password(2, args);
        }
    }
    char name[SECRET];
    if (!prompt("NeoOS login: ", name, true))
        return 1;
    struct passwd *pw = getpwnam(name);
    if (!authenticate(pw, "Password: ", true))
        fail("Login incorrect");
    return start_shell(pw, true, NULL);
}

static int switch_user(int argc, char **argv) {
    const char *name = NULL, *command = NULL;
    bool login = false;
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "-") || !strcmp(argv[i], "-l"))
            login = true;
        else if (!strcmp(argv[i], "-c") && i + 1 < argc)
            command = argv[++i];
        else if (!name && *argv[i] != '-')
            name = argv[i];
        else
            fail("usage: su [-] [user] [-c command]");
    }
    struct passwd *pw = getpwnam(name ? name : "root");
    if (!pw)
        fail("su: unknown account");
    if (getuid() && !authenticate(pw, "[su] Password: ", false)) {
        sleep(1);
        fail("su: authentication failed");
    }
    return start_shell(pw, login, command);
}

int main(int argc, char **argv) {
    if (argc < 1)
        return 1;
    const char *base = strrchr(argv[0], '/');
    base = base ? base + 1 : argv[0];
    if (geteuid() != 0)
        fail("sudo: trusted helper unavailable");
    umask(022);
    for (int i = 0; i < 3; ++i) {
        if (fcntl(i, F_GETFD) < 0 && open("/dev/null", O_RDWR) != i)
            return 1;
    }
    if (!trusted_directory("/") || !trusted_directory("/etc") || !trusted("/etc/passwd", false) ||
        !trusted("/etc/group", false))
        fail("untrusted account files");
    if (!strcmp(base, "login"))
        return console_login();
    if (!strcmp(base, "passwd"))
        return password(argc, argv);
    if (!strcmp(base, "su"))
        return switch_user(argc, argv);
    int pos = 1;
    bool noninteractive = false, shell = false;
    if (pos < argc && !strcmp(argv[pos], "-n")) {
        noninteractive = true;
        ++pos;
    }
    if (pos < argc && !strcmp(argv[pos], "--"))
        ++pos;
    else if (pos < argc && !strcmp(argv[pos], "-s")) {
        shell = true;
        ++pos;
    } else if (pos < argc && argv[pos][0] == '-')
        fail("usage: sudo [-n] [-s | [--] command [args...]]");
    if (shell ? pos != argc : pos >= argc)
        fail("usage: sudo [-n] [-s | [--] command [args...]]");
    if (getuid() != 0) {
        struct passwd *pw = getpwuid(getuid());
        if (!pw || !member(pw))
            fail("sudo: not a member of the sudo group");
        if (noninteractive)
            fail("sudo: a password is required");
        if (!authenticate(pw, "[sudo] Password: ", false)) {
            sleep(1);
            fail("sudo: authentication failed");
        }
        if (!member(pw))
            fail("sudo: authorization revoked");
    }
    if (setgroups(0, NULL) || setresgid(0, 0, 0) || setresuid(0, 0, 0))
        fail("sudo: cannot switch credentials");
    environ = (char **)clean_env;
    if (shell)
        execl("/bin/ash", "ash", "-i", (char *)NULL);
    else
        execvp(argv[pos], argv + pos);
    int status = errno == ENOENT ? 127 : 126;
    perror("sudo");
    return status;
}
