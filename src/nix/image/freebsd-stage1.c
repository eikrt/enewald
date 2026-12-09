/* Static PID 1 handoff for a generation selected by the FreeBSD loader. */
#include <sys/mount.h>
#include <sys/sysctl.h>
#include <sys/uio.h>

#include <dirent.h>
#include <err.h>
#include <fcntl.h>
#include <kenv.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void
mount_tmpfs(const char *path)
{
    struct iovec options[] = {
        { "fstype", sizeof("fstype") }, { "tmpfs", sizeof("tmpfs") },
        { "fspath", sizeof("fspath") }, { (void *)path, strlen(path) + 1 },
        { "from", sizeof("from") }, { "tmpfs", sizeof("tmpfs") },
    };
    if (nmount(options, sizeof(options) / sizeof(options[0]), 0) < 0)
        err(1, "mounting tmpfs on %s", path);
}

static void
setting(const char *name, char *out, size_t size)
{
    int length = kenv(KENV_GET, name, out, (int)size);
    if (length <= 0 || (size_t)length >= size)
        errx(1, "missing loader setting %s", name);
}

static void
write_marker(const char *path, const char *value)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (fd < 0 || dprintf(fd, "%s\n", value) < 0 || close(fd) < 0)
        err(1, "writing %s", path);
}

int
main(int argc, char **argv)
{
    (void)argc;
    if (fcntl(STDERR_FILENO, F_GETFD) < 0) {
        int console = open("/dev/console", O_WRONLY);
        if (console >= 0 && console != STDERR_FILENO) {
            dup2(console, STDERR_FILENO);
            close(console);
        }
    }

    char generation[32], installation[128], expected_installation[128];
    char system[PATH_MAX], path[PATH_MAX], kernel[PATH_MAX];
    size_t kernel_size = sizeof(kernel);

    setting("enewald.generation", generation, sizeof(generation));
    setting("enewald.installation", installation, sizeof(installation));
    if (*generation == '\0' || strspn(generation, "0123456789") != strlen(generation))
        errx(1, "invalid generation");
    FILE *identity = fopen("/nix/var/enewald/freebsd-installation", "r");
    if (identity == NULL || fgets(expected_installation, sizeof(expected_installation), identity) == NULL)
        err(1, "reading installation identity");
    fclose(identity);
    if (strcmp(installation, expected_installation) != 0)
        errx(1, "loader selected a different installation");

    snprintf(path, sizeof(path), "/boot/enewald/gen-%s/kernel", generation);
    if (sysctlbyname("kern.bootfile", kernel, &kernel_size, NULL, 0) < 0)
        err(1, "reading booted kernel");
    if (strcmp(path, kernel) != 0)
        errx(1, "loader selected %s, booted %s", path, kernel);

    snprintf(path, sizeof(path), "/nix/var/enewald/generations/%s", generation);
    ssize_t length = readlink(path, system, sizeof(system) - 1);
    if (length <= 0)
        err(1, "reading generation link %s", path);
    system[length] = '\0';
    if (strncmp(system, "/nix/store/", 11) != 0 || strchr(system + 11, '/') != NULL)
        errx(1, "invalid system path");

    // Mount the selected generation's runtime linker before starting dynamic init.
    char libexec[PATH_MAX], link[PATH_MAX];
    snprintf(libexec, sizeof(libexec), "%s/libexec", system);
    DIR *dir = opendir(libexec);
    if (dir == NULL)
        err(1, "opening %s", libexec);
    mount_tmpfs("/libexec");
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
            continue;
        snprintf(path, sizeof(path), "%s/%s", libexec, entry->d_name);
        snprintf(link, sizeof(link), "/libexec/%s", entry->d_name);
        if (symlink(path, link) < 0)
            err(1, "linking %s", link);
    }
    closedir(dir);
    mount_tmpfs("/system");
    if (symlink(system, "/system/current") < 0)
        err(1, "setting the booted system");
    write_marker("/system/generation", generation);
    write_marker("/system/target", "freebsd");
    write_marker("/system/deployment", installation);
    argv[0] = "/system/current/init";
    execv(argv[0], argv);
    err(1, "starting generation %s", generation);
}
