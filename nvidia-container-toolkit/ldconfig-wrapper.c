#define _GNU_SOURCE
#include <unistd.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

int main(int argc, char *argv[], char *envp[]) {
    // If argv[0] is "reexec-update-ldcache" or contains "ldcache",
    // we are being run inside a container's namespace to update the container's dynamic library cache.
    if (argc > 0 && (strcmp(argv[0], "reexec-update-ldcache") == 0 || strstr(argv[0], "ldcache") != NULL)) {
        // Prevent infinite loops (e.g., if a container has a symlink that points back to us)
        if (getenv("LDCONFIG_REEXEC_DONE")) {
            return 0;
        }
        setenv("LDCONFIG_REEXEC_DONE", "1", 1);

        // Try to run the container's real glibc ldconfig.
        // Glibc-based containers (Ubuntu, Debian, CentOS, RHEL, Fedora) have standard ldconfig at /sbin/ldconfig or /usr/sbin/ldconfig.
        // We run them directly using the namespace we've already transitioned to.
        execve("/sbin/ldconfig.real", argv, envp);
        execve("/sbin/ldconfig", argv, envp);
        execve("/usr/sbin/ldconfig", argv, envp);

        // If all glibc paths failed (e.g., inside an Alpine container which doesn't need ld.so.cache anyway),
        // we exit successfully with 0 to prevent the OCI prestart hook from failing container startup.
        return 0;
    }

    // Otherwise, we are running on the host system (Alpine Linux).
    // The original /sbin/ldconfig.real on Alpine is a symlink to musl's dynamic loader:
    // /lib/ld-musl-x86_64.so.1
    // We exec it directly to perfectly emulate the host's original behavior.
    execve("/lib/ld-musl-x86_64.so.1", argv, envp);

    // Return failure if execve somehow failed
    return 1;
}
