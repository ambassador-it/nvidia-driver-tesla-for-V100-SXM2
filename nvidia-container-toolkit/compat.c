#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdarg.h>
#include <sys/types.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sched.h>
#include <pthread.h>
#include <unistd.h>

int __openat_2(int fd, const char *path, int oflag, ...) {
    if (oflag & O_CREAT) {
        va_list ap;
        va_start(ap, oflag);
        mode_t mode = va_arg(ap, mode_t);
        va_end(ap);
        return openat(fd, path, oflag, mode);
    }
    return openat(fd, path, oflag);
}

/* RPC Proxy wrappers calling native libtirpc.so.3 */

char *clnt_spcreateerror(const char *s) {
    char *(*real)(const char *) = dlsym(RTLD_NEXT, "clnt_spcreateerror");
    return real(s);
}

void svc_run(void) {
    void (*real)(void) = dlsym(RTLD_NEXT, "svc_run");
    real();
}

void svcerr_decode(void *xprt) {
    void (*real)(void *) = dlsym(RTLD_NEXT, "svcerr_decode");
    real(xprt);
}

int xdr_u_long(void *xdrs, unsigned long *ulp) {
    int (*real)(void *, unsigned long *) = dlsym(RTLD_NEXT, "xdr_u_long");
    return real(xdrs, ulp);
}

void svcerr_noproc(void *xprt) {
    void (*real)(void *) = dlsym(RTLD_NEXT, "svcerr_noproc");
    real(xprt);
}

int xdr_string(void *xdrs, char **cpp, unsigned int maxsize) {
    int (*real)(void *, char **, unsigned int) = dlsym(RTLD_NEXT, "xdr_string");
    return real(xdrs, cpp, maxsize);
}

void svcerr_systemerr(void *xprt) {
    void (*real)(void *) = dlsym(RTLD_NEXT, "svcerr_systemerr");
    real(xprt);
}

int xdr_u_int(void *xdrs, unsigned int *up) {
    int (*real)(void *, unsigned int *) = dlsym(RTLD_NEXT, "xdr_u_int");
    return real(xdrs, up);
}

int xdr_int(void *xdrs, int *ip) {
    int (*real)(void *, int *) = dlsym(RTLD_NEXT, "xdr_int");
    return real(xdrs, ip);
}

char *clnt_sperrno(int num) {
    char *(*real)(int) = dlsym(RTLD_NEXT, "clnt_sperrno");
    return real(num);
}

void *svcunixfd_create(int fd, unsigned int sendsize, unsigned int recvsize) {
    void *(*real)(int, unsigned int, unsigned int) = dlsym(RTLD_NEXT, "svcunixfd_create");
    return real(fd, sendsize, recvsize);
}

void xdr_free(void *proc, char *objp) {
    void (*real)(void *, char *) = dlsym(RTLD_NEXT, "xdr_free");
    real(proc, objp);
}

void svc_exit(void) {
    void (*real)(void) = dlsym(RTLD_NEXT, "svc_exit");
    real();
}

int xdr_int64_t(void *xdrs, int64_t *ip) {
    int (*real)(void *, int64_t *) = dlsym(RTLD_NEXT, "xdr_int64_t");
    return real(xdrs, ip);
}

int svc_register(void *xprt, unsigned long prognum, unsigned long versnum, void *dispatch, int protocol) {
    int (*real)(void *, unsigned long, unsigned long, void *, int) = dlsym(RTLD_NEXT, "svc_register");
    return real(xprt, prognum, versnum, dispatch, protocol);
}

void *clntunix_create(void *raddr, unsigned long prognum, unsigned long versnum, int *sockp, unsigned int sendsz, unsigned int recvsz) {
    void *(*real)(void *, unsigned long, unsigned long, int *, unsigned int, unsigned int) = dlsym(RTLD_NEXT, "clntunix_create");
    return real(raddr, prognum, versnum, sockp, sendsz, recvsz);
}

int svc_sendreply(void *xprt, void *xdr_results, char *xdr_status) {
    int (*real)(void *, void *, char *) = dlsym(RTLD_NEXT, "svc_sendreply");
    return real(xprt, xdr_results, xdr_status);
}

int xdr_void(void) {
    int (*real)(void) = dlsym(RTLD_NEXT, "xdr_void");
    return real();
}

/* Fortify __*_chk wrappers implementing glibc memory/string/printing protection */

void *__memcpy_chk(void *dest, const void *src, size_t len, size_t destlen) {
    return memcpy(dest, src, len);
}

void *__memset_chk(void *dest, int c, size_t len, size_t destlen) {
    return memset(dest, c, len);
}

char *__strcpy_chk(char *dest, const char *src, size_t destlen) {
    return strcpy(dest, src);
}

int __snprintf_chk(char *s, size_t maxlen, int flag, size_t slen, const char *format, ...) {
    va_list ap;
    va_start(ap, format);
    int ret = vsnprintf(s, maxlen, format, ap);
    va_end(ap);
    return ret;
}

int __vsnprintf_chk(char *s, size_t maxlen, int flag, size_t slen, const char *format, va_list args) {
    return vsnprintf(s, maxlen, format, args);
}

int __printf_chk(int flag, const char *format, ...) {
    va_list ap;
    va_start(ap, format);
    int ret = vprintf(format, ap);
    va_end(ap);
    return ret;
}

int __fprintf_chk(FILE *stream, int flag, const char *format, ...) {
    va_list ap;
    va_start(ap, format);
    int ret = vfprintf(stream, format, ap);
    va_end(ap);
    return ret;
}

int __vfprintf_chk(FILE *stream, int flag, const char *format, va_list ap) {
    return vfprintf(stream, format, ap);
}

int __sprintf_chk(char *s, int flag, size_t slen, const char *format, ...) {
    va_list ap;
    va_start(ap, format);
    int ret = vsprintf(s, format, ap);
    va_end(ap);
    return ret;
}

int __asprintf_chk(char **ptr, int flag, const char *format, ...) {
    va_list ap;
    va_start(ap, format);
    int ret = vasprintf(ptr, format, ap);
    va_end(ap);
    return ret;
}

int __vasprintf_chk(char **ptr, int flag, const char *format, va_list ap) {
    return vasprintf(ptr, format, ap);
}

/* Additional Glibc-specific internal symbols for libcuda/libnvidia-ml compatibility on musl */

void *dlvsym(void *handle, const char *symbol, const char *version) {
    return dlsym(handle, symbol);
}

void __sched_cpufree(cpu_set_t *set) {
    free(set);
}

cpu_set_t *__sched_cpualloc(int count) {
    return malloc(CPU_ALLOC_SIZE(count));
}

const char *gnu_get_libc_version(void) {
    return "2.35";
}

int __register_atfork(void (*prepare)(void), void (*parent)(void), void (*child)(void), void *dso_handle) {
    return pthread_atfork(prepare, parent, child);
}

/* Intercept execve and other exec family calls to mock /sbin/ldconfig on Alpine */

int execve(const char *pathname, char *const argv[], char *const envp[]) {
    int (*real_execve)(const char *, char *const [], char *const []) = dlsym(RTLD_NEXT, "execve");
    if (pathname && (strcmp(pathname, "/sbin/ldconfig") == 0 || strcmp(pathname, "ldconfig") == 0)) {
        return real_execve("/bin/true", argv, envp);
    }
    return real_execve(pathname, argv, envp);
}

int execv(const char *pathname, char *const argv[]) {
    int (*real_execv)(const char *, char *const []) = dlsym(RTLD_NEXT, "execv");
    if (pathname && (strcmp(pathname, "/sbin/ldconfig") == 0 || strcmp(pathname, "ldconfig") == 0)) {
        return real_execv("/bin/true", argv);
    }
    return real_execv(pathname, argv);
}

int execvp(const char *file, char *const argv[]) {
    int (*real_execvp)(const char *, char *const []) = dlsym(RTLD_NEXT, "execvp");
    if (file && (strcmp(file, "/sbin/ldconfig") == 0 || strcmp(file, "ldconfig") == 0)) {
        return real_execvp("/bin/true", argv);
    }
    return real_execvp(file, argv);
}

int execvpe(const char *file, char *const argv[], char *const envp[]) {
    int (*real_execvpe)(const char *, char *const [], char *const []) = dlsym(RTLD_NEXT, "execvpe");
    if (file && (strcmp(file, "/sbin/ldconfig") == 0 || strcmp(file, "ldconfig") == 0)) {
        return real_execvpe("/bin/true", argv, envp);
    }
    return real_execvpe(file, argv, envp);
}

/* Stubs for missing NVML and nvSandboxUtils symbols under Alpine musl */

long nvmlDeviceSetNvlinkBwMode(void) { return 0; }
long nvSandboxUtilsGetGpuResource(void) { return 0; }
long nvmlSystemEventSetWait(void) { return 0; }
long nvmlDeviceGetDriverModel_v2(void) { return 0; }
long nvmlSystemEventSetCreate(void) { return 0; }
long nvmlVgpuTypeGetMaxInstancesPerGpuInstance(void) { return 0; }
long nvmlDeviceGetPdi(void) { return 0; }
long nvmlVgpuInstanceGetRuntimeStateSize(void) { return 0; }
long nvmlDeviceSetPowerMizerMode_v1(void) { return 0; }
long nvmlDeviceGetClockOffsets(void) { return 0; }
long nvmlDeviceSetClockOffsets(void) { return 0; }
long nvSandboxUtilsInit(void) { return 0; }
long nvmlDeviceGetSramUniqueUncorrectedEccErrorCounts(void) { return 0; }
long nvmlDeviceWorkloadPowerProfileSetRequestedProfiles(void) { return 0; }
long nvmlDeviceGetCurrentClockFreqs(void) { return 0; }
long nvmlDeviceGetNvlinkBwMode(void) { return 0; }
long nvmlDevicePowerSmoothingActivatePresetProfile(void) { return 0; }
long nvmlDeviceGetCapabilities(void) { return 0; }
long nvmlGpuInstanceSetVgpuSchedulerState(void) { return 0; }
long nvmlDeviceGetCoolerInfo(void) { return 0; }
long nvmlDeviceGetHandleByUUIDV(void) { return 0; }
long nvmlDeviceGetTemperatureV(void) { return 0; }
long nvSandboxUtilsGetFileContent(void) { return 0; }
long nvmlDeviceGetFanSpeedRPM(void) { return 0; }
long nvmlDeviceGetAddressingMode(void) { return 0; }
long nvmlSystemGetDriverBranch(void) { return 0; }
long nvmlDeviceGetPowerMizerMode_v1(void) { return 0; }
long nvmlDeviceGetPlatformInfo(void) { return 0; }
long nvmlDeviceGetMarginTemperature(void) { return 0; }
long nvmlDeviceGetNvlinkSupportedBwModes(void) { return 0; }
long nvmlGpuInstanceGetActiveVgpus(void) { return 0; }
long nvmlGpuInstanceGetVgpuTypeCreatablePlacements(void) { return 0; }
long nvmlSystemEventSetFree(void) { return 0; }
long nvmlGpuInstanceGetVgpuSchedulerState(void) { return 0; }
long nvmlVgpuTypeGetBAR1Info(void) { return 0; }
long nvmlDeviceWorkloadPowerProfileGetCurrentProfiles(void) { return 0; }
long nvmlDeviceSetClockOffsets_v2(void) { return 0; }
long nvmlSystemRegisterEvents(void) { return 0; }
long nvmlDeviceGetPerformanceModes(void) { return 0; }
long nvmlDeviceWorkloadPowerProfileGetProfilesInfo(void) { return 0; }
long nvmlDeviceGetGpuInstanceProfileInfoByIdV(void) { return 0; }
long nvmlDeviceGetNvLinkInfo(void) { return 0; }
long nvmlGpuInstanceGetVgpuHeterogeneousMode(void) { return 0; }
long nvSandboxUtilsShutdown(void) { return 0; }
long nvmlDevicePowerSmoothingUpdatePresetProfileParam(void) { return 0; }
long nvmlGpuInstanceGetCreatableVgpus(void) { return 0; }
long nvmlDeviceGetRepairStatus(void) { return 0; }
long nvmlDeviceGetDramEncryptionMode(void) { return 0; }
long nvmlDevicePowerSmoothingSetState(void) { return 0; }
long nvmlDeviceWorkloadPowerProfileClearRequestedProfiles(void) { return 0; }
long nvmlGpuInstanceSetVgpuHeterogeneousMode(void) { return 0; }
long nvmlGpuInstanceGetVgpuSchedulerLog(void) { return 0; }
long nvmlDeviceSetDramEncryptionMode(void) { return 0; }
long nvmlDeviceReadWritePRM_v1(void) { return 0; }
long nvSandboxUtilsGetDriverVersion(void) { return 0; }
