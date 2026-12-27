/* Test-only read provider: copies only the self-owned synthetic arena. No process access. */
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <sys/uio.h>
uintptr_t fixture_base, fixture_size, fixture_hole;
ssize_t __wrap_process_vm_readv(pid_t pid, const struct iovec *dst, unsigned long nd,
    const struct iovec *src, unsigned long ns, unsigned long flags) {
    (void)flags;
    if (pid != getpid()) { errno=EPERM; return -1; }
    size_t di=0,doff=0,total=0;
    for (size_t j=0;j<ns;j++) {
        uintptr_t at=(uintptr_t)src[j].iov_base;
        size_t len=src[j].iov_len;
        if(at < fixture_base || at-fixture_base>fixture_size || len>fixture_size-(at-fixture_base)) {errno=EFAULT; return total?(ssize_t)total:-1;}
        if(fixture_hole && at>=fixture_hole && at-fixture_hole<4096) {errno=EFAULT;return total?(ssize_t)total:-1;}
        if(fixture_hole>at && fixture_hole-at<len) len=fixture_hole-at;
        while(len && di<nd) {
            size_t n=dst[di].iov_len-doff; if(n>len)n=len;
            memcpy((char*)dst[di].iov_base+doff,(const void*)at,n);
            at+=n;doff+=n;len-=n;total+=n;
            if(doff==dst[di].iov_len){di++;doff=0;}
        }
    }
    return total;
}
