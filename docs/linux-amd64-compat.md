# Linux AMD64 compatibility development package

The consolidated delivery pipeline targets CentOS 7, Debian 11 and Debian 12 on x86_64. Other builds are paused on central. RPM, DEB and tar.gz are assembled from one audited artifact. The compatibility package does not replace system OpenSSL or glibc.

- Toolchain: manylinux2014 x86_64 (CentOS 7, glibc 2.17).
- OpenSSL 3.5.10 LTS linked statically; official archive pinned by SHA256.
- All executable ELF GLIBC version requirements must be <= 2.17. No dynamic libssl/libcrypto, RPATH/RUNPATH or unexpected shared library dependency.
- CI runs the same binaries in clean CentOS 7, Debian 11 and Debian 12 containers: checksum, version, keygen, configuration, TLS/DTLS, local management socket and authenticated forwarding tests. The actual TAP/AUTO network namespace test runs on the GitHub runner's newer Linux kernel separately; actual systemd services are also exercised on that runner. Candidate artifacts are not releases. Publication requires all test jobs to pass.
- Container tests validate userland ABI, not kernel 3.10. The mandatory CentOS 7 VM job boots a SHA256-pinned official GenericCloud image (kernel 3.10 / systemd 219) and runs RPM/tar lifecycle, unit verification and actual TCP/UDP services. Physical hosts and ISP/NAT testing remain required. A VM is not a physical host. Debian 11 container package checks fetch missing exact-version dependencies from the official Debian snapshot archive, matching SHA256 values from signed APT indexes. No production system package downgrade or disabled authentication. Do not confuse this development artifact with beta.1 or a production release.
- The linked crypto version must be updated by rebuilding when upstream security releases occur; host package updates do not update statically linked OpenSSL. This is not a FIPS build.
- CentOS 7 is an end-of-life distribution. Compatibility is offered for isolated functional testing, not as an endorsement of retaining EOL systems.

## First test

Extract to a private test directory (not over a running deployment), then:

    sha256sum -c SHA256SUMS
    chmod +x n2n-central-edge n2n-central-supernode n2n-central-ctl n2n-central-keygen
    ldd ./n2n-central-supernode
    ./n2n-central-supernode --version
    ./n2n-central-edge --version
    ./n2n-central-keygen --version
    ./n2n-central-ctl --version

`ldd` must not show libssl.so or libcrypto.so. Use the existing Linux development test guide for enrollment and configuration. No symlinks to old OpenSSL and no replacement of system glibc are required.
