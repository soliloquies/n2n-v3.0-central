# SPDX-License-Identifier: GPL-3.0-or-later
# CentOS 7 based build image; pinned to the inspected manylinux2014 digest.
FROM quay.io/pypa/manylinux2014_x86_64@sha256:f3ba30ce0e39cd5ace96fe94e47cb9c4218e99eb1bb51610ae7a13554759d6cd
# CentOS 7 mirrorlist has been retired. Only build-time Perl dependencies.
RUN mkdir -p /tmp/central-vault && \
    printf '[central-vault]\nname=CentOS 7.9 archive\nbaseurl=https://vault.centos.org/7.9.2009/os/x86_64/\nenabled=1\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-CentOS-7\n' > /tmp/central-vault/vault.repo && \
    yum -y --setopt=reposdir=/tmp/central-vault --exclude="*.i686" install perl-IPC-Cmd perl-Data-Dumper perl-Time-HiRes perl-Time-Piece && \
    perl -MIPC::Cmd -MData::Dumper -MTime::HiRes -MTime::Piece -e 'print "OpenSSL Perl build prerequisites OK\n"' && \
    yum --setopt=reposdir=/tmp/central-vault clean all && rm -rf /tmp/central-vault
