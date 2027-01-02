### 2027-01-02 — dev.5 management and P2P release candidate

Maintainer requested continued implementation and direct GitHub Release.
Prototype-aligned two-level console navigation, local application/favicon
asset, administrator key inventory (public grant fingerprints only), explicit
credential issue/disable/enable/rotate/revoke, Edge-to-host upgrade navigation
and interrupted-task review are added on top of the existing typed APIs.
P2P supports a recent previous-probe response and immediately clears readiness
on local direct send failure. Wire format and enrollment format are unchanged.
CI must pass before fast-forwarding main and publishing Linux AMD64 DEB/RPM/TAR,
management bundle and SHA256SUMS. A development release is not production
acceptance; physical multi-WAN, signed upgrade rollback and 72h soak remain.
