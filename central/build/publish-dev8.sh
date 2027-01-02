#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Invoked only by the publish job after every automated gate and signing.
# No private release key is available in this job.
set -euo pipefail
umask 077
: "${GITHUB_REPOSITORY:?}" "${GITHUB_SHA:?}" "${GITHUB_REF:?}"
: "${N2N_RELEASE_PUBLIC_KEY:?}" "${N2N_RELEASE_KEY_SHA256:?}"
[[ "$GITHUB_REF" == refs/heads/central-release-dev8 ]]
[[ "$GITHUB_SHA" =~ ^[0-9a-f]{40}$ ]]
[[ "$N2N_RELEASE_KEY_SHA256" =~ ^[0-9a-f]{64}$ ]]
[[ "$(git rev-parse HEAD)" == "$GITHUB_SHA" ]]
tag=v3.0-central.3-dev.8
out=$(realpath "$1")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
printf '%s\n' "$N2N_RELEASE_PUBLIC_KEY" > "$work/public.pem"
openssl pkey -pubin -in "$work/public.pem" -outform DER > "$work/public.der"
echo "$N2N_RELEASE_KEY_SHA256  $work/public.der" | sha256sum -c -
openssl dgst -sha256 -verify "$work/public.pem" -signature "$out/SHA256SUMS.sig" "$out/SHA256SUMS"
assets=(
    n2n-central-3.0.3-0.dev.8.x86_64.rpm
    n2n-central_3.0.3-dev.8_amd64.deb
    n2n-central-3.0.3-dev.8-linux-amd64.tar.gz
    n2n-central-management-3.0.3-dev.8.tar.gz
    n2n-central-native-repository-dev.8.tar.gz
)
printf '%s\n' "${assets[@]}" | LC_ALL=C sort > "$work/expected-digests"
awk '{print $2}' "$out/SHA256SUMS" | LC_ALL=C sort > "$work/actual-digests"
cmp "$work/expected-digests" "$work/actual-digests"
(cd "$out" && sha256sum --strict -c SHA256SUMS)
assets+=(SHA256SUMS SHA256SUMS.sig)
files=()
for file in "${assets[@]}"; do
    [[ -f "$out/$file" && ! -L "$out/$file" ]]
    files+=("$out/$file")
done
# Do not release stale candidates or overwrite a divergent main.
assert_heads() {
    git fetch --no-tags origin +refs/heads/main:refs/remotes/origin/main +refs/heads/central-release-dev8:refs/remotes/origin/central-release-dev8
    [[ "$(git rev-parse refs/remotes/origin/central-release-dev8)" == "$GITHUB_SHA" ]]
    git merge-base --is-ancestor refs/remotes/origin/main "$GITHUB_SHA"
    local existing
    existing=$(git ls-remote --refs origin "refs/tags/$tag")
    [[ -z "$existing" || "$existing" == "$GITHUB_SHA"$'\t'"refs/tags/$tag" ]]
}
assert_heads
cat > "$work/notes.md" <<'NOTES'
## n2n-central v3.0-central.3-dev.8 — Development Pre-release

- Native Edge upgrade over the existing authenticated TCP/TLS or UDP/DTLS connection; no Edge-side GitHub access, external package mirror or extra resident agent is required from dev.8 onward.
- Complete target and rollback packages are staged, checked against signed manifests, verified for platform and package identity, then installed before the existing Edge units are restarted. Startup or readiness failure triggers local rollback.
- Improved private routed P2P admission, durable native task state, signed repository bundle import and management diagnostics.
- Linux AMD64 packages: Debian 11/12 DEB, CentOS 7 RPM, portable tar and management bundle. Import the signed native repository bundle on Supernode/WebUI. Existing dev.7 hosts without a working native worker need one manual dev.8 migration.
- Automated gates: ABI/build, Debian 11/12 and CentOS 7 userland, real CentOS 7 VM upgrade and intentional startup failure rollback, native network/P2P/systemd, sanitizers, upstream and WebUI integration. The release manifests and package digests are signed by the protected release identity.
- **Real deployed-host acceptance is pending.** Debian 11/12 on-site tunnel upgrade and recovery, power-loss scenarios and long-running production stability are not yet field-accepted. Use a lab/canary and retain independent console access; do not roll out unattended to all hosts.

See docs/native-upgrade.md for scope and deployment procedure.
NOTES
printf '\nSource commit: %s\n' "$GITHUB_SHA" >> "$work/notes.md"
# Keep the release private until uploads have been downloaded and compared.
# A re-run may reuse only an identical draft for the exact tested commit.
if gh release view "$tag" --repo "$GITHUB_REPOSITORY" --json isDraft,isPrerelease,targetCommitish > "$work/draft.json" 2>/dev/null; then
    jq -e --arg sha "$GITHUB_SHA" '.isDraft and .isPrerelease and .targetCommitish == $sha' "$work/draft.json"
else
    gh release create "$tag" "${files[@]}" --repo "$GITHUB_REPOSITORY" \
        --target "$GITHUB_SHA" --title "$tag" --draft --prerelease --latest=false --notes-file "$work/notes.md"
fi
mkdir "$work/remote"
gh release download "$tag" --repo "$GITHUB_REPOSITORY" --pattern '*' --dir "$work/remote"
printf '%s\n' "${assets[@]}" | LC_ALL=C sort > "$work/expected-assets"
find "$work/remote" -maxdepth 1 -type f -printf '%f\n' | LC_ALL=C sort > "$work/remote-assets"
cmp "$work/expected-assets" "$work/remote-assets"
for file in "${assets[@]}"; do cmp "$out/$file" "$work/remote/$file"; done
assert_heads
# Non-force fast-forward. If repository protection rejects the push, leave the
# validated release draft unpublished and stop; never bypass protections.
git push origin "$GITHUB_SHA:refs/heads/main"
[[ "$(git ls-remote origin refs/heads/main | cut -f1)" == "$GITHUB_SHA" ]]
gh release edit "$tag" --repo "$GITHUB_REPOSITORY" --target "$GITHUB_SHA" --draft=false --prerelease --latest=false
gh release view "$tag" --repo "$GITHUB_REPOSITORY" --json isDraft,isPrerelease,url,targetCommitish | tee "$work/released.json"
jq -e --arg sha "$GITHUB_SHA" '(.isDraft|not) and .isPrerelease and .targetCommitish == $sha' "$work/released.json"
[[ "$(git ls-remote --refs origin "refs/tags/$tag" | cut -f1)" == "$GITHUB_SHA" ]]
