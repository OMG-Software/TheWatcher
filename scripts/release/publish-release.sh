#!/bin/sh
# Move the `latest` tag to this commit and replace the assets of the `latest`
# pre-release. Called by the publish job of .github/workflows/release.yml.
#
# Environment (all required):
#   GH_TOKEN            token with contents: write (the workflow's GITHUB_TOKEN)
#   GITHUB_REPOSITORY   owner/name
#   GITHUB_SHA          the commit that was built
#   RUN_URL             link to the workflow run, shown in the release notes
#   VERSION             project version (from meson.build)
#   ASSET_DIR           directory holding every file to publish
#
# The release is created on the first run and edited afterwards, so people
# watching releases are not re-notified on every push. Everything goes through
# the GitHub API, so no checkout credentials are needed.

set -eu

: "${GH_TOKEN:?}" "${GITHUB_REPOSITORY:?}" "${GITHUB_SHA:?}"
: "${RUN_URL:?}" "${VERSION:?}" "${ASSET_DIR:?}"

TAG="latest"
tool="python3 scripts/release/release_tool.py"

# A manual re-run of an old workflow run must not roll `latest` back.
head_sha="$(gh api "repos/${GITHUB_REPOSITORY}/commits/main" --jq .sha)"
if [ "${head_sha}" != "${GITHUB_SHA}" ]; then
    echo "main has moved on (${head_sha}); not publishing ${GITHUB_SHA}."
    exit 0
fi

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

# Does the release exist? `gh` exits 1 for every failure, so only a 404 means
# "absent". Any other failure (a 5xx, the network, a rate limit) stops here,
# before anything is written or moved: taking it for "absent" would move the tag
# and then fail to create a release that already exists.
if gh api "repos/${GITHUB_REPOSITORY}/releases/tags/${TAG}" --silent 2>"${work}/lookup.err"; then
    release_present=yes
elif grep -q 'HTTP 404' "${work}/lookup.err"; then
    release_present=no
else
    echo "Could not look up the ${TAG} release; nothing was changed:" >&2
    cat "${work}/lookup.err" >&2
    exit 1
fi

echo "Writing SHA256SUMS"
${tool} checksums "${ASSET_DIR}" >"${ASSET_DIR}/SHA256SUMS"

# Point the `latest` tag at the built commit, creating it on the first run.
point_tag_at_commit() {
    echo "Moving tag ${TAG} to ${GITHUB_SHA}"
    if gh api "repos/${GITHUB_REPOSITORY}/git/ref/tags/${TAG}" >/dev/null 2>&1; then
        gh api --method PATCH "repos/${GITHUB_REPOSITORY}/git/refs/tags/${TAG}" \
            -f sha="${GITHUB_SHA}" -F force=true >/dev/null
    else
        gh api --method POST "repos/${GITHUB_REPOSITORY}/git/refs" \
            -f ref="refs/tags/${TAG}" -f sha="${GITHUB_SHA}" >/dev/null
    fi
}

notes="${work}/notes.md"
${tool} notes --version "${VERSION}" --sha "${GITHUB_SHA}" --run-url "${RUN_URL}" \
    --assets-dir "${ASSET_DIR}" >"${notes}"

title="TheWatcher latest (${VERSION})"

if [ "${release_present}" = "yes" ]; then
    echo "Updating the ${TAG} release"
    # GitHub releases have no transactions, so the order limits the damage of a
    # failure: assets first, then the tag and notes, then cleanup. A failed
    # upload never advertises a build whose assets did not arrive. What it can
    # still do is leave a mix of old and new assets, with the one being
    # replaced missing (--clobber deletes it just before uploading its
    # replacement), while the tag and notes still describe the previous build.
    # The next run on main republishes every asset; re-running this job does
    # too, while its commit is still the tip of main.
    gh release upload "${TAG}" "${ASSET_DIR}"/* --repo "${GITHUB_REPOSITORY}" --clobber
    point_tag_at_commit
    # --latest=false keeps GitHub's "Latest" badge for versioned releases.
    gh release edit "${TAG}" --repo "${GITHUB_REPOSITORY}" \
        --title "${title}" --notes-file "${notes}" --prerelease --latest=false

    # Remove assets this build no longer produces (for example a dropped distro).
    # Read from files, not a pipe: POSIX sh has no pipefail, and a failure of
    # the tool on the left of a pipe would go unnoticed.
    gh release view "${TAG}" --repo "${GITHUB_REPOSITORY}" --json assets --jq '.assets[].name' >"${work}/existing.txt"
    ${tool} stale-assets --existing "${work}/existing.txt" --new-dir "${ASSET_DIR}" >"${work}/stale.txt"
    while IFS= read -r stale; do
        echo "Deleting stale asset ${stale}"
        gh release delete-asset "${TAG}" "${stale}" --repo "${GITHUB_REPOSITORY}" --yes
    done <"${work}/stale.txt"
else
    echo "Creating the ${TAG} release"
    # First run (or the release was deleted): nothing to preserve. The tag must
    # exist before --verify-tag will accept it.
    point_tag_at_commit
    gh release create "${TAG}" "${ASSET_DIR}"/* --repo "${GITHUB_REPOSITORY}" \
        --title "${title}" --notes-file "${notes}" --prerelease --latest=false --verify-tag
fi

echo "Published ${TAG}: ${RUN_URL}"
