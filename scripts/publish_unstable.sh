#!/bin/bash

# This script handles the publishing of the current
# commit's library as an unstable package
#
# Example if the current package.json version reads 0.1.0
# then the unstable release of 0.1.1-unstable.(current git commit reference)

set -euo pipefail

# Add dev dependencies to current path
export PATH="$PATH:node_modules/.bin"

# Restore package.json on any exit path. Under `set -e` a failed publish would
# otherwise skip the cleanup and leave the temporary unstable version behind.
trap 'git checkout -- package.json' EXIT

# Compute the next patch version without writing it. Yarn Berry refuses to bump
# to a lower version, and a prerelease (4.2.1-unstable.x) ranks below its release
# (4.2.1), so bumping to the patch first and then to the prerelease would fail.
# If package.json already holds a prerelease (4.2.1-rc.0), semver drops the
# prerelease tag rather than incrementing (4.2.1). `yarn semver` runs the pinned
# devDependency rather than any global semver on PATH.
new_version=$(yarn semver -i patch "$(node -p "require('./package.json').version")")

# Fetch the new unstable version
new_unstable_version=$new_version"-unstable.$(git rev-parse --short HEAD)"

# Write the unstable version, then publish it under the unstable tag.
# `yarn npm publish` has no `--new-version`, so the version is set as its own step.
yarn version "$new_unstable_version"
yarn npm publish --tag unstable
