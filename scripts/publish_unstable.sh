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

# Compute the next patch (4.2.0 -> 4.2.1) without writing it: Yarn won't bump
# down, and 4.2.1-unstable.x ranks below 4.2.1.
new_version=$(yarn semver -i patch "$(node -p "require('./package.json').version")")

# Fetch the new unstable version
new_unstable_version=$new_version"-unstable.$(git rev-parse --short HEAD)"

# Write the unstable version, then publish it under the unstable tag. Publishes with
# the npm CLI, not `yarn npm publish`, because npm trusted publishing (OIDC) is only
# documented for the npm CLI.
yarn version "$new_unstable_version"
npm publish --tag unstable
