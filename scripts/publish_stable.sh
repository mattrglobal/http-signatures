#!/bin/bash

# This script handles the publishing of the current
# commit's library as a stable package
#
# Example if the current package.json version reads 0.1.0
# then the release will be tagged with 0.1.0

set -euo pipefail

# Add dev dependencies to current path
export PATH="$PATH:node_modules/.bin"

# Fetch the current version from the package.json
new_version=$(node -pe "require('./package.json').version")

# The version in package.json is already the one to publish (set by the release
# commit), so no bump happens here. Publishes with the npm CLI, not `yarn npm publish`,
# because npm trusted publishing (OIDC) is only documented for the npm CLI. No --access:
# the package is already public, and npm keeps an existing package's access level.
echo "Publishing ${new_version} to the stable tag"
npm publish
