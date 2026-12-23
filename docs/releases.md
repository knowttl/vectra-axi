# Releases

Deprecated aliases remain available for one minor release, not one patch release.
See [compatibility](../CONTRIBUTING.md#compatibility) before upgrading legacy profiles.
Publication uses npm trusted publishing with provenance.
A release is published only after the required checks pass on the exact commit being released.
The release workflow's `verify` job runs `corepack pnpm run test:selective`, which runs the local validation checks, on the tagged commit with read-only repository access.
Only after it passes does the `publish` job build that tag and publish it, unless the version is already published.
If `verify` fails, nothing is published.
Fix the cause on `main` and merge the next release PR, or re-run the failed jobs of that workflow run if the failure did not come from the tagged code.
See [local validation](../CONTRIBUTING.md#local-validation) for required checks before merge.
See the [release workflow](../.github/workflows/release-please.yml), [GitHub releases](https://github.com/knowttl/vectra-axi/releases) and [npm versions](https://www.npmjs.com/package/@knowttl/vectra-axi?activeTab=versions).

