# Releasing the CLI

A release is a `vX.Y.Z` tag pushed to `main`. Nothing else triggers it: `.github/workflows/release.yml`
only runs on `push: tags: ["v*"]` (no `workflow_dispatch`).

## What the tag does

1. `release.yml` checks out the tag, runs `go test ./...` and then GoReleaser v2
   (`.goreleaser.yaml`).
2. GoReleaser builds `vulnfox` for linux, darwin and windows on amd64 and arm64, with
   `-X …/internal/cli.Version=<tag without v>`, and creates the GitHub Release of this repository
   with six archives (`vulnfox_<version>_<os>_<arch>.tar.gz`, `.zip` on windows) and
   `checksums.txt`. The release notes are the commit list since the previous tag
   (`changelog.use: github`).
3. The new release becomes "Latest". `go install github.com/vulnfox-ai/cli/cmd/vulnfox@latest`
   resolves to the new tag.

Nothing goes outside GitHub: no package registry, no Homebrew tap, no Docker image, no signing
key. While the repository is private the release and its files are only visible to people and
tokens with access to it (the GitHub action downloads them with its `token` input).

## How people install it

- **`install.sh`** (Linux and macOS): `curl -fsSL
  https://raw.githubusercontent.com/vulnfox-ai/cli/main/install.sh | sh`. It follows the
  `/releases/latest` redirect to find the version, downloads
  `vulnfox_<version>_<os>_<arch>.tar.gz` and `checksums.txt` from that release, checks the
  SHA-256 and copies the binary. It only works once the repository is public (raw files and
  release downloads of a private repository need a token). **Its contract with GoReleaser:** the
  archive names, `tar.gz` on linux and darwin, the binary `vulnfox` at the root of the archive and
  `checksums.txt` in `sha256sum` format. Changing `archives` or `checksum` in `.goreleaser.yaml`
  breaks it: run `sh scripts/install_test.sh dist` after a snapshot (below).
- **Windows:** the `.zip` of the release, by hand.
- **`go install …@latest`:** needs a public repository too (or `GOPRIVATE` and access).
- **Homebrew:** not set up. It needs a tap repository (`vulnfox-ai/homebrew-tap`) and a token
  that can push to it, plus a `brews:` (or `homebrew_casks:`) section in `.goreleaser.yaml`;
  creating that repository is the owner's call.

## Dry run (no tag, nothing published)

```sh
goreleaser check
goreleaser release --snapshot --clean --parallelism 2   # builds the six archives in dist/
sh scripts/install_test.sh dist                         # install.sh against the real archive
```

`--snapshot` never publishes: no tag, no GitHub release, version `X.Y.Z-SNAPSHOT-<commit>`.
CI runs `goreleaser check` and `scripts/install_test.sh` (with a fake binary, Linux and macOS)
on every pull request.

## Steps

1. `main` green in CI, and the notes for the version in `docs/releases/vX.Y.Z.md`.
2. Tag and push (owner's OK first):

   ```sh
   git fetch origin && git checkout main && git pull --ff-only
   git tag -a vX.Y.Z -m "vX.Y.Z" <commit>   # the commit of main that CI tested
   git push origin vX.Y.Z
   ```

3. Wait for the `release` workflow (about 15 min with the six platforms) and check the release
   has six archives plus `checksums.txt`.
4. Put the hand-written notes on top of the generated commit list:

   ```sh
   gh release view vX.Y.Z --repo vulnfox-ai/cli --json body --jq .body > /tmp/generated.md
   cat docs/releases/vX.Y.Z.md /tmp/generated.md > /tmp/notes.md
   gh release edit vX.Y.Z --repo vulnfox-ai/cli --notes-file /tmp/notes.md
   ```

5. Then merge the action PR that moves its `version` default.

## Rolling back

- **The workflow failed before the release existed:** delete the tag
  (`git push origin :refs/tags/vX.Y.Z` and `git tag -d vX.Y.Z`), fix, and tag again.
- **A bad release:** `gh release delete vX.Y.Z --repo vulnfox-ai/cli --cleanup-tag --yes` removes
  the release, its files and the tag; "Latest" goes back to the previous release. Anyone who
  already downloaded it keeps their copy. Prefer a new patch version over reusing a deleted
  tag.
- **The action:** do not merge its `version` bump until the release is checked. If it was merged,
  revert that PR; users who pin `version` are not affected.
