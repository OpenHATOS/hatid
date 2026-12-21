# Licenses in the container image

The hatid image carries the repository's license texts, unchanged, so a copy of the image also
carries the terms it is distributed under.

## Where the files are

| Path in the image | Source file in the repository | Covers |
|---|---|---|
| `/usr/share/licenses/hatid/LICENSE` | `LICENSE` | `hatid-server` and `hatid-cli`: AGPL-3.0-only |
| `/usr/share/licenses/hatid/LICENSE-MIT` | `LICENSE-MIT` | the `hatid` library crate: MIT (one option of MIT OR Apache-2.0) |
| `/usr/share/licenses/hatid/LICENSE-APACHE` | `LICENSE-APACHE` | the `hatid` library crate: Apache-2.0 (the other option) |

The three files are copied from the build context in the runtime stage of the `Dockerfile`. The
build context allows only these three files at the top level (see `.dockerignore`). They are
copied byte for byte. They are owned by root and readable by the image user, UID 65532. The image
user cannot write them.

The base image's own notices are kept as the base image ships them. This document does not list
or change them.

## Finding the exact source of an image

Every image carries OCI labels that name its source:

- `org.opencontainers.image.source` is the repository URL.
- `org.opencontainers.image.revision` is the full commit SHA the image was built from. A local
  build without `--build-arg HATID_REVISION=...` records `unknown`. Use the tag or the build
  record to find its commit.
- `org.opencontainers.image.version` is the release version.

```sh
docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' <image>
git checkout <that SHA>
```

## Checking an image

`scripts/check-image-licenses.sh <image> [docker|podman]` creates a container without starting it,
copies `/usr/share/licenses/hatid/` out, and compares each file with the repository. It also
checks that the directory holds exactly the three expected files and that the image user is
`65532:65532`. The CI deployment job and the publish workflow run it on the image they build, and
the publish workflow runs it again on the pulled digest.

## What this does not cover

Including these files does not make the image compliant with every license that applies to it.
Third-party dependency licenses and notices are not in this image, and the wider packaging and
notice review is tracked separately in issue #33. This document does not change any license.
