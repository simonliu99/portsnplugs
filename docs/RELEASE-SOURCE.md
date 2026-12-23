# Release source index

Each published image contains Debian packages, CPython, pip, Python packages, native libraries and browser code. This page links every published image digest to the public source of all of them.

## Find the source of an image

Start from the image's digest. If you already have one, set `IMAGE_DIGEST` to it, including the `sha256:` prefix. If you only have a tag, read its digest from the registry once and use that digest from then on, because a tag can move to another image.

```sh
IMAGE_DIGEST=$(docker buildx imagetools inspect --raw ghcr.io/simonliu99/portsnplugs:latest | python3 -c 'import hashlib, sys; print("sha256:" + hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')
echo "$IMAGE_DIGEST"
```

Look for the digest in the table below. A new digest is added after its release finishes. If yours is not listed yet, find its source from the image itself. These commands read the commit from the image's label, require the signed build provenance of the same digest to name the same commit, and then print the project's source tree and archive. They need Docker and the GitHub CLI.

```sh
IMAGE="ghcr.io/simonliu99/portsnplugs@${IMAGE_DIGEST:?set IMAGE_DIGEST to the image digest}"
COMMIT=$(docker buildx imagetools inspect --format '{{index .Image.Config.Labels "org.opencontainers.image.revision"}}' "$IMAGE") &&
gh attestation verify "oci://$IMAGE" --bundle-from-oci --repo simonliu99/portsnplugs --signer-workflow simonliu99/portsnplugs/.github/workflows/release-image.yml --predicate-type https://slsa.dev/provenance/v1 --source-digest "$COMMIT" --deny-self-hosted-runners &&
printf '%s\n' "https://github.com/simonliu99/portsnplugs/tree/$COMMIT" "https://codeload.github.com/simonliu99/portsnplugs/tar.gz/$COMMIT"
```

If the commands print no links, the label and the provenance do not agree or could not be read. Do not rely on the label alone.

## Read the source manifests

Two files in that commit list the source of everything else in the image. Read them at the image's own commit, because later commits describe later images.

- `deploy/licenses/release-sources.json` covers CPython, pip and its vendored packages, Python packages, native components and browser packages.
- `deploy/licenses/release-sources-debian.json` covers the Debian packages.

In each file, `rows` names a shipped component and the locations of its source, and `artifacts` gives the digest of each location. A location with a `sha256` is a fixed file. A location with a `commit` is a GitHub archive of that full commit, whose `content` digest covers the path, mode and Git blob ID of every file. A Debian location is the package's `.dsc` file. Download each file in its `parts` from `https://snapshot.debian.org/file/` followed by the `sha1` value.

## Published images

| Image | Tag | Platform | Commit | Source | Record |
| --- | --- | --- | --- | --- | --- |
