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

Three files in that commit list the source of everything else in the image. Read them at the image's own commit, because later commits describe later images.

- `deploy/licenses/release-sources.json` covers most Python packages, pip's vendored packages, Rust crates and browser packages. A program writes it from the public registries.
- `deploy/licenses/release-sources-debian.json` covers the Debian packages. The same program writes it.
- `deploy/licenses/release-sources-listed.json` covers the components whose source that program cannot find by rule, such as CPython, pip, OpenSSL and React. Its sources and reasons are a person's statements. The release check confirms each digest and that each named file exists. It cannot confirm that a listed source is the right one.

In each file, `rows` names a shipped component and the locations of its source, and `artifacts` gives the digest of each location.

- **`sha256`** is the SHA-256 of the file as downloaded.
- **`tar`** is the SHA-256 of a GitHub archive after `gunzip`, because GitHub can change the compression. The archive holds the full commit in `commit`.
- **`commit`** beside a `sha256` is the commit from which the publisher made that file.
- **`parts`** lists the other files of a Debian package, whose location is its `.dsc` file. Download each part from `https://snapshot.debian.org/file/` followed by its `sha1` value, then compare its `sha256`.
- **`from`** in the reviewed list says how a person confirmed the digest.

The entry for the copied shadcn/ui components names a file in this project, so its source is the project archive.

## Published images

| Image | Tag | Platform | Commit | Source | Record |
| --- | --- | --- | --- | --- | --- |
