# Release source index

Each published image contains Debian packages, CPython, pip, Python packages, native libraries and browser code. This page links every published image digest to the public source of all of them.

## Find the source of an image

Find the digest in the table below. If you have a tag instead, read its digest from the registry.

```sh
IMAGE=ghcr.io/simonliu99/portsnplugs:latest
docker buildx imagetools inspect --raw "$IMAGE" | python3 -c 'import hashlib, sys; print("sha256:" + hashlib.sha256(sys.stdin.buffer.read()).hexdigest())'
```

A new digest is added to the table after its release finishes. If yours is not listed yet, read the commit that built the image from its `org.opencontainers.image.revision` label.

```sh
IMAGE=ghcr.io/simonliu99/portsnplugs:latest
docker buildx imagetools inspect --format '{{index .Image.Config.Labels "org.opencontainers.image.revision"}}' "$IMAGE"
```

[Verify the image](DEPLOYMENT.md#verify-an-image) to confirm that the signed build provenance names the same commit. The project's source is at `https://github.com/simonliu99/portsnplugs/tree/` followed by that full commit ID.

## Read the source manifests

Two files in that commit list the source of everything else in the image. Read them at the image's own commit, because later commits describe later images.

- `deploy/licenses/release-sources.json` covers CPython, pip and its vendored packages, Python packages, native components and browser packages.
- `deploy/licenses/release-sources-debian.json` covers the Debian packages.

In each file, `rows` names a shipped component and the locations of its source, and `artifacts` gives the digest of each location. A location with a `sha256` is a fixed file. A location with a `commit` is a GitHub archive of that full commit, whose `content` digest covers the path, mode and Git blob ID of every file. A Debian location is the package's `.dsc` file. Download each file in its `parts` from `https://snapshot.debian.org/file/` followed by the `sha1` value.

## Published images

| Image | Tag | Platform | Commit | Source | Record |
| --- | --- | --- | --- | --- | --- |
