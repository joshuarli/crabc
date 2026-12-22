"""The pinned native core-evidence manifest digests, per architecture.

Receipt readers and launchers admit only evidence produced in the image
pinned for its architecture. Rebuilding an image changes these values;
receipts produced in a different image are not admitted.
Executing this module prints the manifest digest for one architecture:
`core_image.py [x86_64|aarch64]`; no argument selects x86_64.
"""

import json
import subprocess
import sys

CORE_IMAGE_INSPECT_FORMAT = "{{with .Descriptor}}{{.Digest}}{{else}}{{.Id}}{{end}}"

CORE_IMAGE_ID = "sha256:12ed386d21a2b6ce43c3209b1b4863307ec33b65768f77f4e4476b9dfb2fd243"
CORE_IMAGE_REFERENCE = "crabc-core-evidence@" + CORE_IMAGE_ID
AARCH64_CORE_IMAGE_ID = "sha256:13da84ddfab62d53ce974ea4e19909525d3940b795c4654141c937bb2706508b"
AARCH64_CORE_CONFIG_ID = "sha256:0d725910db3abbd742e8fd7fd842797061c1980ac7638a6c3ebced8f085cf0dd"
AARCH64_CORE_REFERENCE = "oci.17166969.xyz/crabc/core-aarch64@" + AARCH64_CORE_IMAGE_ID

_IMAGE_IDS = {"x86_64": CORE_IMAGE_ID, "aarch64": AARCH64_CORE_IMAGE_ID}


def core_image_id(architecture: str) -> str:
    try:
        return _IMAGE_IDS[architecture]
    except KeyError:
        raise SystemExit(f"unknown core-image architecture: {architecture!r} (expected x86_64 or aarch64)")


def load_aarch64_image() -> None:
    ref = AARCH64_CORE_REFERENCE
    subprocess.run(["docker", "pull", "--platform", "linux/arm64", ref], stdout=sys.stderr, check=True)
    image, = json.loads(subprocess.check_output(["docker", "image", "inspect", ref]))
    descriptor = image.get("Descriptor")
    if (image["Os"], image["Architecture"]) != ("linux", "arm64"):
        raise SystemExit(f"{ref}: expected linux/arm64, got {image['Os']}/{image['Architecture']}")
    if (image["Id"] not in (AARCH64_CORE_IMAGE_ID, AARCH64_CORE_CONFIG_ID)
            or ref not in (image.get("RepoDigests") or [])
            or (descriptor is not None and descriptor.get("digest") != AARCH64_CORE_IMAGE_ID)):
        raise SystemExit(f"{ref}: unexpected Docker image identity {image['Id']} {descriptor}")
    print(f"verified linux/arm64 {ref} (Docker ID {image['Id']})", file=sys.stderr)
    print(ref)


if __name__ == "__main__":
    if sys.argv[1:] == ["--load-aarch64"]:
        load_aarch64_image()
        sys.exit(0)

    if len(sys.argv) > 2:
        raise SystemExit("usage: core_image.py [x86_64|aarch64]")
    print(core_image_id(sys.argv[1] if len(sys.argv) == 2 else "x86_64"))
