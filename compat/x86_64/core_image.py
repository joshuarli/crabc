"""The pinned native core-evidence manifest digests, per architecture.

Receipt readers and launchers admit only evidence produced in the image
pinned for its architecture. Rebuilding an image changes these values;
receipts produced in a different image are not admitted.
Executing this module prints the manifest digest for one architecture:
`core_image.py [x86_64|aarch64]`; no argument selects x86_64.
"""

# ctrs reports the config digest as Id and the manifest digest in Descriptor.
CORE_IMAGE_INSPECT_FORMAT = "{{with .Descriptor}}{{.Digest}}{{else}}{{.Id}}{{end}}"

CORE_IMAGE_ID = "sha256:03e505a82a55e5ac2464d848c6353152247e8810f4ebf4379d537d3e949af734"
CORE_IMAGE_REFERENCE = "crabc-core-evidence@" + CORE_IMAGE_ID
AARCH64_CORE_IMAGE_ID = "sha256:7b7cd03d19a2e65ea35addb5358bcb849dd935e8cb717581e42233356d40d683"

_IMAGE_IDS = {"x86_64": CORE_IMAGE_ID, "aarch64": AARCH64_CORE_IMAGE_ID}


def core_image_id(architecture: str) -> str:
    try:
        return _IMAGE_IDS[architecture]
    except KeyError:
        raise SystemExit(f"unknown core-image architecture: {architecture!r} (expected x86_64 or aarch64)")


if __name__ == "__main__":
    import sys

    if len(sys.argv) > 2:
        raise SystemExit("usage: core_image.py [x86_64|aarch64]")
    print(core_image_id(sys.argv[1] if len(sys.argv) == 2 else "x86_64"))
