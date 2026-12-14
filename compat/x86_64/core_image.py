"""The pinned native core-evidence manifest digests, per architecture.

Receipt readers and launchers admit only evidence produced in the image
pinned for its architecture. Rebuilding an image changes these values;
receipts produced in a different image are not admitted.
Executing this module prints the manifest digest for one architecture:
`core_image.py [x86_64|aarch64]`; no argument selects x86_64.
"""

# ctrs reports the config digest as Id and the manifest digest in Descriptor.
CORE_IMAGE_INSPECT_FORMAT = "{{with .Descriptor}}{{.Digest}}{{else}}{{.Id}}{{end}}"

CORE_IMAGE_ID = "sha256:abdb1e4ac5bc7ac3e3e99d45a7def7b236359821d2e529e4039140b071f7706e"
CORE_IMAGE_REFERENCE = "crabc-core-evidence@" + CORE_IMAGE_ID
AARCH64_CORE_IMAGE_ID = "sha256:f5297b84784eb45fd7360a7a216d9168e95021f1aab4314fb02096ab1afece48"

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
