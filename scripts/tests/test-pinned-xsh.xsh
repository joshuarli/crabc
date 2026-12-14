type XshRelease = {revision: Str}

type UpstreamPins = {xsh_release: XshRelease}

test image_runs_the_pinned_xsh_release { |ctx|
  let pins = toml.read(fp"{ctx.file.parent()}/../../compat/upstreams.toml")?.require(UpstreamPins)?
  let version = run.text xsh --version
  assert f"({pins.xsh_release.revision})" in version, f"xsh on PATH reports {version}"
}
