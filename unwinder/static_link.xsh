#!/usr/bin/env xsh
# Stands in for rustc's linker: keeps its objects and rlibs, and names every other input.
# static_recovery.xsh sets the environment.
let linker = env.get("CRABC_RECOVERY_LINKER")?.fields()
let library = env.path("CRABC_RECOVERY_LIBRARY")?
let provider = env.path("CRABC_RECOVERY_PROVIDER")?
var output = ""
for index in range(args.len() - 1) {
  output = args[index + 1] when args[index] == "-o"
}
let inputs = [item for item in args if item.ends_with(".o") or item.ends_with(".rlib")]
run @linker -static -pie --no-dynamic-linker --no-undefined --eh-frame-hdr --gc-sections -z text \
  -z noexecstack -z relro -z now -e _start f"-Map={output}.map" -o $output f"{library}/rcrt1.o" \
  f"{library}/crti.o" @inputs $provider f"{library}/libc.a" f"{library}/libcrabc-builtins.a" \
  f"{library}/crtn.o"
