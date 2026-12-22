#!/usr/bin/env python3
"""Regenerates fd_gpu_shaders_glsl.h from the GLSL compute shaders in this
directory.  Run after editing any of the .comp files:

    python3 src/ballet/gpu/gen_shaders_glsl.py

With --check the script exits non-zero if the header on disk differs from
what the .comp files generate (for use in CI and review)."""

import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
OUT = HERE / "fd_gpu_shaders_glsl.h"

# (C symbol, source file, drop the leading "#version" line)
SHADERS = [
    ("fd_gpu_blake3_lthash_glsl", "blake3_lthash.comp", False),
    ("fd_gpu_ed25519_verify_glsl", "ed25519_verify.comp", False),
    ("fd_gpu_sbpf_vm_glsl", "sbpf_vm.comp", False),
    # Body of the sBPF VM without its "#version" line: per-program shaders
    # prepend their own preamble and #defines before it.
    ("fd_gpu_sbpf_vm_body_glsl", "sbpf_vm.comp", True),
    ("fd_gpu_reedsol_turbine_glsl", "reedsol_turbine.comp", False),
]

GUARD = "HEADER_fd_src_ballet_gpu_fd_gpu_shaders_glsl_h"


def c_escape(line: str) -> str:
    return line.replace("\\", "\\\\").replace('"', '\\"').replace("\t", "\\t")


def emit_array(sym: str, text: str, drop_version: bool) -> str:
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if drop_version:
        if not lines or not lines[0].startswith("#version"):
            raise SystemExit(f"{sym}: expected a leading #version line")
        lines = lines[1:]
    body = "".join(f'  "{c_escape(ln)}\\n"\n' for ln in lines)
    return f"static char const {sym}[] =\n{body};\n"


def generate() -> str:
    out = [
        f"#ifndef {GUARD}\n",
        f"#define {GUARD}\n",
        "/* Auto-generated from blake3_lthash.comp, ed25519_verify.comp, sbpf_vm.comp, and reedsol_turbine.comp */\n",
        "#if defined(__GNUC__) || defined(__clang__)\n",
        "#pragma GCC diagnostic push\n",
        '#pragma GCC diagnostic ignored "-Woverlength-strings"\n',
        "#endif\n",
        "\n",
    ]
    for sym, fname, drop_version in SHADERS:
        out.append(emit_array(sym, (HERE / fname).read_text(), drop_version))
        out.append("\n")
    out += [
        "#if defined(__GNUC__) || defined(__clang__)\n",
        "#pragma GCC diagnostic pop\n",
        "#endif\n",
        "\n",
        f"#endif /* {GUARD} */\n",
    ]
    return "".join(out)


def main() -> int:
    text = generate()
    if "--check" in sys.argv[1:]:
        if OUT.read_text() != text:
            print(f"{OUT.name} is stale: rerun gen_shaders_glsl.py", file=sys.stderr)
            return 1
        return 0
    OUT.write_text(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
