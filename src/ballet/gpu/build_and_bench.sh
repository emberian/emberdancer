#!/usr/bin/env bash
set -euo pipefail

GPU_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$GPU_DIR/../../.." && pwd)"
BUILDDIR="${BUILDDIR:-gpu-coproc}"
OUT_DIR="${OUT_DIR:-$REPO_ROOT/build/$BUILDDIR/gpu}"
mkdir -p "$OUT_DIR"

# Auto-detect LunarG Vulkan SDK if VULKAN_SDK is not set
if [[ -z "${VULKAN_SDK:-}" ]]; then
  for cand in "$HOME"/tools/vulkansdk/*/x86_64; do
    if [[ -x "$cand/bin/glslc" ]]; then
      export VULKAN_SDK="$cand"
      break
    fi
  done
fi

if [[ -n "${VULKAN_SDK:-}" ]]; then
  export PATH="$VULKAN_SDK/bin:$PATH"
  export CPATH="$VULKAN_SDK/include:${CPATH:-}"
  export LIBRARY_PATH="$VULKAN_SDK/lib:${LIBRARY_PATH:-}"
  export LD_LIBRARY_PATH="$VULKAN_SDK/lib:${LD_LIBRARY_PATH:-}"
fi

# Prefer Mesa RADV on Linux discrete Radeon GPUs when present
if [[ -z "${VK_DRIVER_FILES:-}" && -f /usr/share/vulkan/icd.d/radeon_icd.x86_64.json ]]; then
  export VK_DRIVER_FILES=/usr/share/vulkan/icd.d/radeon_icd.x86_64.json
fi

compile_spv() {
  local src="$1"
  local dst="$2"
  if command -v glslc >/dev/null 2>&1; then
    glslc -O --target-env=vulkan1.3 "$src" -o "$dst"
  elif command -v glslangValidator >/dev/null 2>&1; then
    glslangValidator -V --target-env vulkan1.3 "$src" -o "$dst"
  else
    echo "error: neither glslc nor glslangValidator found on PATH" >&2
    exit 1
  fi
  if command -v spirv-val >/dev/null 2>&1; then
    spirv-val --target-env vulkan1.3 "$dst"
  fi
}

echo "[1/4] Compiling Wave32 GLSL shaders to Vulkan 1.3 SPIR-V..."
compile_spv "$GPU_DIR/blake3_lthash.comp"  "$OUT_DIR/blake3_lthash.spv"
compile_spv "$GPU_DIR/ed25519_verify.comp" "$OUT_DIR/ed25519_verify.spv"

# Emit embedded SPIR-V C header into $OUT_DIR so libfd_gpu_coproc.a needs no runtime file paths
python3 - "$OUT_DIR/blake3_lthash.spv" "$OUT_DIR/ed25519_verify.spv" "$OUT_DIR/fd_gpu_shaders_spv.h" <<'PY'
import struct, sys

def dump_array(spv_path, sym):
    data = open(spv_path, "rb").read()
    assert len(data) % 4 == 0
    words = struct.unpack(f"<{len(data)//4}I", data)
    lines = [f"static uint const {sym}[{len(words)}] = {{"]
    for i in range(0, len(words), 8):
        chunk = ", ".join(f"0x{w:08x}U" for w in words[i:i+8])
        lines.append(f"  {chunk},")
    lines.append("};\n")
    return "\n".join(lines)

out = "/* Auto-generated SPIR-V words; do not edit. */\n#pragma once\n\n"
out += dump_array(sys.argv[1], "fd_gpu_blake3_lthash_spv")
out += dump_array(sys.argv[2], "fd_gpu_ed25519_verify_spv")
open(sys.argv[3], "w").write(out)
PY

echo "[2/4] Ensuring Firedancer reference libraries (libfd_flamenco.a, libfd_ballet.a, libfd_util.a)..."
cd "$REPO_ROOT"
OBJDIR="$(make --silent BUILDDIR="$BUILDDIR" objdir)"
NEED_LIBS=(
  "$OBJDIR/lib/libfd_flamenco.a"
  "$OBJDIR/lib/libfd_ballet.a"
  "$OBJDIR/lib/libfd_util.a"
  "$OBJDIR/lib/libfd_blst.a"
  "$OBJDIR/lib/libfd_zstd.a"
)
missing=0
for f in "${NEED_LIBS[@]}"; do
  if [[ ! -f "$f" ]]; then missing=1; break; fi
done
if (( missing )); then
  make -j"${JOBS:-8}" BUILDDIR="$BUILDDIR" "${NEED_LIBS[@]}"
fi

# Extract Firedancer's exact native target/SIMD defines from $OBJDIR/.flags
FD_NATIVE_CFLAGS=(
  -std=c17 -O3 -march=native -mtune=native -fno-strict-overflow
  -Wall -Wextra -Werror
  -D_XOPEN_SOURCE=700 -DFD_HAS_HOSTED=1 -DFD_HAS_THREADS=1 -DFD_HAS_ATOMIC=1
  -DFD_HAS_DOUBLE=1 -DFD_HAS_INT128=1 -DFD_HAS_ALLOCA=1
  -DFD_HAS_X86=1 -DFD_IS_X86_64=1 -DFD_HAS_SSE=1 -DFD_HAS_AVX=1
  -DFD_HAS_SHANI=1 -DFD_HAS_GFNI=1 -DFD_HAS_AESNI=1 -DFD_HAS_OPTIMIZATION=1
)

echo "[3/4] Compiling libfd_gpu_coproc.a and test_gpu_coproc..."
${CC:-gcc} "${FD_NATIVE_CFLAGS[@]}" \
  -DFD_GPU_EMBED_SHADERS=1 -I"$OUT_DIR" -I"$REPO_ROOT/src" \
  -c "$GPU_DIR/fd_gpu_coproc.c" -o "$OUT_DIR/fd_gpu_coproc.o"
ar rcs "$OUT_DIR/libfd_gpu_coproc.a" "$OUT_DIR/fd_gpu_coproc.o"

${CC:-gcc} "${FD_NATIVE_CFLAGS[@]}" \
  -I"$OUT_DIR" -I"$REPO_ROOT/src" \
  "$GPU_DIR/test_gpu_coproc.c" \
  "$OUT_DIR/libfd_gpu_coproc.a" \
  "$OBJDIR/lib/libfd_flamenco.a" \
  "$OBJDIR/lib/libfd_ballet.a" \
  "$OBJDIR/lib/libfd_util.a" \
  "$OBJDIR/lib/libfd_blst.a" \
  "$OBJDIR/lib/libfd_zstd.a" \
  -lvulkan -lpthread -lm -ldl -lrt \
  -o "$OUT_DIR/test_gpu_coproc"

if [[ "${BUILD_ONLY:-0}" == "1" ]]; then
  echo "[4/4] BUILD_ONLY=1 set; skipping execution. Binary: $OUT_DIR/test_gpu_coproc"
  exit 0
fi

echo "[4/4] Running differential acid tests & benchmarks..."
"$OUT_DIR/test_gpu_coproc" "$@"
