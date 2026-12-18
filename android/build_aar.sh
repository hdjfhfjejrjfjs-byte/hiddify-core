#!/usr/bin/env bash
set -euo pipefail

export COPYFILE_DISABLE=1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CORE_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_AAR="${1:-${CORE_ROOT}/bin/hiddify-core.aar}"
ANDROID_TARGETS="${ANDROID_TARGETS:-aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android}"
JOBS="${JOBS:-$(sysctl -n hw.logicalcpu 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || nproc 2>/dev/null || echo 8)}"

export PATH="${HOME}/.cargo/bin:${PATH}"

NDK_DIR="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
if [[ -z "${NDK_DIR}" || ! -d "${NDK_DIR}" ]]; then
    for sdk_root in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" "${HOME}/Library/Android/sdk" "${HOME}/Android/Sdk"; do
        if [[ -n "${sdk_root}" && -d "${sdk_root}/ndk" ]]; then
            NDK_DIR="$(find "${sdk_root}/ndk" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1)"
            [[ -n "${NDK_DIR}" ]] && break
        fi
    done
fi

if [[ -z "${NDK_DIR}" || ! -d "${NDK_DIR}" ]]; then
    echo "[ERR] Android NDK not found. Set ANDROID_NDK_HOME or install Android NDK." >&2
    exit 1
fi

HOST_TAG="$(ls "${NDK_DIR}/toolchains/llvm/prebuilt" | head -n 1)"
TOOLCHAIN_BIN="${NDK_DIR}/toolchains/llvm/prebuilt/${HOST_TAG}/bin"
API_LEVEL="${ANDROID_API_LEVEL:-24}"
export ANDROID_NDK_HOME="${NDK_DIR}"
export ANDROID_NDK_ROOT="${NDK_DIR}"

export CC_aarch64_linux_android="${TOOLCHAIN_BIN}/aarch64-linux-android${API_LEVEL}-clang"
export CXX_aarch64_linux_android="${TOOLCHAIN_BIN}/aarch64-linux-android${API_LEVEL}-clang++"
export AR_aarch64_linux_android="${TOOLCHAIN_BIN}/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="${CC_aarch64_linux_android}"

export CC_armv7_linux_androideabi="${TOOLCHAIN_BIN}/armv7a-linux-androideabi${API_LEVEL}-clang"
export CXX_armv7_linux_androideabi="${TOOLCHAIN_BIN}/armv7a-linux-androideabi${API_LEVEL}-clang++"
export AR_armv7_linux_androideabi="${TOOLCHAIN_BIN}/llvm-ar"
export CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER="${CC_armv7_linux_androideabi}"

export CC_x86_64_linux_android="${TOOLCHAIN_BIN}/x86_64-linux-android${API_LEVEL}-clang"
export CXX_x86_64_linux_android="${TOOLCHAIN_BIN}/x86_64-linux-android${API_LEVEL}-clang++"
export AR_x86_64_linux_android="${TOOLCHAIN_BIN}/llvm-ar"
export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="${CC_x86_64_linux_android}"

export CC_i686_linux_android="${TOOLCHAIN_BIN}/i686-linux-android${API_LEVEL}-clang"
export CXX_i686_linux_android="${TOOLCHAIN_BIN}/i686-linux-android${API_LEVEL}-clang++"
export AR_i686_linux_android="${TOOLCHAIN_BIN}/llvm-ar"
export CARGO_TARGET_I686_LINUX_ANDROID_LINKER="${CC_i686_linux_android}"

TARGET_FLAGS=()
for t in ${ANDROID_TARGETS}; do
    if command -v rustup >/dev/null 2>&1; then
        rustup target add "${t}" >/dev/null 2>&1 || true
    fi
    TARGET_FLAGS+=(--target "${t}")
done

echo "==> Building pure-Rust libhiddify_core_rs.so (${ANDROID_TARGETS}) with -j ${JOBS}..."
cargo build -j "${JOBS}" \
    --manifest-path "${CORE_ROOT}/rust/Cargo.toml" \
    --release -p hiddify-core-ffi --lib \
    "${TARGET_FLAGS[@]}"

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "${STAGE_DIR}"' EXIT

CLASSES_DIR="${STAGE_DIR}/classes"
AAR_DIR="${STAGE_DIR}/aar"
mkdir -p "${CLASSES_DIR}" "${AAR_DIR}/jni"

echo "==> Compiling pure-Java com.hiddify.core.{mobile,libbox} classes..."
JAVA_FILES=()
while IFS= read -r jf; do
    JAVA_FILES+=("${jf}")
done < <(find "${SCRIPT_DIR}/src/main/java" -name '*.java' | LC_ALL=C sort)

javac --release 11 -Xlint:all -Werror -d "${CLASSES_DIR}" "${JAVA_FILES[@]}"
jar cf "${AAR_DIR}/classes.jar" -C "${CLASSES_DIR}" .
cp "${SCRIPT_DIR}/AndroidManifest.xml" "${AAR_DIR}/AndroidManifest.xml"
: > "${AAR_DIR}/R.txt"
AAR_ENTRIES=(AndroidManifest.xml classes.jar R.txt jni)
if [[ -f "${SCRIPT_DIR}/proguard.txt" ]]; then
    cp "${SCRIPT_DIR}/proguard.txt" "${AAR_DIR}/proguard.txt"
    AAR_ENTRIES+=(proguard.txt)
fi

SYSROOT_LIB_DIR="${NDK_DIR}/toolchains/llvm/prebuilt/${HOST_TAG}/sysroot/usr/lib"
READELF_BIN="${TOOLCHAIN_BIN}/llvm-readelf"

for t in ${ANDROID_TARGETS}; do
    case "${t}" in
        aarch64-linux-android)   abi="arm64-v8a";   sysroot_triple="aarch64-linux-android" ;;
        armv7-linux-androideabi) abi="armeabi-v7a"; sysroot_triple="arm-linux-androideabi" ;;
        x86_64-linux-android)    abi="x86_64";      sysroot_triple="x86_64-linux-android" ;;
        i686-linux-android)      abi="x86";         sysroot_triple="i686-linux-android" ;;
        *) continue ;;
    esac
    so_src="${CARGO_TARGET_DIR:-${CORE_ROOT}/rust/target}/${t}/release/libhiddify_core_rs.so"
    mkdir -p "${AAR_DIR}/jni/${abi}"
    cp "${so_src}" "${AAR_DIR}/jni/${abi}/libhiddify_core_rs.so"
    if [[ -x "${READELF_BIN}" ]] && "${READELF_BIN}" -d "${so_src}" 2>/dev/null | grep -q 'NEEDED.*\[libc++_shared\.so\]'; then
        cxx_src="${SYSROOT_LIB_DIR}/${sysroot_triple}/libc++_shared.so"
        if [[ ! -f "${cxx_src}" ]]; then
            echo "[ERR] Missing required runtime library: ${cxx_src}" >&2
            exit 1
        fi
        cp "${cxx_src}" "${AAR_DIR}/jni/${abi}/libc++_shared.so"
    fi
done

mkdir -p "$(dirname "${OUT_AAR}")"
OUT_AAR="$(cd "$(dirname "${OUT_AAR}")" && pwd)/$(basename "${OUT_AAR}")"
rm -f "${OUT_AAR}"
(cd "${AAR_DIR}" && zip -qr "${OUT_AAR}" "${AAR_ENTRIES[@]}")
echo "==> Packaged pure-Rust Android AAR: ${OUT_AAR}"
