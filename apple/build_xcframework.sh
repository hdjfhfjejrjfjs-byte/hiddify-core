#!/usr/bin/env bash
set -euo pipefail
export COPYFILE_DISABLE=1

# Parallel Apple static XCFramework builder for pure-Rust hiddify-core.
# Usage:
#   ./apple/build_xcframework.sh ios <ios_target> <output_xcframework>
#   ./apple/build_xcframework.sh macos-tunnel <macos_tunnel_target> <output_xcframework>

CORE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APPLE_DIR="${CORE_DIR}/apple"
MODE="${1:?missing mode}"
TARGET_SPEC="${2:?missing target spec}"
OUT_XCF="${3:?missing output xcframework path}"

assemble_versioned_framework() {
  local fw_dir="$1"
  local fw_name="$2"
  local binary_src="$3"
  local modulemap_src="$4"
  shift 4
  local headers=("$@")

  rm -rf "${fw_dir}"
  mkdir -p "${fw_dir}/Versions/A/Headers" "${fw_dir}/Versions/A/Modules" "${fw_dir}/Versions/A/Resources"
  cp -f "${binary_src}" "${fw_dir}/Versions/A/${fw_name}"
  cp -f "${headers[@]}" "${fw_dir}/Versions/A/Headers/"
  cp -f "${modulemap_src}" "${fw_dir}/Versions/A/Modules/module.modulemap"
  cp -f "${APPLE_DIR}/Info.plist" "${fw_dir}/Versions/A/Resources/Info.plist"
  ln -sfn A "${fw_dir}/Versions/Current"
  ln -sfn Versions/Current/Headers "${fw_dir}/Headers"
  ln -sfn Versions/Current/Modules "${fw_dir}/Modules"
  ln -sfn Versions/Current/Resources "${fw_dir}/Resources"
  ln -sfn "Versions/Current/${fw_name}" "${fw_dir}/${fw_name}"
}

STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/hiddify-xcf.XXXXXX")"
trap 'rm -rf "${STAGE_DIR}"' EXIT

mkdir -p "$(dirname "${OUT_XCF}")"
rm -rf "${OUT_XCF}"

case "${MODE}" in
  ios)
    HEADERS=(
      "${APPLE_DIR}/ref.h"
      "${APPLE_DIR}/Libbox.objc.h"
      "${APPLE_DIR}/Mobile.objc.h"
      "${APPLE_DIR}/Universe.objc.h"
      "${APPLE_DIR}/HiddifyCore.h"
    )
    pids=()

    # Slice 1: iPhoneOS arm64 (runs in parallel with simulator slices)
    (
      mkdir -p "${STAGE_DIR}/iphoneos"
      xcrun --sdk iphoneos clang -arch arm64 -miphoneos-version-min=15.0 -O2 -fobjc-arc -fmodules \
        -I"${APPLE_DIR}" -DHIDDIFY_BUILD_MOBILE \
        -c "${APPLE_DIR}/HiddifyAppleBridge.m" -o "${STAGE_DIR}/iphoneos/HiddifyAppleBridge.o"
      xcrun libtool -static -no_warning_for_no_symbols \
        -o "${STAGE_DIR}/iphoneos/HiddifyCore_bin" \
        "${CORE_DIR}/rust/lib/ios_arm64/libhiddify_core_rs.a" \
        "${STAGE_DIR}/iphoneos/HiddifyAppleBridge.o"
      assemble_versioned_framework \
        "${STAGE_DIR}/iphoneos/HiddifyCore.framework" \
        "HiddifyCore" \
        "${STAGE_DIR}/iphoneos/HiddifyCore_bin" \
        "${APPLE_DIR}/HiddifyCore.modulemap" \
        "${HEADERS[@]}"
    ) &
    pids+=($!)

    want_sim=false
    if [[ "${TARGET_SPEC}" == *iossimulator* ]]; then
      want_sim=true
      (
        mkdir -p "${STAGE_DIR}/iphonesimulator"
        sim_pids=()
        xcrun --sdk iphonesimulator clang -arch arm64 -mios-simulator-version-min=15.0 -O2 -fobjc-arc -fmodules \
          -I"${APPLE_DIR}" -DHIDDIFY_BUILD_MOBILE \
          -c "${APPLE_DIR}/HiddifyAppleBridge.m" -o "${STAGE_DIR}/iphonesimulator/HiddifyAppleBridge_arm64.o" &
        sim_pids+=($!)

        has_x86_sim=false
        if [[ -f "${CORE_DIR}/rust/lib/ios_amd64_simulator/libhiddify_core_rs.a" ]]; then
          has_x86_sim=true
          xcrun --sdk iphonesimulator clang -arch x86_64 -mios-simulator-version-min=15.0 -O2 -fobjc-arc -fmodules \
            -I"${APPLE_DIR}" -DHIDDIFY_BUILD_MOBILE \
            -c "${APPLE_DIR}/HiddifyAppleBridge.m" -o "${STAGE_DIR}/iphonesimulator/HiddifyAppleBridge_x86_64.o" &
          sim_pids+=($!)
        fi
        for sp in "${sim_pids[@]}"; do wait "${sp}"; done

        lib_pids=()
        xcrun libtool -static -no_warning_for_no_symbols \
          -o "${STAGE_DIR}/iphonesimulator/HiddifyCore_arm64" \
          "${CORE_DIR}/rust/lib/ios_arm64_simulator/libhiddify_core_rs.a" \
          "${STAGE_DIR}/iphonesimulator/HiddifyAppleBridge_arm64.o" &
        lib_pids+=($!)

        if [[ "${has_x86_sim}" == true ]]; then
          xcrun libtool -static -no_warning_for_no_symbols \
            -o "${STAGE_DIR}/iphonesimulator/HiddifyCore_x86_64" \
            "${CORE_DIR}/rust/lib/ios_amd64_simulator/libhiddify_core_rs.a" \
            "${STAGE_DIR}/iphonesimulator/HiddifyAppleBridge_x86_64.o" &
          lib_pids+=($!)
        fi
        for lp in "${lib_pids[@]}"; do wait "${lp}"; done

        if [[ "${has_x86_sim}" == true ]]; then
          xcrun lipo -create \
            "${STAGE_DIR}/iphonesimulator/HiddifyCore_arm64" \
            "${STAGE_DIR}/iphonesimulator/HiddifyCore_x86_64" \
            -output "${STAGE_DIR}/iphonesimulator/HiddifyCore_bin"
        else
          cp -f "${STAGE_DIR}/iphonesimulator/HiddifyCore_arm64" "${STAGE_DIR}/iphonesimulator/HiddifyCore_bin"
        fi

        assemble_versioned_framework \
          "${STAGE_DIR}/iphonesimulator/HiddifyCore.framework" \
          "HiddifyCore" \
          "${STAGE_DIR}/iphonesimulator/HiddifyCore_bin" \
          "${APPLE_DIR}/HiddifyCore.modulemap" \
          "${HEADERS[@]}"
      ) &
      pids+=($!)
    fi

    for p in "${pids[@]}"; do wait "${p}"; done

    xcf_args=(-framework "${STAGE_DIR}/iphoneos/HiddifyCore.framework")
    if [[ "${want_sim}" == true ]]; then
      xcf_args+=(-framework "${STAGE_DIR}/iphonesimulator/HiddifyCore.framework")
    fi
    find "${STAGE_DIR}" -name '._*' -delete 2>/dev/null || true
    xcodebuild -create-xcframework "${xcf_args[@]}" -output "${OUT_XCF}"
    find "${OUT_XCF}" -name '._*' -delete 2>/dev/null || true
    ;;

  macos-tunnel)
    HEADERS=(
      "${APPLE_DIR}/ref.h"
      "${APPLE_DIR}/Libbox.objc.h"
      "${APPLE_DIR}/Tunnel.objc.h"
      "${APPLE_DIR}/Universe.objc.h"
      "${APPLE_DIR}/HiddifyTunnelCore.h"
    )
    case "${TARGET_SPEC}" in
      macos/arm64) tunnel_archs=(arm64) ;;
      macos/amd64) tunnel_archs=(x86_64) ;;
      *)           tunnel_archs=(arm64 x86_64) ;;
    esac

    mkdir -p "${STAGE_DIR}/macos"
    pids=()
    slices=()
    for arch in "${tunnel_archs[@]}"; do
      if [[ "${arch}" == "arm64" ]]; then rust_sub="darwin_arm64"; else rust_sub="darwin_amd64"; fi
      slices+=("${STAGE_DIR}/macos/HiddifyTunnelCore_${arch}")
      (
        xcrun --sdk macosx clang -arch "${arch}" -mmacosx-version-min=12.0 -O2 -fobjc-arc -fmodules \
          -I"${APPLE_DIR}" -DHIDDIFY_BUILD_TUNNEL \
          -c "${APPLE_DIR}/HiddifyAppleBridge.m" -o "${STAGE_DIR}/macos/HiddifyAppleBridge_${arch}.o"
        xcrun libtool -static -no_warning_for_no_symbols \
          -o "${STAGE_DIR}/macos/HiddifyTunnelCore_${arch}" \
          "${CORE_DIR}/rust/lib/${rust_sub}/libhiddify_core_rs.a" \
          "${STAGE_DIR}/macos/HiddifyAppleBridge_${arch}.o"
      ) &
      pids+=($!)
    done
    for p in "${pids[@]}"; do wait "${p}"; done

    if [[ "${#slices[@]}" -eq 1 ]]; then
      cp -f "${slices[0]}" "${STAGE_DIR}/macos/HiddifyTunnelCore_bin"
    else
      xcrun lipo -create "${slices[@]}" -output "${STAGE_DIR}/macos/HiddifyTunnelCore_bin"
    fi

    assemble_versioned_framework \
      "${STAGE_DIR}/macos/HiddifyTunnelCore.framework" \
      "HiddifyTunnelCore" \
      "${STAGE_DIR}/macos/HiddifyTunnelCore_bin" \
      "${APPLE_DIR}/HiddifyTunnelCore.modulemap" \
      "${HEADERS[@]}"

    find "${STAGE_DIR}" -name '._*' -delete 2>/dev/null || true
    xcodebuild -create-xcframework \
      -framework "${STAGE_DIR}/macos/HiddifyTunnelCore.framework" \
      -output "${OUT_XCF}"
    find "${OUT_XCF}" -name '._*' -delete 2>/dev/null || true
    ;;

  *)
    echo "Unsupported mode: ${MODE}" >&2
    exit 1
    ;;
esac
