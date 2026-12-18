export COPYFILE_DISABLE := 1

PRODUCT_NAME=hiddify-core
BASENAME=$(PRODUCT_NAME)
BINDIR=bin
LIBNAME=$(PRODUCT_NAME)
CLINAME=HiddifyCli
WIN_CLINAME=HiddifyCore

# Auto-detect logical CPU count for full multi-process / multi-threaded compilation.
JOBS ?= $(shell sysctl -n hw.logicalcpu 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || nproc 2>/dev/null || echo 8)

BRANCH=$(shell git branch --show-current)
VERSION=$(shell git describe --tags 2>/dev/null || echo "unknown version")
HIDDIFY_VERSION ?= $(patsubst v%,%,$(VERSION))
ifeq ($(OS),Windows_NT)
$(error Not available for native cmd.exe on Windows; use bash in WSL or MSYS2)
endif

# Preserved feature tag variables for CI compatibility (`make -s print-<VAR>`).
CORE_TAGS=with_gvisor,with_quic,with_wireguard,with_utls,with_clash_api,with_grpc,with_awg,tfogo_checklinkname0,with_conntrack
PROTOCOL_TAGS=with_embedded_tor,with_openvpn,with_openconnect,with_masque,with_kcp,with_sudoku,with_bond,with_call,with_xdrive
SERVICE_TAGS=with_v2ray_api
NAIVE ?= 1
ifeq ($(NAIVE),0)
NAIVE_TAGS=
else
NAIVE_TAGS=with_naive_outbound
endif
empty :=
space := $(empty) $(empty)
comma := ,
tags = $(subst $(space),$(comma),$(strip $(1)))
COMMON_TAGS=$(call tags,$(CORE_TAGS) $(PROTOCOL_TAGS) $(SERVICE_TAGS))
TAGS=$(call tags,$(COMMON_TAGS) $(NAIVE_TAGS))
CLI_ADD_TAGS=with_dhcp
CLI_TAGS=$(call tags,$(COMMON_TAGS) $(CLI_ADD_TAGS) $(NAIVE_TAGS))
WRT_TAGS=$(call tags,$(COMMON_TAGS) with_dhcp with_low_memory)
IOS_ADD_TAGS=with_dhcp,with_low_memory
MACOS_ADD_TAGS=with_dhcp
WINDOWS_ADD_TAGS=with_purego
TUNNEL_TAGS=$(call tags,$(TAGS) $(MACOS_ADD_TAGS))

# Optional build-time secrets (GitHub Actions): HIDDIFY_SECRET_KEY and PSIPHON_CONFIG.
ifneq ($(strip $(HIDDIFY_SECRET_KEY)),)
ifneq ($(strip $(PSIPHON_CONFIG)),)
PSIPHON_CONFIG_ENCRYPTED:=$(shell PATH="$$HOME/.cargo/bin:$$PATH" CARGO_BUILD_JOBS=$(JOBS) cargo run --quiet --release --manifest-path ./cmd/internal/encryptconfig/Cargo.toml)
ifeq ($(PSIPHON_CONFIG_ENCRYPTED),)
$(error failed to encrypt PSIPHON_CONFIG)
endif
endif
endif

# Optional age public key for diagnostics encryption (age1…).
ifneq ($(strip $(DIAGNOSTICS_PUBLIC_KEY)),)
ifeq ($(filter age1%,$(strip $(DIAGNOSTICS_PUBLIC_KEY))),)
$(error DIAGNOSTICS_PUBLIC_KEY is not an age public key (age1…))
endif
endif

# Deterministic per-content UUID (unless overridden) so Cargo incremental cache is preserved across targets
# within a build while updating automatically whenever any source file in hiddify-core / hiddify-sing-box changes.
HIDDIFY_COMMIT ?= $(shell git rev-parse --short=7 HEAD 2>/dev/null || echo unknown)
ifeq ($(strip $(HIDDIFY_BUILD_ID)),)
HIDDIFY_BUILD_ID := $(shell (git rev-parse HEAD 2>/dev/null; git diff HEAD -- rust/crates rust/Cargo.toml rust/Cargo.lock apple 2>/dev/null; git -C hiddify-sing-box rev-parse HEAD 2>/dev/null; git -C hiddify-sing-box diff HEAD 2>/dev/null; git -C hiddify-sing-box/replace/sing-tun diff HEAD 2>/dev/null; find rust/crates apple -type f 2>/dev/null | LC_ALL=C sort | xargs shasum -a 256 2>/dev/null) | shasum -a 256 | awk '{h=$$1; printf "%s-%s-4%s-8%s-%s", substr(h,1,8), substr(h,9,4), substr(h,14,3), substr(h,18,3), substr(h,21,12)}')
endif

WIN_FILE_VERSION=$(shell printf '%s\n' "$(VERSION)" | sed -E 's/^v//; s/-([0-9]+)-g[0-9a-f]+.*$$/.\1/; s/[^0-9.].*$$//; s/\.+$$//' | awk -F. '{ printf "%d.%d.%d.%d", $$1, $$2, $$3, $$4 }')

RUST_BUILD_ENV = PATH="$$HOME/.cargo/bin:$$PATH" \
	COPYFILE_DISABLE=1 \
	CARGO_BUILD_JOBS="$(strip $(JOBS))" \
	CMAKE_BUILD_PARALLEL_LEVEL="$(strip $(JOBS))" \
	NUM_JOBS="$(strip $(JOBS))" \
	HIDDIFY_BUILD_ID="$(strip $(HIDDIFY_BUILD_ID))" \
	HIDDIFY_COMMIT="$(strip $(HIDDIFY_COMMIT))" \
	HIDDIFY_VERSION="$(strip $(HIDDIFY_VERSION))" \
	HIDDIFY_SECRET_KEY="$(strip $(HIDDIFY_SECRET_KEY))" \
	PSIPHON_CONFIG_ENCRYPTED="$(strip $(PSIPHON_CONFIG_ENCRYPTED))" \
	DIAGNOSTICS_PUBLIC_KEY="$(strip $(DIAGNOSTICS_PUBLIC_KEY))"

UNAME_S := $(shell uname -s 2>/dev/null)
ifneq ($(filter MINGW% MSYS% CYGWIN%,$(UNAME_S)),)
EXE_EXT := .exe
else
EXE_EXT :=
endif
RUST_TARGET_DIR := $(if $(CARGO_TARGET_DIR),$(CARGO_TARGET_DIR),./rust/target)
LAUNCHER_TARGET_DIR := $(if $(CARGO_TARGET_DIR),$(CARGO_TARGET_DIR),./cmd/launcher/target)
STRIP_UNWIND_BIN = $(RUST_TARGET_DIR)/strip-macho-unwind$(EXE_EXT)

IOS_TARGET ?= ios
MACOS_TUNNEL_TARGET ?= macos

ifeq ($(MACOS_TUNNEL_TARGET),macos/arm64)
MACOS_TUNNEL_RUST_DEPS = rust-lib-darwin-arm64
else ifeq ($(MACOS_TUNNEL_TARGET),macos/amd64)
MACOS_TUNNEL_RUST_DEPS = rust-lib-darwin-amd64
else
MACOS_TUNNEL_RUST_DEPS = rust-lib-darwin-universal
endif

ifeq ($(findstring iossimulator,$(IOS_TARGET)),)
IOS_RUST_DEPS = rust-lib-ios-device
else
IOS_RUST_DEPS = rust-lib-ios
endif

.PHONY: lib_install headers protos webui prepare clean release
lib_install:
	@true

prepare:
	@true

headers:
	mkdir -p $(BINDIR)
	cp -f ./apple/desktop.h $(BINDIR)/desktop.h

protos:
	protoc --doc_out=./docs --doc_opt=markdown,hiddifyrpc.md $(shell find v2 -name "*.proto")

webui:
	curl -L -o webui.zip https://github.com/hiddify/Yacd-meta/archive/gh-pages.zip && \
	unzip -d ./ -q webui.zip && \
	rm -f webui.zip && \
	rm -rf bin/webui && \
	mv Yacd-meta-gh-pages bin/webui

# ==============================================================================
# Apple XCFramework & Desktop Builders (Pure Rust + Parallel Multi-Core)
# ==============================================================================
.PHONY: android ios ios-full macos-tunnel macos macos-lite macos-amd64 macos-arm64

android:
	chmod +x ./android/build_aar.sh && \
	env $(RUST_BUILD_ENV) JOBS="$(strip $(JOBS))" ./android/build_aar.sh "$(BINDIR)/$(LIBNAME).aar"

ios: $(IOS_RUST_DEPS)
	chmod +x ./apple/build_xcframework.sh && \
	./apple/build_xcframework.sh ios "$(IOS_TARGET)" "$(BINDIR)/HiddifyCore.xcframework"

ios-full:
	$(MAKE) ios IOS_TARGET=ios,iossimulator IOS_SIM_X86_64=1 && \
	(cp -f HiddifyCore.podspec $(BINDIR)/HiddifyCore.xcframework/ 2>/dev/null || true)

macos-amd64: rust-lib-darwin-amd64
	mkdir -p $(BINDIR) && \
	cp -f $(RUST_TARGET_DIR)/x86_64-apple-darwin/release/libhiddify_core_rs.dylib $(BINDIR)/$(LIBNAME)-amd64.dylib && \
	chmod 0755 $(BINDIR)/$(LIBNAME)-amd64.dylib && \
	install_name_tool -id "@rpath/$(LIBNAME).dylib" $(BINDIR)/$(LIBNAME)-amd64.dylib && \
	cp -f ./apple/desktop.h $(BINDIR)/$(LIBNAME)-amd64.h && \
	cp -f ./apple/desktop.h $(BINDIR)/desktop.h

macos-arm64: rust-lib-darwin-arm64
	mkdir -p $(BINDIR) && \
	cp -f $(RUST_TARGET_DIR)/aarch64-apple-darwin/release/libhiddify_core_rs.dylib $(BINDIR)/$(LIBNAME)-arm64.dylib && \
	chmod 0755 $(BINDIR)/$(LIBNAME)-arm64.dylib && \
	install_name_tool -id "@rpath/$(LIBNAME).dylib" $(BINDIR)/$(LIBNAME)-arm64.dylib && \
	cp -f ./apple/desktop.h $(BINDIR)/$(LIBNAME)-arm64.h && \
	cp -f ./apple/desktop.h $(BINDIR)/desktop.h

macos-tunnel: $(MACOS_TUNNEL_RUST_DEPS)
	chmod +x ./apple/build_xcframework.sh && \
	./apple/build_xcframework.sh macos-tunnel "$(MACOS_TUNNEL_TARGET)" "$(BINDIR)/HiddifyTunnelCore.xcframework"

macos: rust-lib-darwin-universal
	mkdir -p $(BINDIR) && \
	cp -f $(RUST_TARGET_DIR)/x86_64-apple-darwin/release/libhiddify_core_rs.dylib $(BINDIR)/$(LIBNAME)-amd64.dylib && \
	cp -f $(RUST_TARGET_DIR)/aarch64-apple-darwin/release/libhiddify_core_rs.dylib $(BINDIR)/$(LIBNAME)-arm64.dylib && \
	lipo -create $(BINDIR)/$(LIBNAME)-amd64.dylib $(BINDIR)/$(LIBNAME)-arm64.dylib -output $(BINDIR)/$(LIBNAME).dylib && \
	chmod 0755 $(BINDIR)/$(LIBNAME).dylib && \
	install_name_tool -id "@rpath/$(LIBNAME).dylib" $(BINDIR)/$(LIBNAME).dylib && \
	cp -f $(BINDIR)/$(LIBNAME).dylib ./$(LIBNAME).dylib && \
	cp -f ./apple/desktop.h $(BINDIR)/desktop.h && \
	chmod +x ./apple/build_xcframework.sh && \
	./apple/build_xcframework.sh macos-tunnel "macos" "$(BINDIR)/HiddifyTunnelCore.xcframework" && \
	test -d $(BINDIR)/HiddifyTunnelCore.xcframework

macos-lite:
	mkdir -p $(BINDIR) && \
	arch=$$(uname -m); \
	if [ "$$arch" = "arm64" ]; then \
		$(MAKE) macos-arm64 && \
		cp -f $(BINDIR)/$(LIBNAME)-arm64.dylib $(BINDIR)/$(LIBNAME).dylib; \
	elif [ "$$arch" = "x86_64" ]; then \
		$(MAKE) macos-amd64 && \
		cp -f $(BINDIR)/$(LIBNAME)-amd64.dylib $(BINDIR)/$(LIBNAME).dylib; \
	else \
		echo "unsupported macOS arch: $$arch" >&2; exit 1; \
	fi && \
	cp -f ./apple/desktop.h $(BINDIR)/desktop.h && \
	cp -f $(BINDIR)/$(LIBNAME).dylib ./$(LIBNAME).dylib

# ==============================================================================
# Windows & Linux Desktop Builders (Pure Rust + Multi-Core)
# ==============================================================================
.PHONY: windows-amd64 build-linux

windows-amd64: rust-lib-windows-amd64
	set -euo pipefail && \
	rm -rf $(BINDIR)/* && \
	mkdir -p $(BINDIR) && \
	if [ -f $(RUST_TARGET_DIR)/x86_64-pc-windows-gnu/release/hiddify_core_rs.dll ]; then \
		cp -f $(RUST_TARGET_DIR)/x86_64-pc-windows-gnu/release/hiddify_core_rs.dll $(BINDIR)/$(LIBNAME).dll; \
	else \
		cp -f $(RUST_TARGET_DIR)/x86_64-pc-windows-gnu/release/libhiddify_core_rs.dll $(BINDIR)/$(LIBNAME).dll; \
	fi && \
	if [ -f ./hiddify-sing-box/replace/sing-tun/crates/sing-tun-device/assets/wintun/amd64/wintun.dll ]; then \
		cp -f ./hiddify-sing-box/replace/sing-tun/crates/sing-tun-device/assets/wintun/amd64/wintun.dll $(BINDIR)/wintun.dll; \
	fi && \
	cp -f ./apple/desktop.h $(BINDIR)/desktop.h && \
	export PATH="$$HOME/.cargo/bin:$$PATH" && \
	(command -v rustup >/dev/null 2>&1 && rustup target add x86_64-pc-windows-gnu >/dev/null 2>&1 || true) && \
	env $(RUST_BUILD_ENV) \
		HIDDIFY_WINRES_SYSO="$$( [ -f ./cmd/launcher/admin_windows_amd64.syso ] && printf '%s' "$$(pwd)/cmd/launcher/admin_windows_amd64.syso" )" \
		cargo build -j $(JOBS) --manifest-path ./rust/Cargo.toml --release -p hiddify-core-ffi --bin hiddify-admin --target x86_64-pc-windows-gnu && \
	cp -f $(RUST_TARGET_DIR)/x86_64-pc-windows-gnu/release/hiddify-admin.exe $(BINDIR)/HiddifyAdmin.exe && \
	HIDDIFY_CORE_LIB_DIR="$$(cd $(BINDIR) && pwd)" \
	HIDDIFY_WINRES_SYSO="$$( [ -f ./cmd/launcher/cli_windows_amd64.syso ] && printf '%s' "$$(pwd)/cmd/launcher/cli_windows_amd64.syso" )" \
		cargo build -j $(JOBS) --manifest-path ./cmd/launcher/Cargo.toml --release --target x86_64-pc-windows-gnu && \
	cp -f $(LAUNCHER_TARGET_DIR)/x86_64-pc-windows-gnu/release/hiddify-launcher.exe $(BINDIR)/$(WIN_CLINAME).exe && \
	HIDDIFY_CORE_LIB_DIR="$$(cd $(BINDIR) && pwd)" \
	HIDDIFY_WINRES_SYSO="$$( [ -f ./cmd/launcher/core_windows_amd64.syso ] && printf '%s' "$$(pwd)/cmd/launcher/core_windows_amd64.syso" )" \
		cargo build -j $(JOBS) --manifest-path ./cmd/launcher/Cargo.toml --release --features gui --target x86_64-pc-windows-gnu && \
	cp -f $(LAUNCHER_TARGET_DIR)/x86_64-pc-windows-gnu/release/hiddify-launcher.exe $(BINDIR)/HiddifyCoreEngine.exe

linux-%:
	$(MAKE) ARCH=$* build-linux

build-linux:
	set -euo pipefail && \
	mkdir -p $(BINDIR)/lib && \
	case "$(ARCH)-$${VARIANT:-glibc}" in \
		amd64-musl) RUST_TARGET=x86_64-unknown-linux-musl; RUST_LIB_SUB=linux_amd64_musl; RUST_ENV_TRIPLE=X86_64_UNKNOWN_LINUX_MUSL ;; \
		arm64-musl) RUST_TARGET=aarch64-unknown-linux-musl; RUST_LIB_SUB=linux_arm64_musl; RUST_ENV_TRIPLE=AARCH64_UNKNOWN_LINUX_MUSL ;; \
		arm64-*)    RUST_TARGET=aarch64-unknown-linux-gnu;  RUST_LIB_SUB=linux_arm64;      RUST_ENV_TRIPLE=AARCH64_UNKNOWN_LINUX_GNU ;; \
		*)          RUST_TARGET=x86_64-unknown-linux-gnu;   RUST_LIB_SUB=linux_amd64;      RUST_ENV_TRIPLE=X86_64_UNKNOWN_LINUX_GNU ;; \
	esac && \
	export PATH="$$HOME/.cargo/bin:$$PATH" && \
	(command -v rustup >/dev/null 2>&1 && rustup target add "$$RUST_TARGET" >/dev/null 2>&1 || true) && \
	env $(RUST_BUILD_ENV) \
		RUSTFLAGS="$${RUSTFLAGS:-} -C link-arg=-Wl,-soname,$(LIBNAME).so" \
		cargo build -j $(JOBS) --manifest-path ./rust/Cargo.toml --release -p hiddify-core-ffi --lib --target "$$RUST_TARGET" && \
	mkdir -p ./rust/lib/"$$RUST_LIB_SUB" && \
	cp -f $(RUST_TARGET_DIR)/"$$RUST_TARGET"/release/libhiddify_core_rs.a ./rust/lib/"$$RUST_LIB_SUB"/libhiddify_core_rs.a && \
	cp -f $(RUST_TARGET_DIR)/"$$RUST_TARGET"/release/libhiddify_core_rs.so $(BINDIR)/lib/$(LIBNAME).so && \
	cp -f ./apple/desktop.h $(BINDIR)/desktop.h && \
	printf '#!/bin/sh\nexec %s %s "$$@"\n' "$${CC:-cc}" "$${CGO_LDFLAGS:-}" > $(BINDIR)/.cc-linker.sh && \
	chmod +x $(BINDIR)/.cc-linker.sh && \
	env "CARGO_TARGET_$${RUST_ENV_TRIPLE}_LINKER=$$(cd $(BINDIR) && pwd)/.cc-linker.sh" \
		HIDDIFY_CORE_LIB_DIR="$$(cd $(BINDIR)/lib && pwd)" \
		cargo build -j $(JOBS) --manifest-path ./cmd/launcher/Cargo.toml --release --target "$$RUST_TARGET" && \
	rm -f $(BINDIR)/.cc-linker.sh && \
	cp -f $(LAUNCHER_TARGET_DIR)/"$$RUST_TARGET"/release/hiddify-launcher $(BINDIR)/$(CLINAME) && \
	chmod +x $(BINDIR)/$(CLINAME)

# ==============================================================================
# Underlying Parallel Rust Compilation Rules
# ==============================================================================
.PHONY: strip-unwind-tool rust-libs-multi rust-lib-host rust-lib-darwin-amd64 rust-lib-darwin-arm64 rust-lib-darwin-universal rust-lib-ios-device rust-lib-ios rust-lib-ios-full rust-lib-android rust-lib-windows-amd64 cli

$(STRIP_UNWIND_BIN): ./apple/strip_macho_unwind.rs
	@mkdir -p $(RUST_TARGET_DIR) && \
	PATH="$$HOME/.cargo/bin:$$PATH" rustc --edition=2021 -O -C codegen-units=1 ./apple/strip_macho_unwind.rs -o $(STRIP_UNWIND_BIN)

strip-unwind-tool: $(STRIP_UNWIND_BIN)

# Unified multi-target Cargo DAG builder: compiles multiple target triples in ONE `cargo build -j $(JOBS)`
# pass so host build scripts & proc-macros compile once and all CPU cores stay 100% saturated.
# Usage: make rust-libs-multi RUST_TARGETS="aarch64-apple-darwin aarch64-apple-ios"
rust-libs-multi: $(STRIP_UNWIND_BIN)
	@set -euo pipefail; \
	export PATH="$$HOME/.cargo/bin:$$PATH"; \
	targets="$(strip $(RUST_TARGETS))"; \
	if [ -z "$$targets" ]; then echo "RUST_TARGETS is empty" >&2; exit 1; fi; \
	target_flags=""; \
	for t in $$targets; do \
		command -v rustup >/dev/null 2>&1 && rustup target add "$$t" >/dev/null 2>&1 || true; \
		target_flags="$$target_flags --target $$t"; \
	done; \
	echo "==> Parallel Cargo build (-j $(JOBS)) for targets: $$targets"; \
	env $(RUST_BUILD_ENV) \
		MACOSX_DEPLOYMENT_TARGET=11.0 \
		IPHONEOS_DEPLOYMENT_TARGET=15.0 \
		TVOS_DEPLOYMENT_TARGET=15.0 \
		cargo build -j $(JOBS) --manifest-path ./rust/Cargo.toml --release -p hiddify-core-ffi --lib $$target_flags; \
	apple_archives=""; \
	for t in $$targets; do \
		case "$$t" in \
			aarch64-apple-darwin)   sub=darwin_arm64; apple=1 ;; \
			x86_64-apple-darwin)    sub=darwin_amd64; apple=1 ;; \
			aarch64-apple-ios)      sub=ios_arm64; apple=1 ;; \
			aarch64-apple-ios-sim)  sub=ios_arm64_simulator; apple=1 ;; \
			x86_64-apple-ios)       sub=ios_amd64_simulator; apple=1 ;; \
			aarch64-apple-tvos)     sub=tvos_arm64; apple=1 ;; \
			aarch64-apple-tvos-sim) sub=tvos_arm64_simulator; apple=1 ;; \
			x86_64-apple-tvos)      sub=tvos_amd64_simulator; apple=1 ;; \
			aarch64-linux-android)  sub=android_arm64; apple=0 ;; \
			armv7-linux-androideabi) sub=android_arm; apple=0 ;; \
			x86_64-linux-android)   sub=android_amd64; apple=0 ;; \
			i686-linux-android)     sub=android_386; apple=0 ;; \
			x86_64-pc-windows-gnu)  sub=windows_amd64; apple=0 ;; \
			*)                      sub="$$t"; apple=0 ;; \
		esac; \
		mkdir -p "./rust/lib/$$sub"; \
		cp -f "$(RUST_TARGET_DIR)/$$t/release/libhiddify_core_rs.a" "./rust/lib/$$sub/libhiddify_core_rs.a" & \
		if [ "$$apple" = "1" ]; then \
			apple_archives="$$apple_archives ./rust/lib/$$sub/libhiddify_core_rs.a"; \
		fi; \
	done; \
	wait; \
	if [ -n "$$apple_archives" ]; then \
		$(STRIP_UNWIND_BIN) $$apple_archives; \
		for a in $$apple_archives; do ranlib "$$a" & done; \
		wait; \
	fi

rust-lib-host:
	@env $(RUST_BUILD_ENV) cargo build -j $(JOBS) --manifest-path ./rust/Cargo.toml --release -p hiddify-core-ffi --lib

rust-lib-darwin-amd64:
	$(MAKE) rust-libs-multi RUST_TARGETS="x86_64-apple-darwin"

rust-lib-darwin-arm64:
	$(MAKE) rust-libs-multi RUST_TARGETS="aarch64-apple-darwin"

rust-lib-darwin-universal:
	$(MAKE) rust-libs-multi RUST_TARGETS="aarch64-apple-darwin x86_64-apple-darwin"

rust-lib-ios-device:
	$(MAKE) rust-libs-multi RUST_TARGETS="aarch64-apple-ios"

rust-lib-ios:
	@export PATH="$$HOME/.cargo/bin:$$PATH"; \
	targets="aarch64-apple-ios aarch64-apple-ios-sim"; \
	if [ "$${IOS_SIM_X86_64:-0}" = "1" ] || (command -v rustup >/dev/null 2>&1 && rustup target list --installed 2>/dev/null | grep -qx "x86_64-apple-ios"); then \
		targets="$$targets x86_64-apple-ios"; \
	else \
		rm -f ./rust/lib/ios_amd64_simulator/libhiddify_core_rs.a; \
	fi; \
	$(MAKE) rust-libs-multi RUST_TARGETS="$$targets"

rust-lib-ios-full:
	$(MAKE) rust-libs-multi RUST_TARGETS="aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios aarch64-apple-tvos aarch64-apple-tvos-sim x86_64-apple-tvos"

rust-lib-android:
	$(MAKE) rust-libs-multi RUST_TARGETS="aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android"

rust-lib-windows-amd64:
	$(MAKE) rust-libs-multi RUST_TARGETS="x86_64-pc-windows-gnu"

cli:
	mkdir -p $(BINDIR) && \
	host_triple="$$(PATH="$$HOME/.cargo/bin:$$PATH" rustc -vV | sed -n 's/^host: //p')" && \
	env $(RUST_BUILD_ENV) \
		MACOSX_DEPLOYMENT_TARGET=11.0 \
		cargo build -j $(JOBS) --manifest-path ./rust/Cargo.toml --release -p hiddify-core-ffi --bin hiddify-cli --target "$$host_triple" && \
	cp -f "$(RUST_TARGET_DIR)/$$host_triple/release/hiddify-cli" $(BINDIR)/$(CLINAME) && \
	chmod +x $(BINDIR)/$(CLINAME)

# Print a Makefile variable, e.g. `make -s print-CLI_TAGS` (used by CI).
print-%:
	@echo '$($*)'

WRT_ARCH ?= x86_64
WRT_BINARY ?= $(BINDIR)/$(CLINAME)
WRT_VERSION ?= $(shell git describe --tags --match 'v[0-9]*' --abbrev=0 2>/dev/null || echo 0.0.0)
.PHONY: openwrt-packages
openwrt-packages:
	release/openwrt/build-ipk.sh $(WRT_ARCH) $(WRT_VERSION) $(WRT_BINARY) $(BINDIR)/openwrt/$(WRT_ARCH)/hiddify-core_$(patsubst v%,%,$(WRT_VERSION))_$(WRT_ARCH).ipk && \
	(command -v apk >/dev/null && release/openwrt/build-apk.sh $(WRT_ARCH) $(WRT_VERSION) $(WRT_BINARY) $(BINDIR)/openwrt/$(WRT_ARCH) || echo "apk-tools 3 not found: .apk skipped") && \
	release/openwrt/make-feed.sh $(BINDIR)/openwrt/$(WRT_ARCH)

clean:
	rm -rf $(BINDIR)/* build

release:
	@bash -c '.github/change_version.sh'
