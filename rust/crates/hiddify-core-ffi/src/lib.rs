//! Unified C-ABI & JNI FFI crate (`libhiddify_core_rs.a` / `hiddify-core.dylib` / `libhiddify-core.so` / `hiddify-core.dll`)
//! exporting:
//! - Desktop C-ABI (`desktop.h`: `setup`, `start`, `parseCli`, `GetServerPublicKey`, `AddGrpcClientPublicKey`, `freeString`)
//! - Apple Objective-C framework C-ABI (`hiddify_apple_*` for `HiddifyCore.xcframework` & `HiddifyTunnelCore.xcframework`)
//! - Android JNI C-ABI (`Java_com_hiddify_core_mobile_NativeBridge_*` for `hiddify-core.aar`)

pub mod android_ffi;
pub mod apple_ffi;
pub mod desktop_ffi;
