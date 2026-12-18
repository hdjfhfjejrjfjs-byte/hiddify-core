//! Pure-Rust JNI bridge backing `hiddify-core.aar` (`com.hiddify.core.mobile.*` & `com.hiddify.core.libbox.*`).
//!
//! Uses a minimal C-ABI `JNIEnv` / `JavaVM` vtable directly so Android builds stay 100% offline-ready
//! with zero extra Cargo dependencies.

#![allow(non_snake_case, non_camel_case_types)]

use std::ffi::{CStr, CString, c_char, c_longlong, c_uchar, c_void};
use std::fs::OpenOptions;
use std::io;
use std::os::fd::IntoRawFd;
use std::panic::{self, AssertUnwindSafe};
use std::ptr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};

use hiddify_core_runtime::proto::hcore::{SetupMode, SetupRequest, StartRequest};
use hiddify_core_runtime::global_core;
use libbox::{
    ConnectionOwner, InterfaceUpdateListener, NetworkInterface, Notification, PlatformInterface,
    WIFIState,
};
use parking_lot::Mutex;
use serde::Deserialize;
use sing_box_option::protocol::TunInboundOptions;

use crate::apple_ffi::{NEXT_LISTENER_ID, listener_registry, serialize_tun_options};

pub type jboolean = c_uchar;
pub type jbyte = i8;
pub type jint = i32;
pub type jlong = c_longlong;
pub type jsize = jint;
pub type jobject = *mut c_void;
pub type jclass = jobject;
pub type jstring = jobject;
pub type jbyteArray = jobject;
pub type jthrowable = jobject;
pub type jmethodID = *mut c_void;

const JNI_FALSE: jboolean = 0;
const JNI_OK: jint = 0;
const JNI_VERSION_1_6: jint = 0x0001_0006;

#[repr(C)]
#[derive(Clone, Copy)]
pub union JValue {
    z: jboolean,
    b: jbyte,
    i: jint,
    j: jlong,
    l: jobject,
}

#[repr(C)]
pub struct JNINativeInterface {
    reserved0: *mut c_void,
    reserved1: *mut c_void,
    reserved2: *mut c_void,
    reserved3: *mut c_void,
    GetVersion: Option<unsafe extern "system" fn(*mut JNIEnv) -> jint>,
    DefineClass: *mut c_void,
    FindClass: Option<unsafe extern "system" fn(*mut JNIEnv, *const c_char) -> jclass>,
    FromReflectedMethod: *mut c_void,
    FromReflectedField: *mut c_void,
    ToReflectedMethod: *mut c_void,
    GetSuperclass: *mut c_void,
    IsAssignableFrom: *mut c_void,
    ToReflectedField: *mut c_void,
    Throw: *mut c_void,
    ThrowNew: *mut c_void,
    ExceptionOccurred: Option<unsafe extern "system" fn(*mut JNIEnv) -> jthrowable>,
    ExceptionDescribe: *mut c_void,
    ExceptionClear: Option<unsafe extern "system" fn(*mut JNIEnv)>,
    FatalError: *mut c_void,
    PushLocalFrame: *mut c_void,
    PopLocalFrame: *mut c_void,
    NewGlobalRef: Option<unsafe extern "system" fn(*mut JNIEnv, jobject) -> jobject>,
    DeleteGlobalRef: Option<unsafe extern "system" fn(*mut JNIEnv, jobject)>,
    DeleteLocalRef: Option<unsafe extern "system" fn(*mut JNIEnv, jobject)>,
    IsSameObject: *mut c_void,
    NewLocalRef: *mut c_void,
    EnsureLocalCapacity: *mut c_void,
    AllocObject: *mut c_void,
    NewObject: *mut c_void,
    NewObjectV: *mut c_void,
    NewObjectA: *mut c_void,
    GetObjectClass: *mut c_void,
    IsInstanceOf: *mut c_void,
    GetMethodID: *mut c_void,
    CallObjectMethod: *mut c_void,
    CallObjectMethodV: *mut c_void,
    CallObjectMethodA: *mut c_void,
    CallBooleanMethod: *mut c_void,
    CallBooleanMethodV: *mut c_void,
    CallBooleanMethodA: *mut c_void,
    CallByteMethod: *mut c_void,
    CallByteMethodV: *mut c_void,
    CallByteMethodA: *mut c_void,
    CallCharMethod: *mut c_void,
    CallCharMethodV: *mut c_void,
    CallCharMethodA: *mut c_void,
    CallShortMethod: *mut c_void,
    CallShortMethodV: *mut c_void,
    CallShortMethodA: *mut c_void,
    CallIntMethod: *mut c_void,
    CallIntMethodV: *mut c_void,
    CallIntMethodA: *mut c_void,
    CallLongMethod: *mut c_void,
    CallLongMethodV: *mut c_void,
    CallLongMethodA: *mut c_void,
    CallFloatMethod: *mut c_void,
    CallFloatMethodV: *mut c_void,
    CallFloatMethodA: *mut c_void,
    CallDoubleMethod: *mut c_void,
    CallDoubleMethodV: *mut c_void,
    CallDoubleMethodA: *mut c_void,
    CallVoidMethod: *mut c_void,
    CallVoidMethodV: *mut c_void,
    CallVoidMethodA: *mut c_void,
    CallNonvirtualObjectMethod: *mut c_void,
    CallNonvirtualObjectMethodV: *mut c_void,
    CallNonvirtualObjectMethodA: *mut c_void,
    CallNonvirtualBooleanMethod: *mut c_void,
    CallNonvirtualBooleanMethodV: *mut c_void,
    CallNonvirtualBooleanMethodA: *mut c_void,
    CallNonvirtualByteMethod: *mut c_void,
    CallNonvirtualByteMethodV: *mut c_void,
    CallNonvirtualByteMethodA: *mut c_void,
    CallNonvirtualCharMethod: *mut c_void,
    CallNonvirtualCharMethodV: *mut c_void,
    CallNonvirtualCharMethodA: *mut c_void,
    CallNonvirtualShortMethod: *mut c_void,
    CallNonvirtualShortMethodV: *mut c_void,
    CallNonvirtualShortMethodA: *mut c_void,
    CallNonvirtualIntMethod: *mut c_void,
    CallNonvirtualIntMethodV: *mut c_void,
    CallNonvirtualIntMethodA: *mut c_void,
    CallNonvirtualLongMethod: *mut c_void,
    CallNonvirtualLongMethodV: *mut c_void,
    CallNonvirtualLongMethodA: *mut c_void,
    CallNonvirtualFloatMethod: *mut c_void,
    CallNonvirtualFloatMethodV: *mut c_void,
    CallNonvirtualFloatMethodA: *mut c_void,
    CallNonvirtualDoubleMethod: *mut c_void,
    CallNonvirtualDoubleMethodV: *mut c_void,
    CallNonvirtualDoubleMethodA: *mut c_void,
    CallNonvirtualVoidMethod: *mut c_void,
    CallNonvirtualVoidMethodV: *mut c_void,
    CallNonvirtualVoidMethodA: *mut c_void,
    GetFieldID: *mut c_void,
    GetObjectField: *mut c_void,
    GetBooleanField: *mut c_void,
    GetByteField: *mut c_void,
    GetCharField: *mut c_void,
    GetShortField: *mut c_void,
    GetIntField: *mut c_void,
    GetLongField: *mut c_void,
    GetFloatField: *mut c_void,
    GetDoubleField: *mut c_void,
    SetObjectField: *mut c_void,
    SetBooleanField: *mut c_void,
    SetByteField: *mut c_void,
    SetCharField: *mut c_void,
    SetShortField: *mut c_void,
    SetIntField: *mut c_void,
    SetLongField: *mut c_void,
    SetFloatField: *mut c_void,
    SetDoubleField: *mut c_void,
    GetStaticMethodID: Option<
        unsafe extern "system" fn(*mut JNIEnv, jclass, *const c_char, *const c_char) -> jmethodID,
    >,
    CallStaticObjectMethod: *mut c_void,
    CallStaticObjectMethodV: *mut c_void,
    CallStaticObjectMethodA:
        Option<unsafe extern "system" fn(*mut JNIEnv, jclass, jmethodID, *const JValue) -> jobject>,
    CallStaticBooleanMethod: *mut c_void,
    CallStaticBooleanMethodV: *mut c_void,
    CallStaticBooleanMethodA: Option<
        unsafe extern "system" fn(*mut JNIEnv, jclass, jmethodID, *const JValue) -> jboolean,
    >,
    CallStaticByteMethod: *mut c_void,
    CallStaticByteMethodV: *mut c_void,
    CallStaticByteMethodA: *mut c_void,
    CallStaticCharMethod: *mut c_void,
    CallStaticCharMethodV: *mut c_void,
    CallStaticCharMethodA: *mut c_void,
    CallStaticShortMethod: *mut c_void,
    CallStaticShortMethodV: *mut c_void,
    CallStaticShortMethodA: *mut c_void,
    CallStaticIntMethod: *mut c_void,
    CallStaticIntMethodV: *mut c_void,
    CallStaticIntMethodA:
        Option<unsafe extern "system" fn(*mut JNIEnv, jclass, jmethodID, *const JValue) -> jint>,
    CallStaticLongMethod: *mut c_void,
    CallStaticLongMethodV: *mut c_void,
    CallStaticLongMethodA: *mut c_void,
    CallStaticFloatMethod: *mut c_void,
    CallStaticFloatMethodV: *mut c_void,
    CallStaticFloatMethodA: *mut c_void,
    CallStaticDoubleMethod: *mut c_void,
    CallStaticDoubleMethodV: *mut c_void,
    CallStaticDoubleMethodA: *mut c_void,
    CallStaticVoidMethod: *mut c_void,
    CallStaticVoidMethodV: *mut c_void,
    CallStaticVoidMethodA:
        Option<unsafe extern "system" fn(*mut JNIEnv, jclass, jmethodID, *const JValue)>,
    GetStaticFieldID: *mut c_void,
    GetStaticObjectField: *mut c_void,
    GetStaticBooleanField: *mut c_void,
    GetStaticByteField: *mut c_void,
    GetStaticCharField: *mut c_void,
    GetStaticShortField: *mut c_void,
    GetStaticIntField: *mut c_void,
    GetStaticLongField: *mut c_void,
    GetStaticFloatField: *mut c_void,
    GetStaticDoubleField: *mut c_void,
    SetStaticObjectField: *mut c_void,
    SetStaticBooleanField: *mut c_void,
    SetStaticByteField: *mut c_void,
    SetStaticCharField: *mut c_void,
    SetStaticShortField: *mut c_void,
    SetStaticIntField: *mut c_void,
    SetStaticLongField: *mut c_void,
    SetStaticFloatField: *mut c_void,
    SetStaticDoubleField: *mut c_void,
    NewString: *mut c_void,
    GetStringLength: *mut c_void,
    GetStringChars: *mut c_void,
    ReleaseStringChars: *mut c_void,
    NewStringUTF: Option<unsafe extern "system" fn(*mut JNIEnv, *const c_char) -> jstring>,
    GetStringUTFLength: *mut c_void,
    GetStringUTFChars:
        Option<unsafe extern "system" fn(*mut JNIEnv, jstring, *mut jboolean) -> *const c_char>,
    ReleaseStringUTFChars:
        Option<unsafe extern "system" fn(*mut JNIEnv, jstring, *const c_char)>,
    GetArrayLength: Option<unsafe extern "system" fn(*mut JNIEnv, jobject) -> jsize>,
    NewObjectArray: *mut c_void,
    GetObjectArrayElement: *mut c_void,
    SetObjectArrayElement: *mut c_void,
    NewBooleanArray: *mut c_void,
    NewByteArray: Option<unsafe extern "system" fn(*mut JNIEnv, jsize) -> jbyteArray>,
    NewCharArray: *mut c_void,
    NewShortArray: *mut c_void,
    NewIntArray: *mut c_void,
    NewLongArray: *mut c_void,
    NewFloatArray: *mut c_void,
    NewDoubleArray: *mut c_void,
    GetBooleanArrayElements: *mut c_void,
    GetByteArrayElements:
        Option<unsafe extern "system" fn(*mut JNIEnv, jbyteArray, *mut jboolean) -> *mut jbyte>,
    GetCharArrayElements: *mut c_void,
    GetShortArrayElements: *mut c_void,
    GetIntArrayElements: *mut c_void,
    GetLongArrayElements: *mut c_void,
    GetFloatArrayElements: *mut c_void,
    GetDoubleArrayElements: *mut c_void,
    ReleaseBooleanArrayElements: *mut c_void,
    ReleaseByteArrayElements:
        Option<unsafe extern "system" fn(*mut JNIEnv, jbyteArray, *mut jbyte, jint)>,
    ReleaseCharArrayElements: *mut c_void,
    ReleaseShortArrayElements: *mut c_void,
    ReleaseIntArrayElements: *mut c_void,
    ReleaseLongArrayElements: *mut c_void,
    ReleaseFloatArrayElements: *mut c_void,
    ReleaseDoubleArrayElements: *mut c_void,
    GetBooleanArrayRegion: *mut c_void,
    GetByteArrayRegion: *mut c_void,
    GetCharArrayRegion: *mut c_void,
    GetShortArrayRegion: *mut c_void,
    GetIntArrayRegion: *mut c_void,
    GetLongArrayRegion: *mut c_void,
    GetFloatArrayRegion: *mut c_void,
    GetDoubleArrayRegion: *mut c_void,
    SetBooleanArrayRegion: *mut c_void,
    SetByteArrayRegion:
        Option<unsafe extern "system" fn(*mut JNIEnv, jbyteArray, jsize, jsize, *const jbyte)>,
}

pub type JNIEnv = *const JNINativeInterface;

#[repr(C)]
pub struct JNIInvokeInterface {
    reserved0: *mut c_void,
    reserved1: *mut c_void,
    reserved2: *mut c_void,
    DestroyJavaVM: *mut c_void,
    AttachCurrentThread:
        Option<unsafe extern "system" fn(*mut JavaVM, *mut *mut JNIEnv, *mut c_void) -> jint>,
    DetachCurrentThread: Option<unsafe extern "system" fn(*mut JavaVM) -> jint>,
    GetEnv: Option<unsafe extern "system" fn(*mut JavaVM, *mut *mut c_void, jint) -> jint>,
    AttachCurrentThreadAsDaemon:
        Option<unsafe extern "system" fn(*mut JavaVM, *mut *mut JNIEnv, *mut c_void) -> jint>,
}

pub type JavaVM = *const JNIInvokeInterface;

struct CachedJvm {
    vm: *mut JavaVM,
    bridge_cls: jclass,
    m_under_ne: jmethodID,
    m_under_app_store: Option<jmethodID>,
    m_include_all: jmethodID,
    m_use_auto_ctrl: jmethodID,
    m_auto_ctrl: jmethodID,
    m_open_tun: jmethodID,
    m_clear_dns: jmethodID,
    m_start_if_mon: jmethodID,
    m_close_if_mon: jmethodID,
    m_get_ifs: jmethodID,
    m_find_owner: jmethodID,
    m_read_wifi: jmethodID,
    m_send_notif: jmethodID,
    m_on_stopped: jmethodID,
}

unsafe impl Send for CachedJvm {}
unsafe impl Sync for CachedJvm {}

static JVM_CACHE: OnceLock<CachedJvm> = OnceLock::new();

unsafe fn jstr_to_string(env: *mut JNIEnv, s: jstring) -> String {
    if env.is_null() || s.is_null() {
        return String::new();
    }
    let fns = &**env;
    let Some(get_utf) = fns.GetStringUTFChars else {
        return String::new();
    };
    let ptr = get_utf(env, s, ptr::null_mut());
    if ptr.is_null() {
        return String::new();
    }
    let out = CStr::from_ptr(ptr).to_string_lossy().into_owned();
    if let Some(rel) = fns.ReleaseStringUTFChars {
        rel(env, s, ptr);
    }
    out
}

unsafe fn str_to_jstring(env: *mut JNIEnv, s: &str) -> jstring {
    if env.is_null() {
        return ptr::null_mut();
    }
    let fns = &**env;
    let Some(new_utf) = fns.NewStringUTF else {
        return ptr::null_mut();
    };
    let clean: String = s.chars().filter(|&c| c != '\0').collect();
    let Ok(cs) = CString::new(clean) else {
        return ptr::null_mut();
    };
    new_utf(env, cs.as_ptr())
}

unsafe fn opt_err_to_jstring(env: *mut JNIEnv, res: Result<(), String>) -> jstring {
    match res {
        Ok(()) => ptr::null_mut(),
        Err(msg) => str_to_jstring(env, &msg),
    }
}

unsafe fn clear_exception_if_any(env: *mut JNIEnv) -> bool {
    let fns = &**env;
    let Some(exc) = fns.ExceptionOccurred else {
        return false;
    };
    let thr = exc(env);
    if thr.is_null() {
        return false;
    }
    if let Some(clr) = fns.ExceptionClear {
        clr(env);
    }
    if let Some(del) = fns.DeleteLocalRef {
        del(env, thr);
    }
    true
}

struct AttachedEnv {
    vm: *mut JavaVM,
    env: *mut JNIEnv,
}

impl Drop for AttachedEnv {
    fn drop(&mut self) {
        unsafe {
            if !self.vm.is_null() {
                if let Some(detach) = (**self.vm).DetachCurrentThread {
                    let _ = detach(self.vm);
                }
            }
        }
    }
}

unsafe fn with_jni_env<R>(f: impl FnOnce(*mut JNIEnv, &CachedJvm) -> R) -> Option<R> {
    let jvm = JVM_CACHE.get()?;
    let vm_fns = &**jvm.vm;
    let mut raw_env: *mut c_void = ptr::null_mut();
    if let Some(get_env) = vm_fns.GetEnv {
        if get_env(jvm.vm, &mut raw_env, JNI_VERSION_1_6) == JNI_OK && !raw_env.is_null() {
            let env = raw_env as *mut JNIEnv;
            return Some(f(env, jvm));
        }
    }
    let mut env: *mut JNIEnv = ptr::null_mut();
    let attach = vm_fns.AttachCurrentThreadAsDaemon.or(vm_fns.AttachCurrentThread)?;
    if attach(jvm.vm, &mut env, ptr::null_mut()) != JNI_OK || env.is_null() {
        return None;
    }
    let attached = AttachedEnv { vm: jvm.vm, env };
    Some(f(attached.env, jvm))
}

unsafe fn find_static_method(
    env: *mut JNIEnv,
    cls: jclass,
    name: &'static [u8],
    sig: &'static [u8],
) -> Option<jmethodID> {
    let get_m = (**env).GetStaticMethodID?;
    let id = get_m(env, cls, name.as_ptr() as *const c_char, sig.as_ptr() as *const c_char);
    let had_exc = clear_exception_if_any(env);
    if id.is_null() || had_exc {
        None
    } else {
        Some(id)
    }
}

#[no_mangle]
pub unsafe extern "system" fn JNI_OnLoad(vm: *mut JavaVM, _reserved: *mut c_void) -> jint {
    if vm.is_null() {
        return JNI_VERSION_1_6;
    }
    let mut raw_env: *mut c_void = ptr::null_mut();
    if let Some(get_env) = (**vm).GetEnv {
        if get_env(vm, &mut raw_env, JNI_VERSION_1_6) == JNI_OK && !raw_env.is_null() {
            let env = raw_env as *mut JNIEnv;
            let _ = init_jvm_cache(vm, env);
        }
    }
    JNI_VERSION_1_6
}

unsafe fn init_jvm_cache(vm: *mut JavaVM, env: *mut JNIEnv) -> bool {
    if JVM_CACHE.get().is_some() {
        return true;
    }
    let Some(find_cls) = (**env).FindClass else {
        return false;
    };
    let Some(new_global) = (**env).NewGlobalRef else {
        return false;
    };
    let local_cls = find_cls(
        env,
        b"com/hiddify/core/mobile/NativeBridge\0".as_ptr() as *const c_char,
    );
    if local_cls.is_null() || clear_exception_if_any(env) {
        return false;
    }
    let bridge_cls = new_global(env, local_cls);
    if let Some(del) = (**env).DeleteLocalRef {
        del(env, local_cls);
    }
    if bridge_cls.is_null() {
        return false;
    }
    let Some(m_under_ne) = find_static_method(env, bridge_cls, b"cbUnderNetworkExtension\0", b"(Ljava/lang/Object;)Z\0") else { return false; };
    let Some(m_include_all) = find_static_method(env, bridge_cls, b"cbIncludeAllNetworks\0", b"(Ljava/lang/Object;)Z\0") else { return false; };
    let Some(m_use_auto_ctrl) = find_static_method(env, bridge_cls, b"cbUseAutoDetectControl\0", b"(Ljava/lang/Object;)Z\0") else { return false; };
    let Some(m_auto_ctrl) = find_static_method(env, bridge_cls, b"cbAutoDetectControl\0", b"(Ljava/lang/Object;I)Ljava/lang/String;\0") else { return false; };
    let Some(m_open_tun) = find_static_method(env, bridge_cls, b"cbOpenTun\0", b"(Ljava/lang/Object;Ljava/lang/String;)Ljava/lang/String;\0") else { return false; };
    let Some(m_clear_dns) = find_static_method(env, bridge_cls, b"cbClearDnsCache\0", b"(Ljava/lang/Object;)V\0") else { return false; };
    let Some(m_start_if_mon) = find_static_method(env, bridge_cls, b"cbStartDefaultInterfaceMonitor\0", b"(Ljava/lang/Object;J)Ljava/lang/String;\0") else { return false; };
    let Some(m_close_if_mon) = find_static_method(env, bridge_cls, b"cbCloseDefaultInterfaceMonitor\0", b"(Ljava/lang/Object;)Ljava/lang/String;\0") else { return false; };
    let Some(m_get_ifs) = find_static_method(env, bridge_cls, b"cbGetInterfacesJson\0", b"(Ljava/lang/Object;)Ljava/lang/String;\0") else { return false; };
    let Some(m_find_owner) = find_static_method(env, bridge_cls, b"cbFindConnectionOwnerJson\0", b"(Ljava/lang/Object;ILjava/lang/String;ILjava/lang/String;I)Ljava/lang/String;\0") else { return false; };
    let Some(m_read_wifi) = find_static_method(env, bridge_cls, b"cbReadWifiStateJson\0", b"(Ljava/lang/Object;)Ljava/lang/String;\0") else { return false; };
    let Some(m_send_notif) = find_static_method(env, bridge_cls, b"cbSendNotification\0", b"(Ljava/lang/Object;Ljava/lang/String;)Ljava/lang/String;\0") else { return false; };
    let Some(m_on_stopped) = find_static_method(env, bridge_cls, b"cbOnCoreStopped\0", b"(Ljava/lang/Object;ILjava/lang/String;)V\0") else { return false; };
    let m_under_app_store = find_static_method(env, bridge_cls, b"cbUnderAppStore\0", b"(Ljava/lang/Object;)Z\0");

    let _ = JVM_CACHE.set(CachedJvm {
        vm,
        bridge_cls,
        m_under_ne,
        m_under_app_store,
        m_include_all,
        m_use_auto_ctrl,
        m_auto_ctrl,
        m_open_tun,
        m_clear_dns,
        m_start_if_mon,
        m_close_if_mon,
        m_get_ifs,
        m_find_owner,
        m_read_wifi,
        m_send_notif,
        m_on_stopped,
    });
    true
}

struct GlobalRefHolder(jobject);

unsafe impl Send for GlobalRefHolder {}
unsafe impl Sync for GlobalRefHolder {}

impl Drop for GlobalRefHolder {
    fn drop(&mut self) {
        let obj = self.0;
        if !obj.is_null() {
            unsafe {
                let _ = with_jni_env(|env, _| {
                    if let Some(del) = (**env).DeleteGlobalRef {
                        del(env, obj);
                    }
                });
            }
        }
    }
}

struct AndroidJniPlatform {
    plat_ref: GlobalRefHolder,
    active_listener_id: Mutex<Option<usize>>,
}

impl Drop for AndroidJniPlatform {
    fn drop(&mut self) {
        if let Some(id) = self.active_listener_id.lock().take() {
            listener_registry().lock().remove(&id);
        }
    }
}

unsafe fn call_bridge_bool(method: impl FnOnce(&CachedJvm) -> jmethodID, target: jobject, default_val: bool) -> bool {
    with_jni_env(|env, jvm| {
        let Some(call_b) = (**env).CallStaticBooleanMethodA else {
            return default_val;
        };
        let args = [JValue { l: target }];
        let res = call_b(env, jvm.bridge_cls, method(jvm), args.as_ptr());
        if clear_exception_if_any(env) {
            default_val
        } else {
            res != JNI_FALSE
        }
    })
    .unwrap_or(default_val)
}

unsafe fn call_bridge_str_result(raw: String) -> io::Result<String> {
    if let Some(err) = raw.strip_prefix("ERR:") {
        Err(io::Error::other(err.to_string()))
    } else {
        Ok(raw)
    }
}

impl PlatformInterface for AndroidJniPlatform {
    fn under_network_extension(&self) -> bool {
        unsafe { call_bridge_bool(|j| j.m_under_ne, self.plat_ref.0, false) }
    }

    fn under_app_store(&self) -> bool {
        unsafe {
            with_jni_env(|env, jvm| {
                let method = jvm.m_under_app_store?;
                let call_b = (**env).CallStaticBooleanMethodA?;
                let args = [JValue { l: self.plat_ref.0 }];
                let res = call_b(env, jvm.bridge_cls, method, args.as_ptr());
                if clear_exception_if_any(env) {
                    Some(false)
                } else {
                    Some(res != JNI_FALSE)
                }
            })
            .flatten()
            .unwrap_or(false)
        }
    }

    fn include_all_networks(&self) -> bool {
        unsafe { call_bridge_bool(|j| j.m_include_all, self.plat_ref.0, false) }
    }

    fn use_platform_auto_detect_interface_control(&self) -> bool {
        unsafe { call_bridge_bool(|j| j.m_use_auto_ctrl, self.plat_ref.0, true) }
    }

    fn auto_detect_interface_control(&self, fd: i32) -> io::Result<()> {
        unsafe {
            let out = with_jni_env(|env, jvm| {
                let call_o = (**env).CallStaticObjectMethodA?;
                let args = [JValue { l: self.plat_ref.0 }, JValue { i: fd }];
                let jres = call_o(env, jvm.bridge_cls, jvm.m_auto_ctrl, args.as_ptr());
                if clear_exception_if_any(env) {
                    return Some("ERR:JNI exception in autoDetectInterfaceControl".to_string());
                }
                let s = jstr_to_string(env, jres);
                if !jres.is_null() {
                    if let Some(del) = (**env).DeleteLocalRef {
                        del(env, jres);
                    }
                }
                Some(s)
            })
            .flatten()
            .unwrap_or_default();
            call_bridge_str_result(out).map(|_| ())
        }
    }

    fn open_tun(&self, options: &TunInboundOptions) -> io::Result<i32> {
        let json_str = serialize_tun_options(options);
        unsafe {
            let out = with_jni_env(|env, jvm| {
                let call_o = (**env).CallStaticObjectMethodA?;
                let j_json = str_to_jstring(env, &json_str);
                let args = [JValue { l: self.plat_ref.0 }, JValue { l: j_json }];
                let jres = call_o(env, jvm.bridge_cls, jvm.m_open_tun, args.as_ptr());
                if !j_json.is_null() {
                    if let Some(del) = (**env).DeleteLocalRef {
                        del(env, j_json);
                    }
                }
                if clear_exception_if_any(env) {
                    return Some("ERR:JNI exception in openTun".to_string());
                }
                let s = jstr_to_string(env, jres);
                if !jres.is_null() {
                    if let Some(del) = (**env).DeleteLocalRef {
                        del(env, jres);
                    }
                }
                Some(s)
            })
            .flatten()
            .unwrap_or_else(|| "ERR:JNI unavailable".to_string());
            let fd_str = call_bridge_str_result(out)?;
            let fd: i32 = fd_str
                .trim()
                .parse()
                .map_err(|e| io::Error::other(format!("invalid TUN fd '{fd_str}': {e}")))?;
            if fd < 0 {
                return Err(io::Error::other("openTun returned negative fd"));
            }
            Ok(fd)
        }
    }

    fn clear_dns_cache(&self) {
        unsafe {
            let _ = with_jni_env(|env, jvm| {
                if let Some(call_v) = (**env).CallStaticVoidMethodA {
                    let args = [JValue { l: self.plat_ref.0 }];
                    call_v(env, jvm.bridge_cls, jvm.m_clear_dns, args.as_ptr());
                    let _ = clear_exception_if_any(env);
                }
            });
        }
    }

    fn start_default_interface_monitor(
        &self,
        listener: Arc<dyn InterfaceUpdateListener>,
    ) -> io::Result<()> {
        let id = NEXT_LISTENER_ID.fetch_add(1, Ordering::Relaxed);
        listener_registry().lock().insert(id, listener);
        if let Some(prev) = self.active_listener_id.lock().replace(id) {
            listener_registry().lock().remove(&prev);
        }
        unsafe {
            let out = with_jni_env(|env, jvm| {
                let call_o = (**env).CallStaticObjectMethodA?;
                let args = [JValue { l: self.plat_ref.0 }, JValue { j: id as jlong }];
                let jres = call_o(env, jvm.bridge_cls, jvm.m_start_if_mon, args.as_ptr());
                if clear_exception_if_any(env) {
                    return Some("ERR:JNI exception in startDefaultInterfaceMonitor".to_string());
                }
                let s = jstr_to_string(env, jres);
                if !jres.is_null() {
                    if let Some(del) = (**env).DeleteLocalRef {
                        del(env, jres);
                    }
                }
                Some(s)
            })
            .flatten()
            .unwrap_or_default();
            if let Err(e) = call_bridge_str_result(out) {
                listener_registry().lock().remove(&id);
                return Err(e);
            }
            Ok(())
        }
    }

    fn close_default_interface_monitor(&self) -> io::Result<()> {
        if let Some(id) = self.active_listener_id.lock().take() {
            listener_registry().lock().remove(&id);
        }
        unsafe {
            let out = with_jni_env(|env, jvm| {
                let call_o = (**env).CallStaticObjectMethodA?;
                let args = [JValue { l: self.plat_ref.0 }];
                let jres = call_o(env, jvm.bridge_cls, jvm.m_close_if_mon, args.as_ptr());
                if clear_exception_if_any(env) {
                    return Some("ERR:JNI exception in closeDefaultInterfaceMonitor".to_string());
                }
                let s = jstr_to_string(env, jres);
                if !jres.is_null() {
                    if let Some(del) = (**env).DeleteLocalRef {
                        del(env, jres);
                    }
                }
                Some(s)
            })
            .flatten()
            .unwrap_or_default();
            call_bridge_str_result(out).map(|_| ())
        }
    }

    fn get_interfaces(&self) -> io::Result<Vec<NetworkInterface>> {
        unsafe {
            let out = with_jni_env(|env, jvm| {
                let call_o = (**env).CallStaticObjectMethodA?;
                let args = [JValue { l: self.plat_ref.0 }];
                let jres = call_o(env, jvm.bridge_cls, jvm.m_get_ifs, args.as_ptr());
                if clear_exception_if_any(env) {
                    return Some("ERR:JNI exception in getInterfaces".to_string());
                }
                let s = jstr_to_string(env, jres);
                if !jres.is_null() {
                    if let Some(del) = (**env).DeleteLocalRef {
                        del(env, jres);
                    }
                }
                Some(s)
            })
            .flatten()
            .unwrap_or_default();
            let raw_json = call_bridge_str_result(out)?;
            if raw_json.is_empty() {
                return Ok(Vec::new());
            }
            serde_json::from_str(&raw_json).map_err(|e| io::Error::other(e.to_string()))
        }
    }

    fn find_connection_owner(
        &self,
        ip_protocol: i32,
        source_address: &str,
        source_port: i32,
        destination_address: &str,
        destination_port: i32,
    ) -> io::Result<ConnectionOwner> {
        unsafe {
            let out = with_jni_env(|env, jvm| {
                let call_o = (**env).CallStaticObjectMethodA?;
                let j_src = str_to_jstring(env, source_address);
                let j_dst = str_to_jstring(env, destination_address);
                let args = [
                    JValue { l: self.plat_ref.0 },
                    JValue { i: ip_protocol },
                    JValue { l: j_src },
                    JValue { i: source_port },
                    JValue { l: j_dst },
                    JValue { i: destination_port },
                ];
                let jres = call_o(env, jvm.bridge_cls, jvm.m_find_owner, args.as_ptr());
                if let Some(del) = (**env).DeleteLocalRef {
                    if !j_src.is_null() {
                        del(env, j_src);
                    }
                    if !j_dst.is_null() {
                        del(env, j_dst);
                    }
                }
                if clear_exception_if_any(env) {
                    return Some("ERR:JNI exception in findConnectionOwner".to_string());
                }
                let s = jstr_to_string(env, jres);
                if !jres.is_null() {
                    if let Some(del) = (**env).DeleteLocalRef {
                        del(env, jres);
                    }
                }
                Some(s)
            })
            .flatten()
            .unwrap_or_else(|| "ERR:JNI unavailable".to_string());
            let raw_json = call_bridge_str_result(out)?;
            if raw_json.is_empty() {
                return Err(io::Error::other("connection owner not found"));
            }
            serde_json::from_str(&raw_json).map_err(|e| io::Error::other(e.to_string()))
        }
    }

    fn read_wifi_state(&self) -> Option<WIFIState> {
        unsafe {
            let out = with_jni_env(|env, jvm| {
                let call_o = (**env).CallStaticObjectMethodA?;
                let args = [JValue { l: self.plat_ref.0 }];
                let jres = call_o(env, jvm.bridge_cls, jvm.m_read_wifi, args.as_ptr());
                if clear_exception_if_any(env) || jres.is_null() {
                    return None;
                }
                let s = jstr_to_string(env, jres);
                if let Some(del) = (**env).DeleteLocalRef {
                    del(env, jres);
                }
                Some(s)
            })
            .flatten()?;
            if out.is_empty() || out.starts_with("ERR:") {
                return None;
            }
            serde_json::from_str(&out).ok()
        }
    }

    fn send_notification(&self, notification: &Notification) -> io::Result<()> {
        let raw = serde_json::to_string(notification).unwrap_or_else(|_| "{}".into());
        unsafe {
            let out = with_jni_env(|env, jvm| {
                let call_o = (**env).CallStaticObjectMethodA?;
                let j_raw = str_to_jstring(env, &raw);
                let args = [JValue { l: self.plat_ref.0 }, JValue { l: j_raw }];
                let jres = call_o(env, jvm.bridge_cls, jvm.m_send_notif, args.as_ptr());
                if !j_raw.is_null() {
                    if let Some(del) = (**env).DeleteLocalRef {
                        del(env, j_raw);
                    }
                }
                if clear_exception_if_any(env) {
                    return Some("ERR:JNI exception in sendNotification".to_string());
                }
                let s = jstr_to_string(env, jres);
                if !jres.is_null() {
                    if let Some(del) = (**env).DeleteLocalRef {
                        del(env, jres);
                    }
                }
                Some(s)
            })
            .flatten()
            .unwrap_or_default();
            call_bridge_str_result(out).map(|_| ())
        }
    }
}

#[derive(Deserialize)]
struct AndroidSetupJson {
    #[serde(default)]
    base_path: String,
    #[serde(default)]
    working_dir: String,
    #[serde(default)]
    temp_dir: String,
    #[serde(default)]
    listen: String,
    #[serde(default)]
    secret: String,
    #[serde(default)]
    debug: bool,
    #[serde(default)]
    mode: i64,
    #[serde(default)]
    fix_android_stack: bool,
    #[serde(default)]
    memory_limit: i64,
    #[serde(default)]
    low_memory: bool,
}

#[no_mangle]
pub unsafe extern "system" fn Java_com_hiddify_core_mobile_NativeBridge_nativeSetup(
    env: *mut JNIEnv,
    _cls: jclass,
    opts_json: jstring,
    platform_obj: jobject,
) -> jstring {
    let outcome = panic::catch_unwind(AssertUnwindSafe(|| -> Result<(), String> {
        let raw = jstr_to_string(env, opts_json);
        let parsed: AndroidSetupJson =
            serde_json::from_str(&raw).map_err(|e| format!("parse SetupOptions: {e}"))?;
        let mgr = global_core();
        mgr.set_device_memory(parsed.memory_limit, parsed.low_memory);
        let req = SetupRequest {
            base_path: parsed.base_path,
            working_dir: parsed.working_dir,
            temp_dir: parsed.temp_dir,
            listen: parsed.listen,
            secret: parsed.secret,
            debug: parsed.debug,
            mode: parsed.mode as i32,
            fix_android_stack: parsed.fix_android_stack,
            flutter_status_port: 0,
        };
        let plat: Option<Arc<dyn PlatformInterface>> = if platform_obj.is_null() {
            None
        } else if let Some(new_global) = (**env).NewGlobalRef {
            let gref = new_global(env, platform_obj);
            if gref.is_null() {
                None
            } else {
                Some(Arc::new(AndroidJniPlatform {
                    plat_ref: GlobalRefHolder(gref),
                    active_listener_id: Mutex::new(None),
                }))
            }
        } else {
            None
        };
        mgr.setup(&req, plat)
    }));
    match outcome {
        Ok(res) => opt_err_to_jstring(env, res),
        Err(_) => str_to_jstring(env, "panic in Mobile.setup"),
    }
}

#[no_mangle]
pub unsafe extern "system" fn Java_com_hiddify_core_mobile_NativeBridge_nativeStart(
    env: *mut JNIEnv,
    _cls: jclass,
    config_path: jstring,
    config_content: jstring,
) -> jstring {
    let outcome = panic::catch_unwind(AssertUnwindSafe(|| -> Result<(), String> {
        let req = StartRequest {
            config_path: jstr_to_string(env, config_path),
            config_content: jstr_to_string(env, config_content),
            ..Default::default()
        };
        let mgr = global_core();
        let mgr_c = mgr.clone();
        mgr.rt
            .block_on(async move { mgr_c.start_service_wait(&req).await })
            .map(|_| ())
    }));
    match outcome {
        Ok(res) => opt_err_to_jstring(env, res),
        Err(_) => str_to_jstring(env, "panic in Mobile.start"),
    }
}

#[no_mangle]
pub unsafe extern "system" fn Java_com_hiddify_core_mobile_NativeBridge_nativeStop(
    env: *mut JNIEnv,
    _cls: jclass,
) -> jstring {
    let outcome = panic::catch_unwind(AssertUnwindSafe(|| -> Result<(), String> {
        let mgr = global_core();
        let mgr_c = mgr.clone();
        mgr.rt
            .block_on(async move { mgr_c.stop_service_wait().await })
            .map(|_| ())
    }));
    match outcome {
        Ok(res) => opt_err_to_jstring(env, res),
        Err(_) => str_to_jstring(env, "panic in Mobile.stop"),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_hiddify_core_mobile_NativeBridge_nativeCancelStart(
    _env: *mut JNIEnv,
    _cls: jclass,
) {
    let _ = panic::catch_unwind(|| {
        global_core().cancel_start();
    });
}

#[no_mangle]
pub extern "system" fn Java_com_hiddify_core_mobile_NativeBridge_nativeClose(
    _env: *mut JNIEnv,
    _cls: jclass,
    mode: jlong,
) {
    let _ = panic::catch_unwind(AssertUnwindSafe(|| {
        let setup_mode = SetupMode::try_from(mode as i32).unwrap_or(SetupMode::Old);
        global_core().close_mode(setup_mode);
    }));
}

#[no_mangle]
pub extern "system" fn Java_com_hiddify_core_mobile_NativeBridge_nativePause(
    _env: *mut JNIEnv,
    _cls: jclass,
) {
    let _ = panic::catch_unwind(AssertUnwindSafe(|| {
        global_core().pause();
    }));
}

#[no_mangle]
pub extern "system" fn Java_com_hiddify_core_mobile_NativeBridge_nativeWake(
    _env: *mut JNIEnv,
    _cls: jclass,
) {
    let _ = panic::catch_unwind(AssertUnwindSafe(|| {
        global_core().wake();
    }));
}

#[no_mangle]
pub unsafe extern "system" fn Java_com_hiddify_core_mobile_NativeBridge_nativeGetServerPublicKey(
    env: *mut JNIEnv,
    _cls: jclass,
) -> jbyteArray {
    let Some(pem) = global_core().mtls.server_public_key_pem() else {
        return ptr::null_mut();
    };
    if pem.is_empty() || env.is_null() {
        return ptr::null_mut();
    }
    let Some(new_arr) = (**env).NewByteArray else {
        return ptr::null_mut();
    };
    let Some(set_region) = (**env).SetByteArrayRegion else {
        return ptr::null_mut();
    };
    let arr = new_arr(env, pem.len() as jsize);
    if arr.is_null() {
        return ptr::null_mut();
    }
    set_region(env, arr, 0, pem.len() as jsize, pem.as_ptr() as *const jbyte);
    arr
}

#[no_mangle]
pub unsafe extern "system" fn Java_com_hiddify_core_mobile_NativeBridge_nativeAddGrpcClientPublicKey(
    env: *mut JNIEnv,
    _cls: jclass,
    key_bytes: jbyteArray,
) -> jstring {
    let outcome = panic::catch_unwind(AssertUnwindSafe(|| -> Result<(), String> {
        if env.is_null() || key_bytes.is_null() {
            return Err("empty client certificate".into());
        }
        let len = (**env).GetArrayLength.map(|f| f(env, key_bytes)).unwrap_or(0);
        if len <= 0 {
            return Err("empty client certificate".into());
        }
        let Some(get_elems) = (**env).GetByteArrayElements else {
            return Err("JNI GetByteArrayElements unavailable".into());
        };
        let ptr = get_elems(env, key_bytes, ptr::null_mut());
        if ptr.is_null() {
            return Err("failed to read client certificate bytes".into());
        }
        let slice = std::slice::from_raw_parts(ptr as *const u8, len as usize);
        let res = global_core().mtls.add_client_certificate_pem(slice);
        if let Some(rel) = (**env).ReleaseByteArrayElements {
            rel(env, key_bytes, ptr, 2);
        }
        res
    }));
    match outcome {
        Ok(res) => opt_err_to_jstring(env, res),
        Err(_) => str_to_jstring(env, "panic in Mobile.addGrpcClientPublicKey"),
    }
}

#[no_mangle]
pub unsafe extern "system" fn Java_com_hiddify_core_mobile_NativeBridge_nativeSetCoreStoppedListener(
    env: *mut JNIEnv,
    _cls: jclass,
    listener_obj: jobject,
) {
    let _ = panic::catch_unwind(AssertUnwindSafe(|| {
        if env.is_null() || listener_obj.is_null() {
            global_core().set_stopped_listener(None);
            return;
        }
        let Some(new_global) = (**env).NewGlobalRef else {
            return;
        };
        let gref = new_global(env, listener_obj);
        if gref.is_null() {
            return;
        }
        let holder = Arc::new(GlobalRefHolder(gref));
        global_core().set_stopped_listener(Some(Arc::new(move |code, msg| {
            let h = Arc::clone(&holder);
            let _ = with_jni_env(|cb_env, jvm| {
                if let Some(call_v) = (**cb_env).CallStaticVoidMethodA {
                    let j_msg = str_to_jstring(cb_env, &msg);
                    let args = [
                        JValue { l: h.0 },
                        JValue { i: code },
                        JValue { l: j_msg },
                    ];
                    call_v(cb_env, jvm.bridge_cls, jvm.m_on_stopped, args.as_ptr());
                    let _ = clear_exception_if_any(cb_env);
                    if !j_msg.is_null() {
                        if let Some(del) = (**cb_env).DeleteLocalRef {
                            del(cb_env, j_msg);
                        }
                    }
                }
            });
        })));
    }));
}

#[no_mangle]
pub unsafe extern "system" fn Java_com_hiddify_core_mobile_NativeBridge_nativeUpdateDefaultInterface(
    env: *mut JNIEnv,
    _cls: jclass,
    listener_id: jlong,
    interface_name: jstring,
    interface_index: jint,
    is_expensive: jboolean,
    is_constrained: jboolean,
) {
    let id = listener_id as usize;
    let listener = listener_registry().lock().get(&id).cloned();
    if let Some(l) = listener {
        let name = jstr_to_string(env, interface_name);
        l.update_default_interface(
            &name,
            interface_index,
            is_expensive != JNI_FALSE,
            is_constrained != JNI_FALSE,
        );
    }
}

#[no_mangle]
pub unsafe extern "system" fn Java_com_hiddify_core_mobile_NativeBridge_nativeRedirectStderr(
    env: *mut JNIEnv,
    _cls: jclass,
    path_str: jstring,
) -> jstring {
    let path = jstr_to_string(env, path_str);
    if path.is_empty() {
        return ptr::null_mut();
    }
    #[cfg(unix)]
    {
        match OpenOptions::new().create(true).append(true).open(&path) {
            Ok(file) => {
                let fd = file.into_raw_fd();
                let rc = libc::dup2(fd, libc::STDERR_FILENO);
                let _ = libc::close(fd);
                if rc < 0 {
                    return str_to_jstring(env, "dup2(STDERR_FILENO) failed");
                }
                ptr::null_mut()
            }
            Err(e) => str_to_jstring(env, &format!("open stderr log failed: {e}")),
        }
    }
    #[cfg(not(unix))]
    {
        ptr::null_mut()
    }
}

#[no_mangle]
pub unsafe extern "system" fn Java_com_hiddify_core_mobile_NativeBridge_nativeVersion(
    env: *mut JNIEnv,
    _cls: jclass,
) -> jstring {
    str_to_jstring(env, libbox::version())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    static EXCEPTION_PENDING: AtomicBool = AtomicBool::new(false);
    static EXCEPTION_CLEARED: AtomicBool = AtomicBool::new(false);

    unsafe extern "system" fn fake_get_method_missing(
        _env: *mut JNIEnv,
        _cls: jclass,
        _name: *const c_char,
        _sig: *const c_char,
    ) -> jmethodID {
        EXCEPTION_PENDING.store(true, Ordering::SeqCst);
        ptr::null_mut()
    }

    unsafe extern "system" fn fake_exception_occurred(_env: *mut JNIEnv) -> jthrowable {
        if EXCEPTION_PENDING.load(Ordering::SeqCst) {
            1usize as jthrowable
        } else {
            ptr::null_mut()
        }
    }

    unsafe extern "system" fn fake_exception_clear(_env: *mut JNIEnv) {
        EXCEPTION_PENDING.store(false, Ordering::SeqCst);
        EXCEPTION_CLEARED.store(true, Ordering::SeqCst);
    }

    #[test]
    fn test_find_static_method_clears_exception_on_null() {
        EXCEPTION_PENDING.store(false, Ordering::SeqCst);
        EXCEPTION_CLEARED.store(false, Ordering::SeqCst);
        let mut iface: JNINativeInterface = unsafe { std::mem::zeroed() };
        iface.GetStaticMethodID = Some(fake_get_method_missing);
        iface.ExceptionOccurred = Some(fake_exception_occurred);
        iface.ExceptionClear = Some(fake_exception_clear);
        let mut env: JNIEnv = &iface;
        let found = unsafe {
            find_static_method(
                &mut env,
                ptr::null_mut(),
                b"cbUnderAppStore\0",
                b"(Ljava/lang/Object;)Z\0",
            )
        };
        assert!(found.is_none());
        assert!(EXCEPTION_CLEARED.load(Ordering::SeqCst));
        assert!(!EXCEPTION_PENDING.load(Ordering::SeqCst));
    }
}
