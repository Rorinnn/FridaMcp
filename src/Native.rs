// 声明 Frida Core 与 GLib 查询所需的 C ABI；对象内存始终由原生库管理。
use std::ffi::{c_char, c_int, c_ulong, c_void};

macro_rules! Objects {
    ($($name:ident),+) => {
        $(#[repr(C)] pub(super) struct $name { privateData: [u8; 0] })+
    };
}

Objects!(
    DeviceManager,
    DeviceList,
    Device,
    ProcessList,
    Process,
    SpawnOptions,
    Session,
    Script
);

#[repr(C)]
pub(super) struct Error {
    pub Domain: u32,
    pub Code: c_int,
    pub Message: *mut c_char,
}

// 版本依赖: Frida Core 的 FridaDeviceType C 枚举值。
pub(super) const LocalDevice: c_int = 0;
pub(super) const RemoteDevice: c_int = 1;
pub(super) const USBDevice: c_int = 2;

// 版本依赖: FridaError C 枚举中的参数错误与操作错误。
pub(super) const InvalidArgument: c_int = 5;
pub(super) const InvalidOperation: c_int = 6;

unsafe extern "C" {
    pub(super) fn frida_init();
    pub(super) fn frida_deinit();
    pub(super) fn frida_version_string() -> *const c_char;
    pub(super) fn frida_error_quark() -> u32;
    pub(super) fn frida_device_manager_new() -> *mut DeviceManager;
    pub(super) fn frida_device_manager_close_sync(
        manager: *mut DeviceManager,
        cancellable: *mut c_void,
        error: *mut *mut Error,
    );
    pub(super) fn frida_device_manager_enumerate_devices_sync(
        manager: *mut DeviceManager,
        cancellable: *mut c_void,
        error: *mut *mut Error,
    ) -> *mut DeviceList;
    pub(super) fn frida_device_manager_get_device_by_id_sync(
        manager: *mut DeviceManager,
        id: *const c_char,
        timeout: c_int,
        cancellable: *mut c_void,
        error: *mut *mut Error,
    ) -> *mut Device;
    pub(super) fn frida_device_manager_get_device_by_type_sync(
        manager: *mut DeviceManager,
        deviceType: c_int,
        timeout: c_int,
        cancellable: *mut c_void,
        error: *mut *mut Error,
    ) -> *mut Device;
    pub(super) fn frida_device_list_size(list: *mut DeviceList) -> c_int;
    pub(super) fn frida_device_list_get(list: *mut DeviceList, index: c_int) -> *mut Device;
    pub(super) fn frida_device_get_id(device: *mut Device) -> *const c_char;
    pub(super) fn frida_device_get_name(device: *mut Device) -> *const c_char;
    pub(super) fn frida_device_get_dtype(device: *mut Device) -> c_int;
    pub(super) fn frida_device_enumerate_processes_sync(
        device: *mut Device,
        options: *mut c_void,
        cancellable: *mut c_void,
        error: *mut *mut Error,
    ) -> *mut ProcessList;
    pub(super) fn frida_process_list_size(list: *mut ProcessList) -> c_int;
    pub(super) fn frida_process_list_get(list: *mut ProcessList, index: c_int) -> *mut Process;
    pub(super) fn frida_process_get_pid(process: *mut Process) -> u32;
    pub(super) fn frida_process_get_name(process: *mut Process) -> *const c_char;
    pub(super) fn frida_spawn_options_new() -> *mut SpawnOptions;
    pub(super) fn frida_spawn_options_set_aux(options: *mut SpawnOptions, auxiliary: *mut c_void);
    pub(super) fn frida_device_spawn_sync(
        device: *mut Device,
        program: *const c_char,
        options: *mut SpawnOptions,
        cancellable: *mut c_void,
        error: *mut *mut Error,
    ) -> u32;
    pub(super) fn frida_device_resume_sync(
        device: *mut Device,
        pid: u32,
        cancellable: *mut c_void,
        error: *mut *mut Error,
    );
    pub(super) fn frida_device_kill_sync(
        device: *mut Device,
        pid: u32,
        cancellable: *mut c_void,
        error: *mut *mut Error,
    );
    pub(super) fn frida_device_attach_sync(
        device: *mut Device,
        pid: u32,
        options: *mut c_void,
        cancellable: *mut c_void,
        error: *mut *mut Error,
    ) -> *mut Session;
    pub(super) fn frida_session_is_detached(session: *mut Session) -> c_int;
    pub(super) fn frida_session_detach_sync(
        session: *mut Session,
        cancellable: *mut c_void,
        error: *mut *mut Error,
    );
    pub(super) fn frida_session_create_script_sync(
        session: *mut Session,
        source: *const c_char,
        options: *mut c_void,
        cancellable: *mut c_void,
        error: *mut *mut Error,
    ) -> *mut Script;
    pub(super) fn frida_script_load_sync(
        script: *mut Script,
        cancellable: *mut c_void,
        error: *mut *mut Error,
    );
    pub(super) fn frida_script_unload_sync(
        script: *mut Script,
        cancellable: *mut c_void,
        error: *mut *mut Error,
    );
    pub(super) fn g_signal_connect_data(
        instance: *mut c_void,
        detailedSignal: *const c_char,
        callback: Option<
            unsafe extern "C" fn(*mut Script, *const c_char, *mut c_void, *mut c_void),
        >,
        data: *mut c_void,
        destroyData: Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>,
        connectFlags: c_int,
    ) -> c_ulong;
    pub(super) fn g_main_context_iteration(context: *mut c_void, mayBlock: c_int) -> c_int;
    pub(super) fn g_object_unref(object: *mut c_void);
    pub(super) fn g_error_free(error: *mut Error);
    pub(super) fn g_bytes_get_data(bytes: *mut c_void, size: *mut usize) -> *const u8;
    pub(super) fn g_strdup(text: *const c_char) -> *mut c_char;
    pub(super) fn g_variant_new_string(value: *const c_char) -> *mut c_void;
    pub(super) fn g_variant_new_variant(value: *mut c_void) -> *mut c_void;
    pub(super) fn g_variant_new_array(
        childType: *const c_void,
        children: *const *mut c_void,
        length: usize,
    ) -> *mut c_void;
    pub(super) fn g_variant_ref_sink(value: *mut c_void) -> *mut c_void;
    pub(super) fn g_variant_unref(value: *mut c_void);
    pub(super) fn g_str_hash(value: *const c_void) -> u32;
    pub(super) fn g_str_equal(left: *const c_void, right: *const c_void) -> c_int;
    pub(super) fn g_free(value: *mut c_void);
    pub(super) fn g_hash_table_new_full(
        hash: Option<unsafe extern "C" fn(*const c_void) -> u32>,
        equal: Option<unsafe extern "C" fn(*const c_void, *const c_void) -> c_int>,
        destroyKey: Option<unsafe extern "C" fn(*mut c_void)>,
        destroyValue: Option<unsafe extern "C" fn(*mut c_void)>,
    ) -> *mut c_void;
    pub(super) fn g_hash_table_insert(
        table: *mut c_void,
        key: *mut c_void,
        value: *mut c_void,
    ) -> c_int;
    pub(super) fn g_hash_table_unref(table: *mut c_void);
}
