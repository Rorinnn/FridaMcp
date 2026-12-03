// 在单独线程内管理原生对象，向异步 MCP 服务提供设备、进程和脚本操作。
use crate::Native;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    ffi::{CStr, CString, c_char, c_void},
    io::{self, Write},
    ptr::{self, NonNull},
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::oneshot;

pub enum Query {
    Version,
    Devices,
    Device {
        ID: Option<String>,
        Local: bool,
    },
    Processes {
        DeviceID: Option<String>,
    },
    FindProcess {
        Name: String,
        DeviceID: Option<String>,
    },
    Attach {
        PID: u32,
        DeviceID: Option<String>,
    },
    Spawn {
        Program: String,
        Arguments: Vec<String>,
        DeviceID: Option<String>,
    },
    Resume {
        PID: u32,
        DeviceID: Option<String>,
    },
    Kill {
        PID: u32,
        DeviceID: Option<String>,
    },
    CreateSession {
        PID: u32,
        DeviceID: Option<String>,
    },
    ExecuteSession {
        SessionID: String,
        Source: String,
        KeepAlive: bool,
    },
    SessionMessages {
        SessionID: String,
    },
}

struct Request {
    query: Query,
    reply: oneshot::Sender<Result<Value, String>>,
}

#[derive(Clone)]
pub struct Frida {
    sender: mpsc::Sender<Request>,
}

impl Frida {
    pub fn Start() -> std::io::Result<(Self, thread::JoinHandle<Result<(), String>>)> {
        let (sender, receiver) = mpsc::channel::<Request>();
        let worker = thread::Builder::new()
            .name("Frida Core".into())
            .spawn(move || {
                let mut core = Core::Create()?;
                for request in receiver {
                    // 客户端取消后回复通道可以关闭，原生查询仍在此线程完成资源释放。
                    let _ = request.reply.send(core.Execute(request.query));
                }
                Ok(())
            })?;
        Ok((Self { sender }, worker))
    }

    pub async fn Execute(&self, query: Query) -> Result<Value, String> {
        let (reply, result) = oneshot::channel();
        self.sender
            .send(Request { query, reply })
            .map_err(|error| error.to_string())?;
        result.await.map_err(|error| error.to_string())?
    }
}

struct Object<T>(NonNull<T>);

impl<T> Object<T> {
    // SAFETY: 调用者必须交付一个由 Frida 返回、可用 g_object_unref 释放的完整引用。
    unsafe fn Own(pointer: *mut T) -> Result<Self, String> {
        NonNull::new(pointer)
            .map(Self)
            .ok_or_else(|| "Frida returned a null object".into())
    }
}

impl<T> Drop for Object<T> {
    fn drop(&mut self) {
        // SAFETY: Own 接管的引用只由此对象释放一次。
        unsafe { Native::g_object_unref(self.0.as_ptr().cast()) };
    }
}

#[derive(Default)]
struct Error(*mut Native::Error);

struct Failure {
    message: String,
    code: Option<i32>,
}

impl From<String> for Failure {
    fn from(message: String) -> Self {
        Self {
            message,
            code: None,
        }
    }
}

impl From<&str> for Failure {
    fn from(message: &str) -> Self {
        message.to_owned().into()
    }
}

impl From<Failure> for String {
    fn from(error: Failure) -> Self {
        error.message
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl Error {
    fn Check(&self) -> Result<(), Failure> {
        if self.0.is_null() {
            return Ok(());
        }
        // SAFETY: 非空错误由刚完成的 Frida 调用创建，直到本对象释放前保持有效。
        let error = unsafe { &*self.0 };
        // SAFETY: 错误字符串在 GError 释放前有效，quark 是 Frida 的静态错误域。
        let (message, domain) =
            unsafe { (ReadString(error.Message)?, Native::frida_error_quark()) };
        Err(Failure {
            message,
            code: (error.Domain == domain).then_some(error.Code),
        })
    }
}

impl Drop for Error {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: 此对象独占原生调用写入的 GError。
            unsafe { Native::g_error_free(self.0) };
        }
    }
}

struct ScriptMessage {
    message: Value,
    data: Option<Vec<u8>>,
}

struct MessageQueue {
    messages: Mutex<Vec<ScriptMessage>>,
}

impl MessageQueue {
    fn New() -> Arc<Self> {
        Arc::new(Self {
            messages: Mutex::new(Vec::new()),
        })
    }

    fn Push(&self, message: ScriptMessage) {
        if let Ok(mut messages) = self.messages.lock() {
            messages.push(message);
        }
    }

    fn Drain(&self) -> Result<Vec<ScriptMessage>, String> {
        let mut messages = self.messages.lock().map_err(|error| error.to_string())?;
        Ok(std::mem::take(&mut *messages))
    }
}

struct SessionState {
    session: Object<Native::Session>,
    messages: Arc<MessageQueue>,
    scripts: Vec<Object<Native::Script>>,
}

struct Core {
    manager: NonNull<Native::DeviceManager>,
    sessions: HashMap<String, SessionState>,
}

impl Core {
    fn Create() -> Result<Self, String> {
        // SAFETY: 整个进程只有一个 Core 工作线程在此初始化原生库。
        unsafe { Native::frida_init() };
        // SAFETY: Core 已初始化，构造函数向调用者转移一个 DeviceManager 引用。
        let pointer = unsafe { Native::frida_device_manager_new() };
        let Some(manager) = NonNull::new(pointer) else {
            // SAFETY: 初始化已完成，但尚未取得任何原生对象。
            unsafe { Native::frida_deinit() };
            return Err("Frida returned a null device manager".into());
        };
        Ok(Self {
            manager,
            sessions: HashMap::new(),
        })
    }

    fn Device(&self, id: Option<&str>, local: bool) -> Result<Object<Native::Device>, Failure> {
        let mut error = Error::default();
        let device = if let Some(id) = id {
            let id = CString::new(id).map_err(|_| "Device ID contains NUL")?;
            // SAFETY: manager 与 NUL 结尾的 id 在同步调用期间有效，error 接收独占错误对象。
            unsafe {
                Native::frida_device_manager_get_device_by_id_sync(
                    self.manager.as_ptr(),
                    id.as_ptr(),
                    0,
                    ptr::null_mut(),
                    &mut error.0,
                )
            }
        } else {
            let deviceType = if local {
                Native::LocalDevice
            } else {
                Native::USBDevice
            };
            // SAFETY: manager 有效，枚举值来自 FridaDeviceType，空 cancellable 表示不取消。
            unsafe {
                Native::frida_device_manager_get_device_by_type_sync(
                    self.manager.as_ptr(),
                    deviceType,
                    0,
                    ptr::null_mut(),
                    &mut error.0,
                )
            }
        };
        error.Check()?;
        // SAFETY: 成功的 get_device 调用向调用者转移一个 Device 引用。
        unsafe { Object::Own(device) }.map_err(Into::into)
    }

    fn Execute(&mut self, query: Query) -> Result<Value, String> {
        self.PumpAvailable();
        match query {
            Query::Version => {
                // SAFETY: 返回值是初始化后原生库持有的 NUL 结尾字符串。
                Ok(Value::String(unsafe {
                    ReadString(Native::frida_version_string())
                }?))
            }
            Query::Device {
                ID: id,
                Local: local,
            } => match self.Device(id.as_deref(), local) {
                Ok(device) => DescribeDevice(&device),
                Err(error) if error.code == Some(Native::InvalidArgument) => {
                    Err(if let Some(id) = id {
                        format!("Device with ID {id} not found")
                    } else if local {
                        "No local device found or error accessing it.".into()
                    } else {
                        "No USB device found".into()
                    })
                }
                Err(error) => Err(error.into()),
            },
            Query::Devices => {
                let mut error = Error::default();
                // SAFETY: manager 有效；列表和错误对象按 Frida 的 transfer-full 约定接收。
                let pointer = unsafe {
                    Native::frida_device_manager_enumerate_devices_sync(
                        self.manager.as_ptr(),
                        ptr::null_mut(),
                        &mut error.0,
                    )
                };
                error.Check()?;
                // SAFETY: 成功调用返回独占列表引用。
                let devices = unsafe { Object::Own(pointer) }?;
                // SAFETY: devices 在遍历期间存活，索引限定在列表范围内。
                let count = unsafe { Native::frida_device_list_size(devices.0.as_ptr()) };
                let mut result = Vec::new();
                for index in 0..count {
                    // SAFETY: 索引有效，list_get 返回需要释放的新引用。
                    let device = unsafe {
                        Object::Own(Native::frida_device_list_get(devices.0.as_ptr(), index))
                    }?;
                    result.push(DescribeDevice(&device)?);
                }
                Ok(Value::Array(result))
            }
            Query::Processes { DeviceID: deviceID } => self.Processes(deviceID.as_deref()),
            Query::FindProcess {
                Name: name,
                DeviceID: deviceID,
            } => {
                let folded = name.to_lowercase();
                let processes = self.Processes(deviceID.as_deref())?;
                let Value::Array(processes) = processes else {
                    return Err("Invalid process list".into());
                };
                for mut process in processes {
                    let name = process["name"].as_str().ok_or("Invalid process name")?;
                    if name.to_lowercase().contains(&folded) {
                        process["found"] = true.into();
                        return Ok(process);
                    }
                }
                Ok(json!({"found": false, "error": format!("Process '{name}' not found")}))
            }
            Query::Attach {
                PID: pid,
                DeviceID: deviceID,
            } => Ok(match self.Attach(pid, deviceID.as_deref()) {
                Ok(_session) => json!({"pid": pid, "success": true, "is_detached": false}),
                Err(error) => json!({"success": false, "error": error}),
            }),
            Query::Spawn {
                Program: program,
                Arguments: arguments,
                DeviceID: deviceID,
            } => self
                .Spawn(&program, &arguments, deviceID.as_deref())
                .map_err(|error| format!("Failed to spawn {program}: {error}")),
            Query::Resume {
                PID: pid,
                DeviceID: deviceID,
            } => {
                let result: Result<Value, String> = (|| {
                    let device =
                        self.Device(deviceID.as_deref().filter(|id| !id.is_empty()), false)?;
                    let mut error = Error::default();
                    // SAFETY: device 有效，PID 类型与原生接口一致，空 cancellable 表示不取消。
                    unsafe {
                        Native::frida_device_resume_sync(
                            device.0.as_ptr(),
                            pid,
                            ptr::null_mut(),
                            &mut error.0,
                        )
                    };
                    error.Check()?;
                    Ok(json!({"success": true, "pid": pid}))
                })();
                result.map_err(|error| format!("Failed to resume process {pid}: {error}"))
            }
            Query::Kill {
                PID: pid,
                DeviceID: deviceID,
            } => {
                let result: Result<Value, String> = (|| {
                    let device =
                        self.Device(deviceID.as_deref().filter(|id| !id.is_empty()), false)?;
                    let mut error = Error::default();
                    // SAFETY: device 有效，PID 类型与原生接口一致，空 cancellable 表示不取消。
                    unsafe {
                        Native::frida_device_kill_sync(
                            device.0.as_ptr(),
                            pid,
                            ptr::null_mut(),
                            &mut error.0,
                        )
                    };
                    error.Check()?;
                    Ok(json!({"success": true, "pid": pid}))
                })();
                result.map_err(|error| format!("Failed to kill process {pid}: {error}"))
            }
            Query::CreateSession {
                PID: pid,
                DeviceID: deviceID,
            } => Ok(self
                .CreateSession(pid, deviceID.as_deref())
                .unwrap_or_else(|error| json!({"status": "error", "error": error}))),
            Query::ExecuteSession {
                SessionID: sessionID,
                Source: source,
                KeepAlive: keepAlive,
            } => {
                if !self.sessions.contains_key(&sessionID) {
                    return Err(format!("Session with ID {sessionID} not found"));
                }
                Ok(self
                    .ExecuteSession(&sessionID, &source, keepAlive)
                    .unwrap_or_else(|error| {
                        let message = if error.code == Some(Native::InvalidOperation) {
                            format!(
                                "Frida operation error: {} (Session may be detached)",
                                error.message
                            )
                        } else {
                            error.message
                        };
                        json!({"status": "error", "error": message})
                    }))
            }
            Query::SessionMessages {
                SessionID: sessionID,
            } => {
                self.PumpAvailable();
                let state = self.sessions.get(&sessionID).ok_or_else(|| {
                    format!(
                        "Session with ID {sessionID} not found or no persistent scripts active."
                    )
                })?;
                let messages = state
                    .messages
                    .Drain()?
                    .into_iter()
                    .map(FormatSessionMessage)
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(json!({
                    "status": "success",
                    "session_id": sessionID,
                    "messages_retrieved": messages.len(),
                    "messages": messages
                }))
            }
        }
    }

    fn Processes(&self, deviceID: Option<&str>) -> Result<Value, String> {
        let device = self.Device(deviceID.filter(|id| !id.is_empty()), false)?;
        let mut error = Error::default();
        // SAFETY: device 有效，空选项使用 Frida 默认查询，输出遵循原生引用所有权约定。
        let pointer = unsafe {
            Native::frida_device_enumerate_processes_sync(
                device.0.as_ptr(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut error.0,
            )
        };
        error.Check()?;
        // SAFETY: 成功调用转移列表引用。
        let processes = unsafe { Object::Own(pointer) }?;
        // SAFETY: processes 在整个遍历期间持有有效列表。
        let count = unsafe { Native::frida_process_list_size(processes.0.as_ptr()) };
        let mut result = Vec::new();
        for index in 0..count {
            // SAFETY: 索引在范围内；返回引用、PID 和字符串在 process 存活期间有效。
            unsafe {
                let process =
                    Object::Own(Native::frida_process_list_get(processes.0.as_ptr(), index))?;
                let pid = Native::frida_process_get_pid(process.0.as_ptr());
                let name = ReadString(Native::frida_process_get_name(process.0.as_ptr()))?;
                result.push(json!({"pid": pid, "name": name}));
            }
        }
        Ok(Value::Array(result))
    }

    fn Attach(&self, pid: u32, deviceID: Option<&str>) -> Result<Object<Native::Session>, String> {
        let device = self.Device(deviceID.filter(|id| !id.is_empty()), false)?;
        let mut error = Error::default();
        // SAFETY: device 有效，空选项使用 Frida 默认会话设置。
        let session = unsafe {
            Native::frida_device_attach_sync(
                device.0.as_ptr(),
                pid,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut error.0,
            )
        };
        error.Check()?;
        // SAFETY: 成功附加向调用者转移一个 Session 引用。
        unsafe { Object::Own(session) }
    }

    fn CreateSession(&mut self, pid: u32, deviceID: Option<&str>) -> Result<Value, String> {
        let session = self.Attach(pid, deviceID)?;
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| error.to_string())?
            .as_secs();
        let sessionID = format!("session_{pid}_{timestamp}");
        if let Some(state) = self.sessions.get_mut(&sessionID) {
            state.session = session;
            state.messages.Drain()?;
        } else {
            self.sessions.insert(
                sessionID.clone(),
                SessionState {
                    session,
                    messages: MessageQueue::New(),
                    scripts: Vec::new(),
                },
            );
        }
        Ok(json!({
            "status": "success",
            "process_id": pid,
            "session_id": sessionID,
            "message": format!(
                "Interactive session created for process {pid}. Use execute_in_session to run JavaScript commands."
            )
        }))
    }

    fn Spawn(
        &self,
        program: &str,
        arguments: &[String],
        deviceID: Option<&str>,
    ) -> Result<Value, String> {
        let device = self.Device(deviceID.filter(|id| !id.is_empty()), false)?;
        let program = CString::new(program).map_err(|_| "Program contains NUL")?;
        let arguments = arguments
            .iter()
            .map(|argument| CString::new(argument.as_str()).map_err(|_| "Argument contains NUL"))
            .collect::<Result<Vec<_>, _>>()?;
        // SAFETY: 构造函数返回一个需要释放的 SpawnOptions 引用。
        let options = unsafe { Object::Own(Native::frida_spawn_options_new()) }?;
        // Python Device.spawn 的 args 通过辅助选项传入。
        // SAFETY: 哈希表接管键和值，options 的 setter 保留哈希表引用后释放本地引用。
        unsafe {
            let auxiliary = Native::g_hash_table_new_full(
                Some(Native::g_str_hash),
                Some(Native::g_str_equal),
                Some(Native::g_free),
                Some(Native::g_variant_unref),
            );
            // Python list 对应 av；数组和 variant 分别接管浮动的子引用。
            let children = arguments
                .iter()
                .map(|argument| {
                    Native::g_variant_new_variant(Native::g_variant_new_string(argument.as_ptr()))
                })
                .collect::<Vec<_>>();
            let value = Native::g_variant_ref_sink(Native::g_variant_new_array(
                c"v".as_ptr().cast(),
                children.as_ptr(),
                children.len(),
            ));
            Native::g_hash_table_insert(
                auxiliary,
                Native::g_strdup(c"args".as_ptr()).cast(),
                value,
            );
            Native::frida_spawn_options_set_aux(options.0.as_ptr(), auxiliary);
            Native::g_hash_table_unref(auxiliary);
        }
        let mut error = Error::default();
        // SAFETY: device、program 和 options 在同步调用期间有效。
        let pid = unsafe {
            Native::frida_device_spawn_sync(
                device.0.as_ptr(),
                program.as_ptr(),
                options.0.as_ptr(),
                ptr::null_mut(),
                &mut error.0,
            )
        };
        error.Check()?;
        Ok(json!({"pid": pid}))
    }

    fn ExecuteSession(
        &mut self,
        sessionID: &str,
        source: &str,
        keepAlive: bool,
    ) -> Result<Value, Failure> {
        let (session, persistentMessages) = {
            let state = self
                .sessions
                .get(sessionID)
                .ok_or_else(|| format!("Session with ID {sessionID} not found"))?;
            (state.session.0.as_ptr(), state.messages.clone())
        };
        let source = WrapJavaScript(source)?;
        let script = self.CreateScript(session, &source)?;
        if keepAlive {
            ConnectMessage(&script, persistentMessages);
            let state = self
                .sessions
                .get_mut(sessionID)
                .ok_or_else(|| format!("Session with ID {sessionID} not found"))?;
            state.scripts.push(script);
            let script = state.scripts.last().ok_or("Persistent script is missing")?;
            Self::LoadScript(script)?;
            return Ok(json!({
                "status": "success",
                "message": "Script loaded persistently. Use get_session_messages to retrieve asynchronous messages.",
                "initial_logs": [],
                "script_unloaded": false,
                "info": "Script is persistent. Remember to manage its lifecycle if necessary."
            }));
        }

        let executionMessages = MessageQueue::New();
        ConnectMessage(&script, executionMessages.clone());
        Self::LoadScript(&script)?;
        thread::sleep(Duration::from_millis(200));
        self.PumpAvailable();
        let messages = executionMessages.Drain()?;
        let receipt = messages
            .iter()
            .map(|message| &message.message)
            .find(|message| IsReceipt(message) || message["type"] == "error");
        let mut result = DecodeReceipt(receipt)?;
        Self::UnloadScript(&script)?;
        result["script_unloaded"] = true.into();
        Ok(result)
    }

    fn CreateScript(
        &self,
        session: *mut Native::Session,
        source: &str,
    ) -> Result<Object<Native::Script>, Failure> {
        let source = CString::new(source).map_err(|_| "JavaScript source contains NUL")?;
        let mut error = Error::default();
        // SAFETY: session 与 NUL 结尾源码在同步调用期间有效。
        let script = unsafe {
            Native::frida_session_create_script_sync(
                session,
                source.as_ptr(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut error.0,
            )
        };
        error.Check()?;
        // SAFETY: 成功创建向调用者转移一个 Script 引用。
        unsafe { Object::Own(script) }.map_err(Into::into)
    }

    fn LoadScript(script: &Object<Native::Script>) -> Result<(), Failure> {
        let mut error = Error::default();
        // SAFETY: script 有效，空 cancellable 表示不取消。
        unsafe { Native::frida_script_load_sync(script.0.as_ptr(), ptr::null_mut(), &mut error.0) };
        error.Check()
    }

    fn UnloadScript(script: &Object<Native::Script>) -> Result<(), Failure> {
        let mut error = Error::default();
        // SAFETY: script 有效，空 cancellable 表示不取消。
        unsafe {
            Native::frida_script_unload_sync(script.0.as_ptr(), ptr::null_mut(), &mut error.0)
        };
        error.Check()
    }

    fn PumpAvailable(&self) {
        // SAFETY: 空上下文表示默认主上下文，may_block 为 false 时只处理已排队事件。
        while unsafe { Native::g_main_context_iteration(ptr::null_mut(), 0) } != 0 {}
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        for (_, mut state) in self.sessions.drain() {
            for script in state.scripts.drain(..) {
                let mut error = Error::default();
                // SAFETY: 会话和脚本仍存活，关闭时无需取消操作。
                unsafe {
                    Native::frida_script_unload_sync(
                        script.0.as_ptr(),
                        ptr::null_mut(),
                        &mut error.0,
                    )
                };
                if let Err(message) = error.Check() {
                    eprintln!("Frida script unload failed: {message}");
                }
            }
            // SAFETY: 持久脚本已卸载，会话引用在本次调用期间有效。
            if unsafe { Native::frida_session_is_detached(state.session.0.as_ptr()) } == 0 {
                let mut error = Error::default();
                // SAFETY: session 的原生引用覆盖整个同步分离调用。
                unsafe {
                    Native::frida_session_detach_sync(
                        state.session.0.as_ptr(),
                        ptr::null_mut(),
                        &mut error.0,
                    )
                };
                if let Err(message) = error.Check() {
                    eprintln!("Frida session detach failed: {message}");
                }
            }
        }

        let mut error = Error::default();
        // SAFETY: 所有会话和脚本已释放，manager 仍持有有效引用。
        unsafe {
            Native::frida_device_manager_close_sync(
                self.manager.as_ptr(),
                ptr::null_mut(),
                &mut error.0,
            )
        };
        if let Err(message) = error.Check() {
            eprintln!("Frida Core close failed: {message}");
        }
        drop(error);
        // SAFETY: 所有查询对象已释放，此处归还 manager 的唯一引用后关闭库。
        unsafe {
            Native::g_object_unref(self.manager.as_ptr().cast());
            Native::frida_deinit();
        }
    }
}

unsafe extern "C" fn OnScriptMessage(
    _: *mut Native::Script,
    message: *const c_char,
    data: *mut c_void,
    userData: *mut c_void,
) {
    if message.is_null() || userData.is_null() {
        return;
    }
    let parsed = (|| -> Result<Value, String> {
        // SAFETY: Frida 保证 message 是信号期间有效的 NUL 结尾 JSON。
        let text = unsafe { CStr::from_ptr(message) }
            .to_str()
            .map_err(|error| error.to_string())?;
        serde_json::from_str(text).map_err(|error| error.to_string())
    })();
    let value = match parsed {
        Ok(value) => value,
        Err(error) => {
            let _ = writeln!(
                io::stderr().lock(),
                "Frida script message decoding failed: {error}"
            );
            return;
        }
    };
    // Python Script.on 的消息回调不接收日志和内部 RPC 消息。
    if value["type"] == "log" {
        if let Some(text) = value["payload"].as_str() {
            let result = if value["level"] == "info" {
                writeln!(io::stdout().lock(), "{text}")
            } else {
                writeln!(io::stderr().lock(), "{text}")
            };
            if let Err(error) = result {
                // 原生回调内不因输出流关闭触发 panic。
                let _ = writeln!(io::stderr().lock(), "Frida log output failed: {error}");
            }
        }
        return;
    }
    if value["type"] == "send" && value["payload"][0] == "frida:rpc" {
        return;
    }
    let data = if data.is_null() {
        None
    } else {
        let mut length = 0;
        // SAFETY: Frida 保证 GBytes 及其数据在信号回调期间有效，复制后不再借用原生内存。
        let pointer = unsafe { Native::g_bytes_get_data(data, &mut length) };
        Some(if length == 0 {
            Vec::new()
        } else {
            // SAFETY: 非空 GBytes 提供 length 字节可读数据，长度非零时 pointer 有效。
            unsafe { std::slice::from_raw_parts(pointer, length) }.to_vec()
        })
    };
    // SAFETY: userData 指向 ConnectMessage 交给原生信号持有的 Box<Arc<MessageQueue>>。
    unsafe { &*userData.cast::<Arc<MessageQueue>>() }.Push(ScriptMessage {
        message: value,
        data,
    });
}

unsafe extern "C" fn DestroyMessageQueue(userData: *mut c_void, _: *mut c_void) {
    if !userData.is_null() {
        // SAFETY: userData 由 ConnectMessage 通过 Box::into_raw 建立，且只会销毁一次。
        drop(unsafe { Box::from_raw(userData.cast::<Arc<MessageQueue>>()) });
    }
}

fn ConnectMessage(script: &Object<Native::Script>, messages: Arc<MessageQueue>) {
    let userData = Box::into_raw(Box::new(messages)).cast::<c_void>();
    // SAFETY: script 有效；消息名静态有效；销毁回调接管 userData 的所有权。
    unsafe {
        Native::g_signal_connect_data(
            script.0.as_ptr().cast(),
            c"message".as_ptr(),
            Some(OnScriptMessage),
            userData,
            Some(DestroyMessageQueue),
            0,
        )
    };
}

fn WrapJavaScript(source: &str) -> Result<String, String> {
    let source = serde_json::to_string(source).map_err(|error| error.to_string())?;
    Ok(format!(
        r#"(function () {{
    var initialLogs = [];
    var originalLog = console.log;
    console.log = function () {{
        var args = Array.prototype.slice.call(arguments);
        var logMsg = args.map(function (arg) {{
            return typeof arg === 'object' ? JSON.stringify(arg) : String(arg);
        }}).join(' ');
        initialLogs.push(logMsg);
        originalLog.apply(console, arguments);
    }};
    var scriptResult;
    var scriptError;
    try {{
        scriptResult = eval({source});
    }} catch (error) {{
        scriptError = {{ message: error.toString(), stack: error.stack }};
    }}
    console.log = originalLog;
    send({{
        type: 'execution_receipt',
        result: scriptError ? undefined : (scriptResult !== undefined ? scriptResult.toString() : 'undefined'),
        error: scriptError,
        initial_logs: initialLogs
    }});
}})();"#
    ))
}

fn IsReceipt(message: &Value) -> bool {
    message["type"] == "send" && message["payload"]["type"] == "execution_receipt"
}

fn DecodeReceipt(message: Option<&Value>) -> Result<Value, Failure> {
    let Some(message) = message else {
        return Ok(json!({
            "status": "nodata",
            "message": "Script loaded but sent no initial messages.",
            "initial_logs": []
        }));
    };
    if message["type"] == "error" {
        return Ok(json!({
            "status": "error",
            "error": "Script execution error",
            "details": message.get("description").ok_or("'description'")?,
        }));
    }
    let receipt = &message["payload"];
    if let Some(error) = receipt.get("script_error") {
        return Ok(json!({
            "status": "error",
            "error": "Script execution error",
            "details": error,
        }));
    }
    let hasError = match &receipt["error"] {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(value) => value.as_f64() != Some(0.0),
        Value::String(value) => !value.is_empty(),
        Value::Array(value) => !value.is_empty(),
        Value::Object(value) => !value.is_empty(),
    };
    if hasError {
        return Ok(json!({
            "status": "error",
            "error": receipt["error"].get("message").ok_or("'message'")?,
            "stack": receipt["error"].get("stack").ok_or("'stack'")?,
            "initial_logs": receipt.get("initial_logs").cloned().unwrap_or(json!([])),
        }));
    }
    Ok(json!({
        "status": "success",
        "result": receipt.get("result").ok_or("'result'")?,
        "initial_logs": receipt.get("initial_logs").cloned().unwrap_or(json!([])),
    }))
}

fn FormatSessionMessage(message: ScriptMessage) -> Result<Value, String> {
    let data = message
        .data
        .map(String::from_utf8)
        .transpose()
        .map_err(|error| format!("Error serializing to JSON: {}", error.utf8_error()))?;
    Ok(json!({
        "type": message.message["type"],
        "payload": message.message.get("payload").cloned().unwrap_or(Value::Null),
        "data": data
    }))
}

fn DescribeDevice(device: &Object<Native::Device>) -> Result<Value, String> {
    // SAFETY: device 的引用覆盖全部 getter 调用和借用字符串的复制过程。
    unsafe {
        let id = ReadString(Native::frida_device_get_id(device.0.as_ptr()))?;
        let name = ReadString(Native::frida_device_get_name(device.0.as_ptr()))?;
        let deviceType = match Native::frida_device_get_dtype(device.0.as_ptr()) {
            Native::LocalDevice => "local",
            Native::RemoteDevice => "remote",
            Native::USBDevice => "usb",
            value => return Err(format!("Unknown Frida device type: {value}")),
        };
        Ok(json!({"id": id, "name": name, "type": deviceType}))
    }
}

// SAFETY: pointer 必须指向调用期间有效且以 NUL 结尾的原生字符串。
unsafe fn ReadString(pointer: *const c_char) -> Result<String, String> {
    if pointer.is_null() {
        return Err("Frida returned a null string".into());
    }
    // SAFETY: 调用者保证字符串边界和生命周期，返回值会复制为 Rust 所有的数据。
    unsafe { CStr::from_ptr(pointer) }
        .to_str()
        .map(str::to_owned)
        .map_err(|error| error.to_string())
}
