// 用官方 MCP SDK 声明工具与资源，协议握手和传输消息由 SDK 处理。
use crate::{
    Configuration,
    Frida::{Frida, Query},
};
use rmcp::{
    ErrorData, RoleServer, ServerHandler,
    handler::{
        server::router::tool::ToolRouter, server::tool::ToolCallContext,
        server::wrapper::Parameters,
    },
    model::*,
    schemars,
    service::RequestContext,
    tool, tool_handler, tool_router,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

fn OutputSchema(toolName: &str, list: bool) -> Arc<JsonObject> {
    let item = json!({"type": "object", "additionalProperties": true});
    let mut result = if list {
        json!({"type": "array", "items": item})
    } else {
        item
    };
    result["title"] = "Result".into();
    Arc::new(JsonObject::from_iter([
        ("type".into(), "object".into()),
        ("title".into(), format!("{toolName}Output").into()),
        ("properties".into(), json!({"result": result})),
        ("required".into(), json!(["result"])),
    ]))
}

fn ProcessControlSchema(description: &str) -> Arc<JsonObject> {
    let mut schema = rmcp::handler::server::common::schema_for_input::<ProcessControlArgs>()
        .expect("ProcessControlArgs must generate an object schema");
    Arc::make_mut(&mut schema)["properties"]["pid"]["description"] = description.into();
    schema
}

#[derive(Deserialize, schemars::JsonSchema)]
struct DeviceArgs {
    #[serde(rename = "device_id", default)]
    #[schemars(
        description = "Optional ID of the device to enumerate processes from. Uses USB device if not specified."
    )]
    deviceID: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct RequiredDeviceArgs {
    #[serde(rename = "device_id")]
    #[schemars(description = "The ID of the device to get")]
    deviceID: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct ProcessArgs {
    #[schemars(
        description = "The name (or part of the name) of the process to find. Case-insensitive."
    )]
    name: String,
    #[serde(rename = "device_id", default)]
    #[schemars(
        description = "Optional ID of the device to search the process on. Uses USB device if not specified."
    )]
    deviceID: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct ProcessControlArgs {
    pid: u32,
    #[serde(rename = "device_id", default)]
    #[schemars(
        description = "Optional ID of the device where the process is running. Uses USB device if not specified."
    )]
    deviceID: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct SpawnArgs {
    #[schemars(description = "The program or application identifier to spawn.")]
    program: String,
    #[serde(default)]
    #[schemars(description = "Optional list of arguments for the program.")]
    args: Option<Vec<String>>,
    #[serde(rename = "device_id", default)]
    #[schemars(
        description = "Optional ID of the device where the program should be spawned. Uses USB device if not specified."
    )]
    deviceID: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct CreateSessionArgs {
    #[serde(rename = "process_id")]
    #[schemars(
        description = "The ID of the process to attach to for creating an interactive session."
    )]
    processID: u32,
    #[serde(rename = "device_id", default)]
    #[schemars(
        description = "Optional ID of the device where the process is running. Uses USB device if not specified."
    )]
    deviceID: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct ExecuteSessionArgs {
    #[serde(rename = "session_id")]
    #[schemars(
        description = "The unique identifier of the active Frida session. This ID is obtained when the session is first created."
    )]
    sessionID: String,
    #[serde(rename = "javascript_code")]
    #[schemars(
        description = "A string containing the JavaScript code to be executed in the target process's context. The script can use Frida's JavaScript API (e.g., Interceptor, Memory, Module, rpc)."
    )]
    javascriptCode: String,
    #[serde(rename = "keep_alive", default)]
    #[schemars(
        description = "A boolean flag indicating whether the script should remain loaded in the target process after its initial execution. If False (default), the script is unloaded after initial run. If True, it persists for hooks/RPC and messages are retrieved via get_session_messages. Note: With keep_alive=True, JavaScript code should manage log volume (limits, deduplication) to prevent too many messages."
    )]
    keepAlive: bool,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct SessionMessagesArgs {
    #[serde(rename = "session_id")]
    #[schemars(description = "The ID of the session to retrieve messages from.")]
    sessionID: String,
}

#[derive(Clone)]
pub struct Server {
    frida: Frida,
    toolRouter: ToolRouter<Self>,
}

#[tool_router]
impl Server {
    pub fn New(frida: Frida) -> Self {
        Self {
            frida,
            toolRouter: Self::tool_router(),
        }
    }

    async fn Call(&self, query: Query) -> CallToolResult {
        // FastMCP 对参考源码中的裸 dict 不生成结构化结果，typing.Dict 和 List 则包装到 result。
        let structuredOutput = !matches!(&query, Query::FindProcess { .. } | Query::Attach { .. });
        match self.frida.Execute(query).await {
            Ok(value) => {
                let entries = if let Value::Array(entries) = &value {
                    entries.iter().collect::<Vec<_>>()
                } else {
                    vec![&value]
                };
                let content = entries
                    .into_iter()
                    .map(|entry| serde_json::to_string_pretty(entry).map(ContentBlock::text))
                    .collect::<Result<Vec<_>, _>>();
                let content = match content {
                    Ok(content) => content,
                    Err(error) => {
                        return CallToolResult::error(vec![ContentBlock::text(error.to_string())]);
                    }
                };
                let mut result = CallToolResult::success(content);
                result.structured_content = structuredOutput.then(|| json!({"result": value}));
                result
            }
            Err(error) => CallToolResult::error(vec![ContentBlock::text(error)]),
        }
    }

    #[tool(
        name = "enumerate_devices",
        output_schema = OutputSchema("enumerate_devices", true),
        description = "List all devices connected to the system.\n\nReturns:\n    A list of device information dictionaries containing:\n    - id: Device ID\n    - name: Device name\n    - type: Device type"
    )]
    async fn EnumerateDevices(&self) -> CallToolResult {
        self.Call(Query::Devices).await
    }

    #[tool(
        name = "get_local_device",
        output_schema = OutputSchema("get_local_device", false),
        description = "Get the local device.\n\nReturns:\n    Information about the local device"
    )]
    async fn GetLocalDevice(&self) -> CallToolResult {
        self.Call(Query::Device {
            ID: None,
            Local: true,
        })
        .await
    }

    #[tool(
        name = "get_usb_device",
        output_schema = OutputSchema("get_usb_device", false),
        description = "Get the USB device connected to the system.\n\nReturns:\n    Information about the USB device"
    )]
    async fn GetUSBDevice(&self) -> CallToolResult {
        self.Call(Query::Device {
            ID: None,
            Local: false,
        })
        .await
    }

    #[tool(
        name = "get_device",
        output_schema = OutputSchema("get_device", false),
        description = "Get a device by its ID.\n\nReturns:\n    Information about the device"
    )]
    async fn GetDevice(
        &self,
        Parameters(arguments): Parameters<RequiredDeviceArgs>,
    ) -> CallToolResult {
        self.Call(Query::Device {
            ID: Some(arguments.deviceID),
            Local: false,
        })
        .await
    }

    #[tool(
        name = "enumerate_processes",
        output_schema = OutputSchema("enumerate_processes", true),
        description = "List all processes running on the system.\n\nReturns:\n    A list of process information dictionaries containing:\n    - pid: Process ID\n    - name: Process name"
    )]
    async fn EnumerateProcesses(
        &self,
        Parameters(arguments): Parameters<DeviceArgs>,
    ) -> CallToolResult {
        self.Call(Query::Processes {
            DeviceID: arguments.deviceID,
        })
        .await
    }

    #[tool(name = "get_process_by_name", description = "Find a process by name.")]
    async fn GetProcessByName(
        &self,
        Parameters(arguments): Parameters<ProcessArgs>,
    ) -> CallToolResult {
        self.Call(Query::FindProcess {
            Name: arguments.name,
            DeviceID: arguments.deviceID,
        })
        .await
    }

    #[tool(
        name = "attach_to_process",
        input_schema = ProcessControlSchema("The ID of the process to attach to."),
        description = "Attach to a process by ID."
    )]
    async fn AttachToProcess(
        &self,
        Parameters(arguments): Parameters<ProcessControlArgs>,
    ) -> CallToolResult {
        self.Call(Query::Attach {
            PID: arguments.pid,
            DeviceID: arguments.deviceID,
        })
        .await
    }

    #[tool(
        name = "spawn_process",
        output_schema = OutputSchema("spawn_process", false),
        description = "Spawn a program.\n\nReturns:\n    Information about the spawned process"
    )]
    async fn SpawnProcess(&self, Parameters(arguments): Parameters<SpawnArgs>) -> CallToolResult {
        self.Call(Query::Spawn {
            Program: arguments.program,
            Arguments: arguments.args.unwrap_or_default(),
            DeviceID: arguments.deviceID,
        })
        .await
    }

    #[tool(
        name = "resume_process",
        input_schema = ProcessControlSchema("The ID of the process to resume."),
        output_schema = OutputSchema("resume_process", false),
        description = "Resume a process by ID.\n\nReturns:\n    Status information"
    )]
    async fn ResumeProcess(
        &self,
        Parameters(arguments): Parameters<ProcessControlArgs>,
    ) -> CallToolResult {
        self.Call(Query::Resume {
            PID: arguments.pid,
            DeviceID: arguments.deviceID,
        })
        .await
    }

    #[tool(
        name = "kill_process",
        input_schema = ProcessControlSchema("The ID of the process to kill."),
        output_schema = OutputSchema("kill_process", false),
        description = "Kill a process by ID.\n\nReturns:\n    Status information"
    )]
    async fn KillProcess(
        &self,
        Parameters(arguments): Parameters<ProcessControlArgs>,
    ) -> CallToolResult {
        self.Call(Query::Kill {
            PID: arguments.pid,
            DeviceID: arguments.deviceID,
        })
        .await
    }

    #[tool(
        name = "create_interactive_session",
        output_schema = OutputSchema("create_interactive_session", false),
        description = "Create an interactive REPL-like session with a process.\n\nThis returns a session ID that can be used with execute_in_session to run commands.\n\nReturns:\n    Information about the created session"
    )]
    async fn CreateInteractiveSession(
        &self,
        Parameters(arguments): Parameters<CreateSessionArgs>,
    ) -> CallToolResult {
        self.Call(Query::CreateSession {
            PID: arguments.processID,
            DeviceID: arguments.deviceID,
        })
        .await
    }

    #[tool(
        name = "execute_in_session",
        output_schema = OutputSchema("execute_in_session", false),
        description = "Execute JavaScript code within an existing interactive Frida session.\n\nThis tool allows for dynamic scripting against a process previously attached to\nvia `create_interactive_session`."
    )]
    async fn ExecuteInSession(
        &self,
        Parameters(arguments): Parameters<ExecuteSessionArgs>,
    ) -> CallToolResult {
        self.Call(Query::ExecuteSession {
            SessionID: arguments.sessionID,
            Source: arguments.javascriptCode,
            KeepAlive: arguments.keepAlive,
        })
        .await
    }

    #[tool(
        name = "get_session_messages",
        output_schema = OutputSchema("get_session_messages", false),
        description = "Retrieve and clear messages sent by persistent scripts in a session.\n\nReturns:\n    A list of messages captured since the last call, or an error if the session is not found."
    )]
    async fn GetSessionMessages(
        &self,
        Parameters(arguments): Parameters<SessionMessagesArgs>,
    ) -> CallToolResult {
        self.Call(Query::SessionMessages {
            SessionID: arguments.sessionID,
        })
        .await
    }
}

#[tool_handler(router = self.toolRouter)]
impl ServerHandler for Server {
    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let context = ToolCallContext::new(self, request, context);
        Ok(match self.toolRouter.call(context).await {
            Ok(response) => response,
            Err(error) => CallToolResult::error(vec![ContentBlock::text(error.message)]).into(),
        })
    }

    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let order = [
            "enumerate_processes",
            "enumerate_devices",
            "get_device",
            "get_usb_device",
            "get_local_device",
            "get_process_by_name",
            "attach_to_process",
            "spawn_process",
            "resume_process",
            "kill_process",
            "create_interactive_session",
            "execute_in_session",
            "get_session_messages",
        ];
        Ok(ListToolsResult {
            tools: order
                .into_iter()
                .map(|name| {
                    self.toolRouter
                        .get(name)
                        .expect("The tool registration order must contain registered tools")
                        .clone()
                })
                .collect(),
            ..Default::default()
        })
    }

    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_resources()
                .build(),
        )
        .with_server_info(Implementation::new(
            Configuration::ServerName,
            Configuration::ServerVersion,
        ))
    }

    async fn list_resources(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, ErrorData> {
        Ok(ListResourcesResult {
            resources: vec![
                Resource::new("frida://version", "get_version")
                    .with_description("Get the Frida version.")
                    .with_mime_type("text/plain"),
                Resource::new("frida://processes", "get_processes_resource")
                    .with_description(
                        "Get a list of all processes from the USB device as a readable string.",
                    )
                    .with_mime_type("text/plain"),
                Resource::new("frida://devices", "get_devices_resource")
                    .with_description("Get a list of all devices as a readable string.")
                    .with_mime_type("text/plain"),
            ],
            ..Default::default()
        })
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, ErrorData> {
        // 版本依赖: FastMCP 1.30 将资源异常映射为 JSON-RPC code 0。
        let query = match request.uri.as_str() {
            "frida://version" => Query::Version,
            "frida://devices" => Query::Devices,
            "frida://processes" => Query::Processes { DeviceID: None },
            _ => {
                return Err(ErrorData::new(
                    ErrorCode(0),
                    format!("Unknown resource: {}", request.uri),
                    None,
                ));
            }
        };
        let resourceError = |error: &str| {
            ErrorData::new(
                ErrorCode(0),
                format!("Error reading resource {}: {error}", request.uri),
                None,
            )
        };
        let value = self
            .frida
            .Execute(query)
            .await
            .map_err(|error| resourceError(&error))?;
        let text = if let Value::String(version) = value {
            version
        } else {
            let entries = value
                .as_array()
                .ok_or_else(|| resourceError("Invalid Frida list"))?;
            let mut lines = Vec::new();
            for entry in entries {
                let name = entry["name"]
                    .as_str()
                    .ok_or_else(|| resourceError("Invalid Frida name"))?;
                let line = if request.uri == "frida://devices" {
                    let id = entry["id"]
                        .as_str()
                        .ok_or_else(|| resourceError("Invalid device ID"))?;
                    let deviceType = entry["type"]
                        .as_str()
                        .ok_or_else(|| resourceError("Invalid device type"))?;
                    format!("ID: {id}, Name: {name}, Type: {deviceType}")
                } else {
                    format!("PID: {}, Name: {name}", entry["pid"])
                };
                lines.push(line);
            }
            lines.join("\n")
        };
        Ok(ReadResourceResult::new(vec![ResourceContents::text(text, request.uri)]).into())
    }
}
