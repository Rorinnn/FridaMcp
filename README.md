# FridaMcp

Windows x64 原生 Rust Frida MCP 服务，支持带 Bearer Token 的 Streamable HTTP，提供十三个工具和三个资源。

## 构建

```powershell
.\build.ps1
```

自动编译并使用 UPX 压缩，发布时只需 `target/release/FridaMcp.exe`。

## 启动

双击 `FridaMcp.exe`，确认 UAC 提权后启动，默认监听 `0.0.0.0:18779`，可用 `--host` 和 `--port` 修改。

客户端连接 `http://服务器IP:18779/mcp`，携带 `Authorization: Bearer <Token>`。Token 在启动时的控制台中显示。

虚拟机连接需放行监听端口；使用 NAT 转发时，内外端口保持一致。

## MCP 工具

| 工具 | 参数 | 返回 |
| --- | --- | --- |
| `enumerate_devices` | 无 | 设备的 `id`、`name`、`type` |
| `get_device` | `device_id` | 指定设备 |
| `get_local_device` | 无 | 运行服务器的设备 |
| `get_usb_device` | 无 | USB 设备 |
| `enumerate_processes` | 可选 `device_id` | 进程的 `pid`、`name` |
| `get_process_by_name` | `name`，可选 `device_id` | 首个名称匹配项，忽略大小写 |
| `attach_to_process` | `pid`，可选 `device_id` | 附加状态 |
| `spawn_process` | `program`，可选 `args`、`device_id` | 挂起进程的 `pid` |
| `resume_process` | `pid`，可选 `device_id` | 恢复状态 |
| `kill_process` | `pid`，可选 `device_id` | 结束状态 |
| `create_interactive_session` | `process_id`，可选 `device_id` | 持久会话的 `session_id` |
| `execute_in_session` | `session_id`、`javascript_code`，可选 `keep_alive` | 执行结果、日志和脚本状态 |
| `get_session_messages` | `session_id` | 自上次读取以来的异步消息 |

省略 `device_id` 时选择 USB 设备；传入 `"local"` 时选择运行服务的 Windows 主机。

`execute_in_session` 默认在执行后卸载脚本。传入 `keep_alive: true` 可保持运行，通过 `get_session_messages` 读取并清空消息队列。

## 资源

- `frida://version`：Frida 版本。
- `frida://devices`：设备列表。
- `frida://processes`：USB 设备上的进程列表。
