// 解析监听参数并运行 Frida MCP HTTP 服务。
#![allow(non_snake_case, non_upper_case_globals)]

mod Configuration;
mod Frida;
mod MCP;
mod Native;
mod Transport;

use clap::Parser;
use std::{error::Error, io};

#[derive(Parser)]
#[command(
    name = "FridaMcp",
    version,
    about = "Native Frida instrumentation MCP HTTP server"
)]
struct Arguments {
    #[arg(long, default_value = "0.0.0.0")]
    host: String,
    #[arg(long, default_value_t = Configuration::DefaultPort, value_parser = clap::value_parser!(u16).range(1..))]
    port: u16,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let arguments = Arguments::parse();
    let (frida, worker) = Frida::Frida::Start()?;
    let server = MCP::Server::New(frida);
    let result = Transport::RunHTTP(server, arguments.host, arguments.port).await;
    let workerResult = tokio::task::spawn_blocking(move || worker.join())
        .await?
        .map_err(|_| io::Error::other("Frida worker panicked"))?
        .map_err(io::Error::other);
    result?;
    workerResult?;
    Ok(())
}
