// 下载最新官方 Frida Core 开发包，并配置 Windows 静态链接。
#![allow(non_snake_case, non_upper_case_globals)]

use std::{
    env,
    error::Error,
    fs, io,
    path::PathBuf,
    process::{Command, Output},
};

fn Run(command: &mut Command) -> io::Result<Output> {
    let output = command.output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "{} failed: {}",
            command.get_program().to_string_lossy(),
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(output)
}

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed=Build.rs");
    if env::var("TARGET")? != "x86_64-pc-windows-msvc" {
        return Err("FridaMcp requires x86_64-pc-windows-msvc".into());
    }

    let output = Run(Command::new("curl").args([
        "-fsSLI",
        "--max-time",
        "30",
        "-o",
        "NUL",
        "-w",
        "%{url_effective}",
        "https://github.com/frida/frida/releases/latest",
    ]))?;
    let url = String::from_utf8(output.stdout)?;
    let version = url
        .trim()
        .rsplit_once("/tag/")
        .map(|(_, version)| version)
        .filter(|version| {
            !version.is_empty()
                && version
                    .bytes()
                    .all(|character| character.is_ascii_digit() || character == b'.')
        })
        .ok_or("Cannot resolve latest Frida release")?;
    println!("cargo:warning=Frida Core latest release: {version}");

    let devkit = PathBuf::from(env::var_os("OUT_DIR").ok_or("Missing OUT_DIR")?)
        .join("frida-core")
        .join(version);
    if !devkit.join("frida-core.lib").is_file() || !devkit.join("frida-core.h").is_file() {
        fs::create_dir_all(&devkit)?;
        let archive = devkit.join("devkit.tar.xz");
        let downloadURL = format!(
            "https://github.com/frida/frida/releases/download/{version}/frida-core-devkit-{version}-windows-x86_64.tar.xz"
        );
        Run(Command::new("curl")
            .args(["-fsSL", "--max-time", "120", "-o"])
            .arg(&archive)
            .arg(downloadURL))?;
        Run(Command::new("tar")
            .arg("-xf")
            .arg(&archive)
            .arg("-C")
            .arg(&devkit))?;
        fs::remove_file(archive)?;
    }

    println!("cargo:rustc-link-search=native={}", devkit.display());
    println!("cargo:rustc-link-lib=static=frida-core");
    println!("cargo:rustc-link-arg-bin=FridaMcp=/NOEXP");
    println!("cargo:rustc-link-arg-bin=FridaMcp=/NOIMPLIB");
    println!("cargo:rustc-link-arg-bin=FridaMcp=/MANIFEST:EMBED");
    println!("cargo:rustc-link-arg-bin=FridaMcp=/MANIFESTUAC:level='requireAdministrator'");
    if env::var("PROFILE")? == "release" {
        println!("cargo:rustc-link-arg-bin=FridaMcp=/DEBUG:NONE");
    }
    for library in [
        "advapi32", "crypt32", "dnsapi", "gdi32", "iphlpapi", "kernel32", "ole32", "psapi",
        "secur32", "shell32", "shlwapi", "user32", "winmm", "ws2_32", "setupapi",
    ] {
        println!("cargo:rustc-link-lib={library}");
    }
    Ok(())
}
