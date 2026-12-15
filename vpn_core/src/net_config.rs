use std::{
    borrow::Cow,
    format,
    io::Error,
    net::Ipv4Addr,
    process::{Command, Output},
};
use vpn_errors::tun::TunError;

// Assigns a static IPv4 address to a Wintun adapter and checks that it was applied
pub fn set_adapter_ip(
    adapter_identifier: &str,
    ip_addr: Ipv4Addr,
    mask: Ipv4Addr,
) -> Result<(), TunError> {
    let ip_address: String = String::from(ip_addr.to_string());
    let mask: String = mask.to_string();

    //To-Do: Allow for selective arguments through input
    //Static args declaration is dumb
    let output: Result<Output, TunError> = run_netsh(
        adapter_identifier,
        &[
            "interface",
            "ip",
            "set",
            "address",
            adapter_identifier,
            "static",
            &ip_address,
            &mask,
        ],
    );

    let output_result: Output = output?;

    if !output_result.status.success() {
        return Err(config_error(
            adapter_identifier,
            describe_failure(&output_result),
        ));
    }

    verify_ip(adapter_identifier, ip_addr)
}

// Asks Windows which addresses the adapter has and looks for `ip` among them
pub fn verify_ip(adapter: &str, ip_addr: Ipv4Addr) -> Result<(), TunError> {
    let name_adapter: String = format!("name={adapter}");
    let output: Output = run_netsh(
        adapter,
        &["interface", "ipv4", "show", "addresses", &name_adapter],
    )?;

    if !output.status.success() {
        return Err(config_error(adapter, describe_failure(&output)));
    }

    let ip_declared: String = ip_addr.to_string();
    let text: Cow<'_, str> = String::from_utf8_lossy(&output.stdout);
    let ip_found: bool = text
        .split_whitespace()
        .any(|token: &str| token == ip_declared);

    if !ip_found {
        return Err(config_error(
            adapter,
            format!("netsh reported success but {ip_declared} is not on the interface"),
        ));
    }

    return Ok(());
}

// Runs netsh. Fails only if the process could not be started
fn run_netsh(adapter: &str, args: &[&str]) -> Result<Output, TunError> {
    Command::new("netsh")
        .args(args)
        .output()
        .map_err(|e: Error| TunError::IpConfigFailed {
            adapter: (adapter.to_string()),
            motive: e.to_string(),
        })
}

/// Builds a readable reason from the exit code plus whatever netsh printed.
/// netsh often writes its errors to stdout, so both streams are used.
fn describe_failure(output: &Output) -> String {
    let stdout: Cow<'_, str> = String::from_utf8_lossy(&output.stdout);
    let stderr: Cow<'_, str> = String::from_utf8_lossy(&output.stderr);

    let message: Vec<&str> = [stderr.trim(), stdout.trim()]
        .into_iter()
        .filter(|s: &&str| !s.is_empty())
        .collect();

    let code: String = output
        .status
        .code()
        .map_or_else(|| "unknown".to_string(), |c| c.to_string());

    if message.is_empty() {
        format!("netsh exited with code {code}")
    } else {
        format!("netsh exited with code {code}: {}", message.join(" | "))
    }
}

fn config_error(adapter: &str, reason: String) -> TunError {
    TunError::IpConfigFailed {
        adapter: adapter.to_string(),
        motive: reason,
    }
}
