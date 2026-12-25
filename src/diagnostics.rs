use adg::{Policy, Report, sources::Sources};
use anyhow::Result;
use std::path::PathBuf;

pub fn run(
    p: &Policy,
    custom: bool,
    cache: Option<PathBuf>,
    doctor: bool,
    json: bool,
) -> Result<u8> {
    let cache_state = match cache {
        None => "disabled",
        Some(dir) => {
            if Sources::new(false, Some(dir)).is_ok() {
                "available"
            } else {
                "invalid"
            }
        }
    };
    let policy = if custom { "explicit" } else { "built-in" };
    let fingerprint = Report::new(p, 0).policy_sha256;
    let demo = if doctor {
        Some(crate::demo::cases().is_ok())
    } else {
        None
    };
    let (signatures, rust) = adg::signals::library::counts();
    let version = adg::signals::library::VERSION;
    let yara = doctor.then(adg::signals::signature_self_test);
    let ok = cache_state != "invalid" && demo != Some(false) && yara != Some(false);
    if json {
        println!(
            "{}",
            serde_json::json!({"version":env!("CARGO_PKG_VERSION"),"platform":std::env::consts::OS,
 "policy":policy,"policy_sha256":fingerprint,"rules":p.rules.len(),"protected":p.owners.len(),"shared":p.shared.len(),
 "require_advisories":p.require_advisories,"max_age_seconds":p.max_age_seconds,"cache":cache_state,
 "threat_library":{"version":version,"yara_x":signatures,"rust":rust},
 "offline":true,"mcp_compiled":cfg!(feature="mcp"),"self_test":demo,"yara_x_self_test":yara,"ok":ok,"install_authorized":false})
        );
    } else {
        println!(
            "ADG {} · {} · offline inspection only",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS
        );
        println!(
            "Policy {policy} · {} protected imports · {} shared namespaces",
            p.owners.len(),
            p.shared.len()
        );
        println!("Threat library {version} · {signatures} YARA-X · {rust} Rust");
        println!("Community rules enabled: {}", p.rules.len());
        println!("Policy SHA-256 {fingerprint}");
        println!(
            "Advisories {} · age limit {}s · cache {cache_state}",
            if p.require_advisories {
                "required"
            } else {
                "optional"
            },
            p.max_age_seconds
        );
        if cache_state == "invalid" {
            println!("Use an existing private directory with mode 0700 or omit --cache.");
        }
        if cache_state == "disabled" && p.require_advisories {
            println!(
                "Version checks need fresh cached advisories. Missing required evidence returns UNKNOWN unless blocked."
            );
        }
        println!("MCP support compiled in: {}", cfg!(feature = "mcp"));
        if let Some(passed) = yara {
            println!(
                "{}   Embedded YARA-X match and reset",
                if passed { "PASS" } else { "FAIL" }
            );
        }
        match demo {
            Some(true) => {
                println!("PASS   Offline demo and temporary storage");
                if ok {
                    println!(
                        "Try adg demo for an example or run adg in your project to discover inputs."
                    );
                }
            }
            Some(false) => println!("FAIL   Check temporary directory access and run adg demo."),
            None => println!("Run adg doctor to test the scanner."),
        }
    }
    Ok(if ok { 0 } else { 2 })
}
