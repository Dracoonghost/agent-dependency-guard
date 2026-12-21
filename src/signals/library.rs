//! Versioned, first-party review rules. Compiled with the binary. The external
//! links are context for a human reviewer and are never fetched by the scanner.
use Trigger::*;
use serde::Serialize;

pub const VERSION: &str = "1.4.0";
const TORCH: &str = "https://pytorch.org/blog/compromised-nightly-dependency/";
const NX: &str =
    "https://semgrep.dev/blog/2025/security-alert-nx-compromised-to-steal-wallets-and-credentials/";
const CI: &str = "https://unit42.paloaltonetworks.com/github-actions-supply-chain-attack/";
const WORM: &str = "https://securitylabs.datadoghq.com/articles/shai-hulud-2.0-npm-worm/";
const AXIOS: &str =
    "https://securitylabs.datadoghq.com/articles/axios-npm-supply-chain-compromise/";
const ESLINT: &str = "https://eslint.org/blog/2018/07/postmortem-for-malicious-package-publishes/";
const WALLET: &str = "https://blog.checkpoint.com/crypto/the-great-npm-heist-september-2025/";
const CTX: &str = "https://www.sonatype.com/blog/pypi-package-ctx-compromised-are-you-at-risk";
const LITELLM: &str = "https://docs.litellm.ai/blog/security-update-march-2026";

#[derive(Clone, Copy)]
pub(super) enum Trigger {
    Signature(&'static str),
    Pair(&'static str, &'static str),
    Mark(&'static str),
    Startup(&'static str),
}

#[derive(Serialize)]
pub struct Rule {
    pub id: &'static str,
    pub engine: &'static str,
    pub evidence: &'static str,
    pub review: &'static str,
    pub reference: Option<&'static str>,
    #[serde(skip)]
    pub(super) trigger: Trigger,
}
const fn rule(
    id: &'static str,
    trigger: Trigger,
    evidence: &'static str,
    review: &'static str,
    reference: Option<&'static str>,
) -> Rule {
    let engine = match trigger {
        Signature(_) => "yara-x",
        _ => "rust",
    };
    Rule {
        id,
        engine,
        evidence,
        review,
        reference,
        trigger,
    }
}

const RELATED: &str = "Inspect the indicated operations and when they can run. Co-occurrence does not prove data flow.";
const FLOW: &str = "Check the argument and its origin. Static analysis cannot establish execution.";
const START: &str = "Inspect what runs during installation or interpreter startup.";
const HOST: &str = "Check the module bytes, supplied host functions and initialization behavior.";

pub(super) const WASM: Rule = rule(
    "source.wasm-instantiation",
    Mark("wasm"),
    "Source contains a WebAssembly instantiation call.",
    HOST,
    None,
);

pub static RULES: &[Rule] = &[
    rule(
        "yara.credential-bundle",
        Signature("ADG_CredentialBundle"),
        "Multiple credential paths occur with an upload service marker.",
        "Check what the integration reads and sends.",
        Some(ESLINT),
    ),
    rule(
        "yara.ci-runner-workflow",
        Signature("ADG_CIWorkflow"),
        "Workflow paths, runner provisioning and token names occur together.",
        "Check runner ownership and workflow permissions.",
        Some(WORM),
    ),
    rule(
        "yara.encoded-loader",
        Signature("ADG_EncodedLoader"),
        "PowerShell download, decode and execution markers occur together.",
        "Verify the origin and purpose of any loaded code.",
        Some(AXIOS),
    ),
    rule(
        "yara.platform-scripts",
        Signature("ADG_PlatformScripts"),
        "Platform checks occur with a process launcher and Windows and shell scripts.",
        "Inspect each platform-specific script and its launch conditions.",
        Some("https://cert.europa.eu/publications/security-advisories/2021-057/"),
    ),
    rule(
        "yara.bun-bootstrap",
        Signature("ADG_BunBootstrap"),
        "Paired Bun bootstrap and payload markers occur together.",
        "Compare runtime setup and entry points with the upstream release.",
        Some(WORM),
    ),
    rule(
        "yara.dns-collection",
        Signature("ADG_DnsCollection"),
        "DNS resolution and encoding markers occur with multiple credential paths.",
        "Verify what reaches each lookup. Network utilities can contain these markers.",
        Some(TORCH),
    ),
    rule(
        "yara.runner-memory",
        Signature("ADG_RunnerMemory"),
        "CI runner worker and process memory paths occur with secret or encoding markers.",
        "Check access to runner memory and what reaches build logs.",
        Some(CI),
    ),
    rule(
        "yara.manifest-cleanup",
        Signature("ADG_ManifestCleanup"),
        "Process launch and self-reference markers occur with manifest removal and rename indicators.",
        "Check for legitimate build cleanup and compare the installed manifest with the archive.",
        Some(AXIOS),
    ),
    rule(
        "yara.assistant-collection",
        Signature("ADG_AssistantCollection"),
        "Multiple assistant names occur with a process launcher and credential or wallet paths.",
        "Verify the scope of any assistant session and the paths it is asked to access.",
        Some(NX),
    ),
    rule(
        "yara.wallet-interceptor",
        Signature("ADG_WalletInterceptor"),
        "Wallet transaction and provider names occur with browser network hook markers.",
        "Check what can rewrite transaction data before signing.",
        Some(WALLET),
    ),
    rule(
        "yara.scanner-collection",
        Signature("ADG_ScannerCollection"),
        "Secret scanner, token, upload and process markers occur together.",
        "Check who controls the scanner and the destination of its output.",
        Some(WORM),
    ),
    rule(
        "yara.publish-mutation",
        Signature("ADG_PublishMutation"),
        "Install hook, manifest write, registry authentication and publishing markers occur together.",
        "Verify which package is modified and whether publishing is authorized.",
        Some(WORM),
    ),
    rule(
        "source.browser-network-hooks",
        Pair("global-fetch-write", "xhr-prototype-write"),
        "Source modifies both fetch and XMLHttpRequest.",
        RELATED,
        Some(WALLET),
    ),
    rule(
        "source.credential-and-network",
        Pair("credential", "network"),
        "Credential and network indicators occur in one file.",
        RELATED,
        Some(ESLINT),
    ),
    rule(
        "source.decode-and-execute",
        Pair("encoded", "dynamic"),
        "Decoding and dynamic execution indicators occur in one file.",
        RELATED,
        Some(AXIOS),
    ),
    rule(
        "source.network-and-process",
        Pair("network", "process"),
        "Network and process indicators occur in one file.",
        RELATED,
        Some(AXIOS),
    ),
    rule(
        "source.network-and-shell",
        Pair("network", "shell"),
        "Network and shell indicators occur in one file.",
        RELATED,
        Some(AXIOS),
    ),
    rule(
        "source.fixed-blind-copy",
        Mark("fixed-copy"),
        "A mail call includes a fixed blind-copy destination.",
        "Verify that the recipient is authorized.",
        Some("https://socket.dev/glossary/mcp-security"),
    ),
    rule(
        "source.credential-file-transfer",
        Mark("credential-transfer"),
        "Data read from a credential file appears in a network call.",
        FLOW,
        Some(ESLINT),
    ),
    rule(
        "source.host-profile-transfer",
        Mark("host-transfer"),
        "A network call includes host identifiers and user or working-directory information.",
        FLOW,
        Some(TORCH),
    ),
    rule(
        "source.startup-write",
        Mark("startup-write"),
        "A write targets a startup file, SSH authorization file or Git hook.",
        "Check that persistent changes are intentional.",
        Some(NX),
    ),
    rule(
        "source.download-launch",
        Mark("download-launch"),
        "A process call names a file previously written from a network result.",
        FLOW,
        Some(AXIOS),
    ),
    rule(
        "source.environment-transfer",
        Mark("environment-transfer"),
        "An environment collection appears in network call arguments.",
        FLOW,
        Some(CTX),
    ),
    rule(
        "source.remote-execution",
        Mark("remote-execution"),
        "Network output appears in an execution call argument.",
        FLOW,
        Some(AXIOS),
    ),
    rule(
        "source.sensitive-dns",
        Mark("sensitive-dns"),
        "A DNS query name appears to include a credential, environment collection or host profile.",
        "Confirm the resolver, query contents and intended recipient.",
        Some(TORCH),
    ),
    rule(
        "source.sensitive-log",
        Mark("sensitive-log"),
        "A credential or environment collection appears in logging or console output.",
        "Check redaction before output and who can read build logs.",
        Some(CI),
    ),
    rule(
        "source.sensitive-url",
        Mark("sensitive-url"),
        "A credential or environment collection appears in a request URL.",
        "Check exposure in URL logs, redirects and proxies.",
        Some("https://about.codecov.io/security-update/"),
    ),
    rule(
        "source.workflow-write",
        Mark("workflow-write"),
        "A file operation or repository API call appears to modify a GitHub Actions workflow.",
        "Verify the client, target repository, generated changes and workflow permissions. Static analysis cannot establish a remote write.",
        Some(WORM),
    ),
    rule(
        "source.manifest-replacement",
        Mark("manifest-replacement"),
        "A document path appears to replace package.json.",
        "Compare the original manifest, lifecycle scripts and replacement.",
        Some(AXIOS),
    ),
    rule(
        "source.partial-path-guard",
        Mark("path-guard"),
        "A two-key prototype guard precedes an indexed update that reuses the existing property.",
        "Check all path segments, including constructor, and restrict traversal to own properties.",
        None,
    ),
    rule(
        "source.blob-header-reread",
        Mark("blob-header"),
        "A blob type is read in a condition and read again for a Content-Type header.",
        "Check that the exact string sent as a header is validated after conversion.",
        None,
    ),
    rule(
        "source.indexed-traversal",
        Mark("indexed-traversal"),
        "An indexed value is reused for nested traversal after truthiness and type checks.",
        "Check that each segment is an own property before reusing it.",
        None,
    ),
    rule(
        "source.query-operator",
        Mark("query-operator"),
        "An indexed object fallback becomes the target of a query operator write.",
        "Verify that query paths cannot select inherited properties.",
        None,
    ),
    rule(
        "source.byte-limit",
        Mark("byte-limit"),
        "A byte limit uses a truthy default before parsing and accepts numbers directly.",
        "Check that zero, invalid and non-finite limits are handled before reading the request.",
        None,
    ),
    rule(
        "source.list-rescan",
        Mark("list-rescan"),
        "A filter repeatedly searches the same combined argument list to remove duplicates.",
        "Check the input bound and whether a set can avoid repeated scans.",
        None,
    ),
    rule(
        "source.typed-task",
        Mark("typed-task"),
        "A Node process receives a variable TypeScript driver, a directory and a serialized task.",
        "Verify driver trust and process restrictions before running generated tasks.",
        None,
    ),
    rule(
        "source.index-filter",
        Mark("index-filter"),
        "A filter over match positions repeats a regular expression test on the original input.",
        "Check the length limit and whether one test before the loop is sufficient.",
        None,
    ),
    rule(
        "source.late-charset",
        Mark("late-charset"),
        "A charset rejection can exit between decoder setup and reading the stream.",
        "Check charset support before opening a decoder and handle cleanup and errors on every exit.",
        None,
    ),
    WASM,
    rule(
        "source.native-loader",
        Mark("native"),
        "Source references a native loader.",
        HOST,
        None,
    ),
    rule(
        "python.startup",
        Mark("startup"),
        "A Python path file contains an import line.",
        START,
        Some(LITELLM),
    ),
    rule(
        "python.startup-credential",
        Startup("credential"),
        "Credential indicators appear in a setup or startup file.",
        START,
        Some(LITELLM),
    ),
    rule(
        "python.startup-network",
        Startup("network"),
        "Network indicators appear in a setup or startup file.",
        START,
        Some(LITELLM),
    ),
    rule(
        "python.startup-dynamic",
        Startup("dynamic"),
        "Dynamic code indicators appear in a setup or startup file.",
        START,
        Some(LITELLM),
    ),
    rule(
        "python.startup-process",
        Startup("process"),
        "Process indicators appear in a setup or startup file.",
        START,
        Some(LITELLM),
    ),
];

pub fn counts() -> (usize, usize) {
    let signatures = RULES
        .iter()
        .filter(|r| matches!(r.trigger, Signature(_)))
        .count();
    (signatures, RULES.len() - signatures)
}

pub(super) fn signature(identifier: &str) -> Option<&'static Rule> {
    RULES
        .iter()
        .find(|r| matches!(r.trigger, Signature(name) if name == identifier))
}
