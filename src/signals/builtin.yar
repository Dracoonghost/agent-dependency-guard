// ADG offline signatures, library 1.4.0. No includes, modules, or actions.
// Findings are reasons for review. Do not infer execution from a byte match.
rule ADG_CredentialBundle {
    strings:
        $file1 = ".aws/credentials" ascii wide
        $file2 = ".npmrc" ascii wide
        $file3 = ".git-credentials" ascii wide
        $file4 = ".pypirc" ascii wide
        $file5 = ".ssh/id_rsa" ascii wide
        $out1 = "webhook.site/" ascii wide nocase
        $out2 = "discord.com/api/webhooks/" ascii wide nocase
        $out3 = "api.telegram.org/bot" ascii wide nocase
    condition:
        2 of ($file*) and any of ($out*)
}

rule ADG_CIWorkflow {
    strings:
        $workflow = ".github/workflows/"
        $runner = "actions/runner/releases/"
        $registration = "/actions/runners/registration-token"
        $token = "GITHUB_TOKEN"
        $token2 = "GH_TOKEN"
    condition:
        $workflow and ($runner or $registration) and any of ($token*)
}

rule ADG_EncodedLoader {
    strings:
        $decoder = "FromBase64String" ascii wide nocase
        $exec1 = "Invoke-Expression" ascii wide nocase
        $exec2 = "Assembly]::Load" ascii wide nocase
        $fetch1 = "DownloadString" ascii wide nocase
        $fetch2 = "DownloadData" ascii wide nocase
        $fetch3 = "Invoke-WebRequest" ascii wide nocase
    condition:
        $decoder and any of ($exec*) and any of ($fetch*)
}

rule ADG_PlatformScripts {
    strings:
        $platform1 = "process.platform"
        $platform2 = "os.platform"
        $spawn = "child_process"
        $windows = /[a-z0-9_-]\.bat["'\x60]/ nocase
        $shell = /[a-z0-9_-]\.sh["'\x60]/ nocase
        $linux = "linux" nocase
        $win32 = "win32" nocase
    condition:
        any of ($platform*) and $spawn and $windows and $shell and $linux and $win32 and
        // Avoid linking unrelated modules in one bundle. If any position
        // list is full, retain the more conservative whole-file match.
        (#windows >= 64 or #spawn >= 64 or #shell >= 64 or
            for any i in (1..#windows) : (
                $spawn in (@windows[i] - 4096 .. @windows[i] + 4096) and
                $shell in (@windows[i] - 4096 .. @windows[i] + 4096)
            )
        )
}

rule ADG_BunBootstrap {
    strings:
        $payload = "bun_environment.js"
        $boot = "setup_bun.js"
        $install = "bun.sh/install"
        $spawn = "child_process"
    condition:
        $payload and ($boot or ($install and $spawn))
}

// These are contextual byte combinations. No single package, domain or hash
// identifies a campaign. See the built-in catalog for rationale and references.
rule ADG_DnsCollection {
    strings:
        $dns1 = "gethostbyname"
        $dns2 = "getaddrinfo"
        $dns3 = "dns.resolve"
        $dns4 = "dns.promises.resolve"
        $encode1 = "base32" nocase
        $encode2 = "b32encode"
        $encode3 = "base64" nocase
        $key1 = ".ssh/id_"
        $key2 = ".aws/credentials"
        $key3 = ".npmrc"
        $key4 = ".kube/config"
        $key5 = ".git-credentials"
    condition:
        any of ($dns*) and any of ($encode*) and 2 of ($key*)
}

rule ADG_RunnerMemory {
    strings:
        $worker = "Runner.Worker" nocase
        $proc = "/proc/"
        $maps = "/maps"
        $mem = "/mem"
        $secret = "isSecret" nocase
        $encode = "base64" nocase
    condition:
        $worker and $proc and $maps and $mem and ($secret or $encode)
}

rule ADG_ManifestCleanup {
    strings:
        $manifest = "package.json"
        $remove = ".unlink"
        $rename = ".rename"
        $self = "__filename"
        $self2 = "import.meta.url"
        $launch = "child_process"
        $direct = /\.unlink(Sync)?\s{0,32}\(\s{0,32}["']package\.json["']/
    condition:
        $manifest and $remove and $rename and any of ($self*) and $launch and
        // Use independent anchors when common file operations saturate.
        ($direct or #rename >= 64 or #self >= 64 or #self2 >= 64 or
            for any j in (1..#rename) : (
                any of ($self*) in (@rename[j] - 1024 .. @rename[j] + 1024)
            )
        ) and
        (#remove >= 64 or #rename >= 64 or #manifest >= 64 or
            for any i in (1..#remove) : (
                $rename in (@remove[i] - 1024 .. @remove[i] + 1024) and
                $manifest in (@remove[i] - 1024 .. @remove[i] + 1024)
            )
        )
}

rule ADG_AssistantCollection {
    strings:
        $tool1 = "claude" fullword nocase
        $tool2 = "gemini" fullword nocase
        $tool3 = "q chat" nocase
        $tool4 = "codex" fullword nocase
        $launch = "child_process"
        $asset1 = ".ssh/"
        $asset2 = ".npmrc"
        $asset3 = ".ethereum"
        $asset4 = ".electrum"
        $asset5 = ".aws/"
    condition:
        2 of ($tool*) and $launch and 2 of ($asset*)
}

rule ADG_WalletInterceptor {
    strings:
        $provider = "window.ethereum"
        $send1 = "eth_sendTransaction"
        $send2 = "eth_signTransaction"
        $net = /XMLHttpRequest\.prototype\.(send|open)\s{0,32}=[^=>]/
        $fetch = /window\.fetch\s{0,32}=[^=>]/
    condition:
        $provider and any of ($send*) and $net and $fetch
}

rule ADG_ScannerCollection {
    strings:
        $tool = "trufflehog" nocase
        $tool2 = "gitleaks" nocase
        $token1 = "NPM_TOKEN"
        $token2 = "GITHUB_TOKEN"
        $token3 = "AWS_SECRET_ACCESS_KEY"
        $token4 = "GH_TOKEN" fullword
        $sink1 = "/git/blobs"
        $sink2 = "/contents/"
        $sink3 = "createOrUpdateFileContents"
        $sink4 = "webhook.site/"
        $spawn = "child_process"
    condition:
        any of ($tool*) and 2 of ($token*) and any of ($sink*) and $spawn
}

rule ADG_PublishMutation {
    strings:
        $hook1 = "scripts.preinstall"
        $hook2 = "scripts.postinstall"
        $hook3 = "scripts[\"preinstall\"]"
        $hook4 = "scripts['preinstall']"
        $assignment = /scripts\.(preinstall|postinstall)\s{0,32}=[^=>]/
        $publish1 = "npm publish"
        $publish2 = "libnpmpublish"
        $registry = "registry.npmjs.org"
        $auth1 = "_authToken"
        $auth2 = "NPM_TOKEN"
        $manifest = "package.json"
        $write = "writeFile"
    condition:
        any of ($hook*) and any of ($publish*) and $registry and
        any of ($auth*) and $manifest and $write and
        // Package managers can implement these in separate modules.
        ($assignment or #hook1 >= 64 or #hook2 >= 64 or #hook3 >= 64 or #hook4 >= 64 or
            #publish1 >= 64 or #publish2 >= 64 or
            for any of ($publish*) : (
                for any i in (1..#) : (
                    any of ($hook*) in (@[i] - 8192 .. @[i] + 8192)
                )
            )
        )
}
