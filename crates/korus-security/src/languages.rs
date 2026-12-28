//! Registry of 35+ popular programming, scripting, mobile, smart-contract, and infrastructure languages.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LanguageSpec {
    pub id: &'static str,
    pub display_name: &'static str,
    pub extensions: &'static [&'static str],
    pub filenames: &'static [&'static str],
    pub ecosystem: &'static str,
}

pub const SUPPORTED_LANGUAGES: &[LanguageSpec] = &[
    LanguageSpec { id: "korus", display_name: "Korus", extensions: &["kor"], filenames: &[], ecosystem: "Agent Orchestration" },
    LanguageSpec { id: "rust", display_name: "Rust", extensions: &["rs"], filenames: &["Cargo.toml"], ecosystem: "Systems" },
    LanguageSpec { id: "python", display_name: "Python", extensions: &["py", "pyw"], filenames: &["requirements.txt", "pyproject.toml"], ecosystem: "Backend / AI" },
    LanguageSpec { id: "javascript", display_name: "JavaScript", extensions: &["js", "mjs", "cjs", "jsx"], filenames: &["package.json"], ecosystem: "Web / Node.js" },
    LanguageSpec { id: "typescript", display_name: "TypeScript", extensions: &["ts", "mts", "cts", "tsx"], filenames: &["tsconfig.json"], ecosystem: "Web / Node.js" },
    LanguageSpec { id: "java", display_name: "Java", extensions: &["java"], filenames: &["pom.xml", "build.gradle"], ecosystem: "JVM Enterprise" },
    LanguageSpec { id: "csharp", display_name: "C#", extensions: &["cs"], filenames: &[".csproj"], ecosystem: ".NET / Windows" },
    LanguageSpec { id: "c", display_name: "C", extensions: &["c", "h"], filenames: &["Makefile"], ecosystem: "Systems" },
    LanguageSpec { id: "cpp", display_name: "C++", extensions: &["cpp", "cc", "cxx", "hpp", "hh"], filenames: &["CMakeLists.txt"], ecosystem: "Systems" },
    LanguageSpec { id: "go", display_name: "Go", extensions: &["go"], filenames: &["go.mod"], ecosystem: "Cloud / Backend" },
    LanguageSpec { id: "php", display_name: "PHP", extensions: &["php", "phtml"], filenames: &["composer.json"], ecosystem: "Web" },
    LanguageSpec { id: "ruby", display_name: "Ruby", extensions: &["rb", "erb"], filenames: &["Gemfile"], ecosystem: "Web / Scripting" },
    LanguageSpec { id: "swift", display_name: "Swift", extensions: &["swift"], filenames: &["Package.swift"], ecosystem: "macOS / iOS" },
    LanguageSpec { id: "kotlin", display_name: "Kotlin", extensions: &["kt", "kts"], filenames: &["build.gradle.kts"], ecosystem: "Android / JVM" },
    LanguageSpec { id: "dart", display_name: "Dart", extensions: &["dart"], filenames: &["pubspec.yaml"], ecosystem: "Flutter / Mobile" },
    LanguageSpec { id: "scala", display_name: "Scala", extensions: &["scala", "sc"], filenames: &["build.sbt"], ecosystem: "JVM / Data" },
    LanguageSpec { id: "elixir", display_name: "Elixir", extensions: &["ex", "exs"], filenames: &["mix.exs"], ecosystem: "BEAM / Distributed" },
    LanguageSpec { id: "erlang", display_name: "Erlang", extensions: &["erl", "hrl"], filenames: &["rebar.config"], ecosystem: "BEAM / Telecom" },
    LanguageSpec { id: "haskell", display_name: "Haskell", extensions: &["hs", "lhs"], filenames: &["stack.yaml"], ecosystem: "Functional" },
    LanguageSpec { id: "ocaml", display_name: "OCaml", extensions: &["ml", "mli"], filenames: &["dune-project"], ecosystem: "Functional" },
    LanguageSpec { id: "lua", display_name: "Lua", extensions: &["lua"], filenames: &[], ecosystem: "Embedded / Scripting" },
    LanguageSpec { id: "perl", display_name: "Perl", extensions: &["pl", "pm"], filenames: &[], ecosystem: "Scripting" },
    LanguageSpec { id: "r", display_name: "R", extensions: &["r", "rmd"], filenames: &[], ecosystem: "Data Science" },
    LanguageSpec { id: "julia", display_name: "Julia", extensions: &["jl"], filenames: &["Project.toml"], ecosystem: "Scientific Computing" },
    LanguageSpec { id: "sql", display_name: "SQL", extensions: &["sql"], filenames: &[], ecosystem: "Databases" },
    LanguageSpec { id: "bash", display_name: "Shell / Bash", extensions: &["sh", "bash", "zsh"], filenames: &[".bashrc", ".zshrc"], ecosystem: "Linux / macOS CLI" },
    LanguageSpec { id: "powershell", display_name: "PowerShell", extensions: &["ps1", "psm1", "psd1"], filenames: &[], ecosystem: "Windows Admin" },
    LanguageSpec { id: "batch", display_name: "Windows Batch", extensions: &["bat", "cmd"], filenames: &[], ecosystem: "Windows CLI" },
    LanguageSpec { id: "solidity", display_name: "Solidity", extensions: &["sol"], filenames: &["hardhat.config.js"], ecosystem: "Web3 / Smart Contracts" },
    LanguageSpec { id: "zig", display_name: "Zig", extensions: &["zig"], filenames: &["build.zig"], ecosystem: "Systems" },
    LanguageSpec { id: "nim", display_name: "Nim", extensions: &["nim"], filenames: &[], ecosystem: "Systems" },
    LanguageSpec { id: "objc", display_name: "Objective-C", extensions: &["m", "mm"], filenames: &[], ecosystem: "macOS / iOS" },
    LanguageSpec { id: "groovy", display_name: "Groovy / Jenkinsfile", extensions: &["groovy", "gvy"], filenames: &["Jenkinsfile"], ecosystem: "JVM Backend / CI" },
    LanguageSpec { id: "clojure", display_name: "Clojure", extensions: &["clj", "cljc", "cljs", "edn"], filenames: &["project.clj", "deps.edn"], ecosystem: "JVM Functional" },
    LanguageSpec { id: "fsharp", display_name: "F#", extensions: &["fs", "fsx", "fsi"], filenames: &[".fsproj"], ecosystem: ".NET Functional" },
    LanguageSpec { id: "vbnet", display_name: "Visual Basic .NET", extensions: &["vb"], filenames: &[".vbproj"], ecosystem: ".NET Enterprise" },
    LanguageSpec { id: "crystal", display_name: "Crystal", extensions: &["cr"], filenames: &["shard.yml"], ecosystem: "Compiled Backend" },
    LanguageSpec { id: "gleam", display_name: "Gleam", extensions: &["gleam"], filenames: &["gleam.toml"], ecosystem: "BEAM / Backend" },
    LanguageSpec { id: "vlang", display_name: "V (Vlang)", extensions: &["v"], filenames: &["v.mod"], ecosystem: "Systems / Backend" },
    LanguageSpec { id: "dlang", display_name: "D (Dlang)", extensions: &["d"], filenames: &["dub.json"], ecosystem: "Systems / Backend" },
    LanguageSpec { id: "hack", display_name: "Hack (HHVM)", extensions: &["hack", "hhi"], filenames: &[".hhconfig"], ecosystem: "Web Backend" },
    LanguageSpec { id: "mojo", display_name: "Mojo", extensions: &["mojo"], filenames: &[], ecosystem: "AI / Compute Backend" },
    LanguageSpec { id: "cfml", display_name: "ColdFusion / CFML", extensions: &["cfm", "cfc"], filenames: &[], ecosystem: "Enterprise Backend" },
    LanguageSpec { id: "cobol", display_name: "COBOL", extensions: &["cob", "cbl", "cpy"], filenames: &[], ecosystem: "Mainframe Banking" },
    LanguageSpec { id: "ada", display_name: "Ada", extensions: &["adb", "ads"], filenames: &[], ecosystem: "High-Assurance Backend" },
    LanguageSpec { id: "fortran", display_name: "Fortran", extensions: &["f90", "f95", "f03", "f08", "for", "f"], filenames: &[], ecosystem: "Scientific Backend" },
    LanguageSpec { id: "pascal", display_name: "Pascal / Delphi", extensions: &["pas", "dpr", "pp"], filenames: &[], ecosystem: "Native / Backend" },
    LanguageSpec { id: "apex", display_name: "Salesforce Apex", extensions: &["cls", "trigger"], filenames: &[], ecosystem: "CRM Cloud Backend" },
    LanguageSpec { id: "abap", display_name: "SAP ABAP", extensions: &["abap"], filenames: &[], ecosystem: "ERP Enterprise" },
    LanguageSpec { id: "graphql", display_name: "GraphQL", extensions: &["graphql", "gql"], filenames: &[], ecosystem: "API Query" },
    LanguageSpec { id: "protobuf", display_name: "Protocol Buffers / gRPC", extensions: &["proto"], filenames: &[], ecosystem: "RPC / API Schema" },
    LanguageSpec { id: "prisma", display_name: "Prisma Schema", extensions: &["prisma"], filenames: &["schema.prisma"], ecosystem: "ORM / Database" },
    LanguageSpec { id: "bicep", display_name: "Azure Bicep", extensions: &["bicep"], filenames: &[], ecosystem: "Cloud IaC" },
    LanguageSpec { id: "nginx", display_name: "Nginx / HAProxy / Edge", extensions: &["vcl", "htaccess"], filenames: &["nginx.conf", "haproxy.cfg", ".htaccess"], ecosystem: "Web Server / Proxy" },
    LanguageSpec { id: "terraform", display_name: "Terraform / HCL", extensions: &["tf", "tfvars", "hcl"], filenames: &[], ecosystem: "Cloud IaC" },
    LanguageSpec { id: "docker", display_name: "Dockerfile", extensions: &["dockerfile"], filenames: &["Dockerfile", "docker-compose.yml", "docker-compose.yaml"], ecosystem: "Containers" },
    LanguageSpec { id: "yaml_k8s", display_name: "YAML / Kubernetes / CI", extensions: &["yml", "yaml"], filenames: &[], ecosystem: "Cloud / CI" },
    LanguageSpec { id: "html", display_name: "HTML / DOM", extensions: &["html", "htm", "xhtml"], filenames: &[], ecosystem: "Web Frontend" },
    LanguageSpec { id: "vue", display_name: "Vue.js SFC", extensions: &["vue"], filenames: &[], ecosystem: "Web Frontend" },
    LanguageSpec { id: "svelte", display_name: "Svelte", extensions: &["svelte"], filenames: &[], ecosystem: "Web Frontend" },
    LanguageSpec { id: "astro", display_name: "Astro", extensions: &["astro"], filenames: &[], ecosystem: "Web Frontend" },
    LanguageSpec { id: "vyper", display_name: "Vyper (Ethereum)", extensions: &["vy"], filenames: &[], ecosystem: "Web3 / Smart Contracts" },
    LanguageSpec { id: "move", display_name: "Move (Aptos / Sui)", extensions: &["move"], filenames: &["Move.toml"], ecosystem: "Web3 / Smart Contracts" },
    LanguageSpec { id: "rego", display_name: "OPA Rego Policy", extensions: &["rego"], filenames: &[], ecosystem: "Cloud / K8s AuthZ" },
    LanguageSpec { id: "nix", display_name: "Nix", extensions: &["nix"], filenames: &["flake.nix", "default.nix"], ecosystem: "Build / Supply Chain" },
    LanguageSpec { id: "lisp", display_name: "Lisp / Scheme / Racket", extensions: &["lisp", "cl", "scm", "rkt"], filenames: &[], ecosystem: "Functional / Symbolic" },
    LanguageSpec { id: "elm", display_name: "Elm / ReScript", extensions: &["elm", "res", "re"], filenames: &["elm.json", "rescript.json"], ecosystem: "Typed Web Frontend" },
    LanguageSpec { id: "odin", display_name: "Odin", extensions: &["odin"], filenames: &[], ecosystem: "Systems / Graphics" },
    LanguageSpec { id: "cairo", display_name: "Cairo (Starknet Web3)", extensions: &["cairo"], filenames: &["Scarb.toml"], ecosystem: "Web3 / ZK Contracts" },
    LanguageSpec { id: "tcl", display_name: "Tcl", extensions: &["tcl"], filenames: &[], ecosystem: "Embedded / Automation" },
    LanguageSpec { id: "awk", display_name: "AWK", extensions: &["awk"], filenames: &[], ecosystem: "Unix CLI / Data" },
    LanguageSpec { id: "hbs", display_name: "Handlebars / Mustache", extensions: &["hbs", "mustache"], filenames: &[], ecosystem: "Web Templates" },
    LanguageSpec { id: "ejs", display_name: "EJS Templates", extensions: &["ejs"], filenames: &[], ecosystem: "Node.js Templates" },
    LanguageSpec { id: "pug", display_name: "Pug / Jade", extensions: &["pug"], filenames: &[], ecosystem: "Node.js Templates" },
    LanguageSpec { id: "twig", display_name: "Twig Templates", extensions: &["twig"], filenames: &[], ecosystem: "PHP Templates" },
    LanguageSpec { id: "freemarker", display_name: "FreeMarker / Velocity", extensions: &["ftl", "vm"], filenames: &[], ecosystem: "JVM Templates" },
    LanguageSpec { id: "systemd", display_name: "Systemd Service Units", extensions: &["service", "socket", "timer"], filenames: &[], ecosystem: "Linux Daemon" },
    LanguageSpec { id: "assembly", display_name: "Assembly (x86 / ARM)", extensions: &["asm", "s"], filenames: &[], ecosystem: "Low-Level / Bare Metal" },
    LanguageSpec { id: "wgsl", display_name: "WGSL / GLSL Shaders", extensions: &["wgsl", "glsl"], filenames: &[], ecosystem: "GPU / Compute" },
    LanguageSpec { id: "config", display_name: "Config / JSON / TOML / ENV", extensions: &["json", "toml", "ini", "cfg", "conf", "env", "xml", "properties"], filenames: &[".env", ".env.local", ".env.production"], ecosystem: "Configuration" },
];

pub fn detect_language(path: &std::path::Path) -> Option<&'static LanguageSpec> {
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    for spec in SUPPORTED_LANGUAGES {
        if spec.filenames.iter().any(|f| *f == fname || (*f == ".env" && fname.starts_with(".env"))) {
            return Some(spec);
        }
        if !ext.is_empty() && spec.extensions.iter().any(|e| *e == ext) {
            return Some(spec);
        }
    }
    None
}

pub fn is_supported_file(path: &std::path::Path) -> bool {
    detect_language(path).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn detects_all_80_languages_including_backends_templates_and_system() {
        assert_eq!(SUPPORTED_LANGUAGES.len(), 80);
        let cases = [
            ("Jenkinsfile", "groovy"),
            ("Pipeline.groovy", "groovy"),
            ("core.clj", "clojure"),
            ("App.fs", "fsharp"),
            ("Module.vb", "vbnet"),
            ("server.cr", "crystal"),
            ("router.gleam", "gleam"),
            ("api.v", "vlang"),
            ("worker.d", "dlang"),
            ("handler.hack", "hack"),
            ("kernel.mojo", "mojo"),
            ("login.cfm", "cfml"),
            ("PAYROLL.cbl", "cobol"),
            ("control.adb", "ada"),
            ("solver.f90", "fortran"),
            ("Engine.pas", "pascal"),
            ("AccountService.cls", "apex"),
            ("Z_REPORT.abap", "abap"),
            ("schema.graphql", "graphql"),
            ("service.proto", "protobuf"),
            ("schema.prisma", "prisma"),
            ("infra.bicep", "bicep"),
            ("nginx.conf", "nginx"),
            (".htaccess", "nginx"),
            ("index.html", "html"),
            ("App.vue", "vue"),
            ("Page.svelte", "svelte"),
            ("Site.astro", "astro"),
            ("Vault.vy", "vyper"),
            ("Coin.move", "move"),
            ("authz.rego", "rego"),
            ("flake.nix", "nix"),
            ("macro.lisp", "lisp"),
            ("Main.elm", "elm"),
            ("engine.odin", "odin"),
            ("contract.cairo", "cairo"),
            ("script.tcl", "tcl"),
            ("parse.awk", "awk"),
            ("view.hbs", "hbs"),
            ("page.ejs", "ejs"),
            ("layout.pug", "pug"),
            ("card.twig", "twig"),
            ("mail.ftl", "freemarker"),
            ("worker.service", "systemd"),
            ("boot.asm", "assembly"),
            ("shader.wgsl", "wgsl"),
        ];
        for (file, expected_id) in cases {
            let detected = detect_language(Path::new(file))
                .unwrap_or_else(|| panic!("expected detection for {file}"));
            assert_eq!(detected.id, expected_id, "mismatch for {file}");
        }
    }
}
