//! Single Source of Truth for shared domain catalogs across `agent-gate`.
//!
//! Centralizes directory skip lists, AI instruction/skill surfaces, default shims,
//! AI process attribution patterns, and broker bindings so modules never duplicate
//! hardcoded arrays (`STD-ARCHITECTURE` Section 3.1).

/// Directories skipped by filesystem walkers (`scan.rs`, `sandbox/linux.rs`, `lockfile/collect.rs`).
pub const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "vendor",
    "dist",
    "build",
    ".venv",
    "venv",
    ".idea",
    ".vscode",
    ".zed",
    "cache",
    "Cache",
    "CachedData",
    "logs",
    "debug",
    "projects",
    "session-env",
    "todos",
    "telemetry",
    "statsig",
    "shell-snapshots",
];

/// Workspace-relative AI agent instruction and memory files (ASI06 + ASI04 lockfile).
pub const WORKSPACE_INSTRUCTION_FILES: &[&str] = &[
    "CLAUDE.md",
    "AGENTS.md",
    "GEMINI.md",
    "MEMORY.md",
    ".cursorrules",
    ".clinerules",
    ".windsurfrules",
    ".github/copilot-instructions.md",
];

/// Workspace-relative skill and rule directories pinned by `agent-gate lockfile`.
pub const WORKSPACE_SKILL_DIRS: &[&str] = &[
    "skills",
    ".claude/skills",
    ".claude/rules",
    ".codex/skills",
    ".cline/skills",
    ".cursor/rules",
    ".agents/skills",
];

/// Global skill directories under `$HOME` pinned by `agent-gate lockfile --global`.
pub const GLOBAL_SKILL_DIRS: &[&str] = &[
    ".claude/skills",
    ".codex/skills",
    ".cline/skills",
    ".agents/skills",
];

/// Workspace-relative MCP server config paths inspected by `lockfile` and `scan-repo`.
pub const WORKSPACE_MCP_FILES: &[&str] = &[
    ".mcp.json",
    ".claude.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    ".zed/settings.json",
    ".codex/config.toml",
];

/// Default commands shimmed by `agent-gate shield enable` (overridable via `--cmds`).
#[cfg(target_os = "macos")]
pub const DEFAULT_SHIMS: &[&str] = &[
    "rm",
    "git",
    "curl",
    "wget",
    "ssh",
    "scp",
    "nc",
    "chmod",
    "chown",
    "sudo",
    "sh",
    "bash",
    "zsh",
    "python",
    "python3",
    "node",
    "npm",
    "npx",
    "pnpm",
    "yarn",
    "pip",
    "pip3",
    "uv",
    "uvx",
    "cargo",
    "brew",
    "osascript",
];

#[cfg(not(target_os = "macos"))]
pub const DEFAULT_SHIMS: &[&str] = &[
    "rm", "git", "curl", "wget", "ssh", "scp", "nc", "chmod", "chown", "sudo", "sh", "bash", "zsh",
    "python", "python3", "node", "npm", "npx", "pnpm", "yarn", "pip", "pip3", "uv", "uvx", "cargo",
    "brew",
];

/// Standalone AI agent executables/path segments that always trigger shield attribution.
pub const AI_PROCESS_PATTERNS: &[(&str, &str)] = &[
    ("antigravity", "antigravity"),
    ("agy", "antigravity"),
    ("codex", "codex"),
    ("claude", "claude"),
    ("gemini", "gemini"),
    ("aider", "aider"),
    ("opencode", "opencode"),
    ("cline", "cline"),
    ("goose", "goose"),
    ("kiro", "kiro"),
    ("trae", "trae"),
    ("roo-code", "roo"),
    ("ollama", "ollama"),
    ("lmstudio", "lmstudio"),
    ("copilot-agent", "copilot"),
    ("mcp-server", "mcp-agent"),
    ("agent-gate", "agent-gate"),
];

/// IDE hosts attributed to AI only when stdin is non-interactive (so human terminals pass fast).
pub const IDE_HOST_PATTERNS: &[(&str, &str)] = &[
    ("cursor", "cursor"),
    ("windsurf", "windsurf"),
    ("zed", "zed"),
];

/// Behavioral environment markers that signal an AI/MCP runtime when running non-interactively
/// (catches unknown or renamed AI agents even when their binary name is not in `AI_PROCESS_PATTERNS`).
pub const AI_ENV_MARKERS: &[&str] = &[
    "MCP_SERVER_NAME",
    "MCP_SESSION_ID",
    "CLAUDECODE",
    "CLAUDE_CODE",
    "CODEX_SANDBOX",
    "GEMINI_CLI",
    "ANTIGRAVITY_SESSION",
    "AGENT_GATE_PROXY_URL",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "DEEPSEEK_API_KEY",
    "OPENROUTER_API_KEY",
];

/// Built-in Secret Broker env-var to upstream host bindings (extensible via `broker.bindings`).
pub const DEFAULT_BROKER_BINDINGS: &[(&str, &[&str])] = &[
    ("ANTHROPIC_API_KEY", &["api.anthropic.com"]),
    ("OPENAI_API_KEY", &["api.openai.com"]),
    ("DEEPSEEK_API_KEY", &["api.deepseek.com"]),
    ("OPENROUTER_API_KEY", &["openrouter.ai"]),
    ("GEMINI_API_KEY", &["generativelanguage.googleapis.com"]),
    ("GOOGLE_API_KEY", &["generativelanguage.googleapis.com"]),
    ("GITHUB_TOKEN", &["api.github.com", "github.com"]),
    ("GH_TOKEN", &["api.github.com", "github.com"]),
];
