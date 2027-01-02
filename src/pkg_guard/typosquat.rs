//! Offline typosquatting and AI slopsquatting detector (OWASP ASI04).
//!
//! Uses Damerau-Levenshtein edit distance against curated high-target packages
//! across npm, PyPI, and crates.io so mistyped or hallucinated package names
//! are caught in < 0.1 ms with zero network access.

use super::Ecosystem;

const TOP_NPM: &[&str] = &[
    "axios",
    "babel",
    "bcryptjs",
    "chalk",
    "cheerio",
    "commander",
    "cors",
    "date-fns",
    "dayjs",
    "dotenv",
    "esbuild",
    "eslint",
    "express",
    "fastify",
    "formik",
    "graphql",
    "handlebars",
    "helmet",
    "ioredis",
    "jest",
    "jsonwebtoken",
    "knex",
    "lodash",
    "lucide-react",
    "moment",
    "mongoose",
    "multer",
    "next",
    "nodemon",
    "nodemailer",
    "openai",
    "passport",
    "playwright",
    "postcss",
    "prettier",
    "prisma",
    "puppeteer",
    "react",
    "react-dom",
    "react-router",
    "redis",
    "redux",
    "rollup",
    "rxjs",
    "semver",
    "sequelize",
    "sharp",
    "socket.io",
    "stripe",
    "styled-components",
    "svelte",
    "tailwindcss",
    "tsx",
    "typescript",
    "underscore",
    "uuid",
    "vite",
    "vitest",
    "webpack",
    "winston",
    "yargs",
    "zod",
];

const TOP_PYPI: &[&str] = &[
    "aiohttp",
    "alembic",
    "anthropic",
    "beautifulsoup4",
    "black",
    "boto3",
    "botocore",
    "celery",
    "certifi",
    "chromadb",
    "click",
    "colorama",
    "cryptography",
    "django",
    "fastapi",
    "flask",
    "gunicorn",
    "httpx",
    "ipython",
    "jinja2",
    "langchain",
    "lxml",
    "matplotlib",
    "mypy",
    "numpy",
    "openai",
    "openpyxl",
    "pandas",
    "paramiko",
    "pillow",
    "playwright",
    "poetry",
    "psycopg2",
    "pydantic",
    "pyjwt",
    "pymongo",
    "pytest",
    "python-dotenv",
    "pyyaml",
    "redis",
    "requests",
    "rich",
    "ruff",
    "scikit-learn",
    "scipy",
    "seaborn",
    "selenium",
    "setuptools",
    "sqlalchemy",
    "starlette",
    "streamlit",
    "stripe",
    "sympy",
    "tensorflow",
    "tiktoken",
    "torch",
    "tqdm",
    "transformers",
    "typer",
    "urllib3",
    "uvicorn",
    "virtualenv",
    "werkzeug",
    "wheel",
];

const TOP_CARGO: &[&str] = &[
    "actix-web",
    "anyhow",
    "async-trait",
    "axum",
    "base64",
    "bytes",
    "chrono",
    "clap",
    "crossterm",
    "criterion",
    "crossbeam",
    "dashmap",
    "diesel",
    "env_logger",
    "flate2",
    "futures",
    "glob",
    "hashbrown",
    "hex",
    "http",
    "httparse",
    "hyper",
    "indexmap",
    "itertools",
    "lazy_static",
    "libc",
    "log",
    "nix",
    "nom",
    "once_cell",
    "parking_lot",
    "prost",
    "rand",
    "ratatui",
    "rayon",
    "regex",
    "reqwest",
    "ring",
    "rusqlite",
    "rustls",
    "semver",
    "serde",
    "serde_json",
    "serde_yaml",
    "sha2",
    "smallvec",
    "sqlx",
    "tempfile",
    "thiserror",
    "tokio",
    "toml",
    "tower",
    "tracing",
    "ureq",
    "url",
    "uuid",
    "walkdir",
];

/// Return the likely popular target package if `raw_name` looks like a typosquat.
pub fn check_typosquat(ecosystem: Ecosystem, raw_name: &str) -> Option<&'static str> {
    let lower = raw_name.trim().to_ascii_lowercase();
    // Skip scoped npm packages (`@org/pkg`) to avoid false positives on org namespaces,
    // and skip very short names (<= 3 chars) where edit distance 1 collides constantly.
    if lower.starts_with('@') || lower.len() <= 3 {
        return None;
    }

    let list = match ecosystem {
        Ecosystem::Npm => TOP_NPM,
        Ecosystem::PyPi => TOP_PYPI,
        Ecosystem::Cargo => TOP_CARGO,
    };

    let canonical = normalize_for_ecosystem(ecosystem, &lower);
    if list
        .iter()
        .any(|p| normalize_for_ecosystem(ecosystem, p) == canonical)
    {
        return None;
    }

    // For npm, `_` vs `-` (or missing separator) is a distinct registry name and classic typosquat.
    if ecosystem == Ecosystem::Npm {
        let stripped = strip_separators(&lower);
        for &target in list {
            if target.len() >= 4 && strip_separators(target) == stripped && target != lower {
                return Some(target);
            }
        }
    }

    let max_dist = if canonical.len() >= 8 { 2 } else { 1 };
    let mut best: Option<(&'static str, usize)> = None;
    for &target in list {
        let norm_target = normalize_for_ecosystem(ecosystem, target);
        if canonical.len().abs_diff(norm_target.len()) > max_dist {
            continue;
        }
        // Require matching first character for 2-edit fuzzy matches to suppress noise.
        let dist = damerau_levenshtein(&canonical, &norm_target);
        if dist == 0 || dist > max_dist {
            continue;
        }
        if dist == 2 && canonical.as_bytes().first() != norm_target.as_bytes().first() {
            continue;
        }
        if best.is_none_or(|(_, best_d)| dist < best_d) {
            best = Some((target, dist));
        }
    }
    best.map(|(target, _)| target)
}

fn normalize_for_ecosystem(ecosystem: Ecosystem, name: &str) -> String {
    match ecosystem {
        // PEP 503 / Cargo treat `-` and `_` (and `.` on PyPI) as equivalent identifiers.
        Ecosystem::PyPi => {
            let mut out = String::with_capacity(name.len());
            let mut prev_dash = false;
            for ch in name.chars() {
                if matches!(ch, '-' | '_' | '.') {
                    if !prev_dash {
                        out.push('-');
                        prev_dash = true;
                    }
                } else {
                    out.push(ch);
                    prev_dash = false;
                }
            }
            out
        }
        Ecosystem::Cargo => name.replace('_', "-"),
        Ecosystem::Npm => name.to_string(),
    }
}

fn strip_separators(s: &str) -> String {
    s.chars()
        .filter(|c| !matches!(c, '-' | '_' | '.'))
        .collect()
}

/// Optimal String Alignment (restricted Damerau-Levenshtein) distance on ASCII/UTF-8 chars.
pub fn damerau_levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let m = a.len();
    let n = b.len();
    if m == 0 {
        return n;
    }
    if n == 0 {
        return m;
    }

    let mut dp = vec![vec![0usize; n + 1]; m + 1];
    for (i, row) in dp.iter_mut().enumerate().take(m + 1) {
        row[0] = i;
    }
    for (j, cell) in dp[0].iter_mut().enumerate().take(n + 1) {
        *cell = j;
    }
    for i in 1..=m {
        for j in 1..=n {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut best = (dp[i - 1][j] + 1)
                .min(dp[i][j - 1] + 1)
                .min(dp[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                best = best.min(dp[i - 2][j - 2] + 1);
            }
            dp[i][j] = best;
        }
    }
    dp[m][n]
}
