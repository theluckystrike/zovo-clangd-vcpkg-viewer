# Clangd & vcpkg Config Viewer for VS Code

Inspect `.clangd`, `.clang-format`, `.clang-tidy`, `compile_commands.json`, `vcpkg.json` and `conanfile.txt` in VS Code, Cursor, Windsurf and VSCodium with zero network calls. C++ build and toolchain configs often hide disabled `cert-*` or `bugprone-*` clang-tidy checks, suppressed compiler warnings (`-w`), missing stack-protector or `_FORTIFY_SOURCE` hardening on release flags, hardcoded developer home paths in `compile_commands.json`, unpinned `vcpkg.json` baselines or plain `http://` registry URLs. This extension parses C++ toolchain and manifest files locally in plain JavaScript with no compiler execution and no cloud service.

![Clangd & vcpkg Config Viewer showing parsed compile commands, include paths, clang-tidy checks and hardening findings](https://github.com/theluckystrike/zovo-clangd-vcpkg-viewer/raw/HEAD/images/screenshot.png)

## What it opens

- Clangd and linter YAML configs (`.clangd`, `.clang-format`, `.clang-tidy`).
- Compilation databases (`compile_commands.json`).
- C++ package manifests (`vcpkg.json`, `conanfile.txt`).

## The free part

- Summary bar: shows total entries, translation units or sections, flags or dependencies, hardening posture and static findings.
- Entries table: lists every translation unit, YAML directive, vcpkg dependency or Conan requirement with line number, section, kind and risk status.
- Units & Sections view: lists every compilation unit, `.clangd`/`.clang-tidy` section or Conan block with line number and finding count.
- Flags & Packages view: lists `-I` include paths, `-D` macros, clang-tidy rules and vcpkg/Conan packages with version status.
- Hardening & Hygiene view: flags missing `-fstack-protector`/`_FORTIFY_SOURCE` on `-O2`/`-O3` builds, `-w` warning suppression, hardcoded `/Users/` or `/home/` paths, disabled `cert-*`/`bugprone-*` checks, `Diagnostics.Suppress: '*'`, missing `builtin-baseline` in `vcpkg.json`, plain `http://` registries and unpinned Conan version ranges.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown C++ toolchain and manifest audit for one file or a folder, compare two `.clangd`, `.clang-tidy`, `compile_commands.json`, `vcpkg.json` or `conanfile.txt` files in Markdown, or export Markdown and CSV config inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Plain text editors do not break out `-I` include trees, `-D` macros, missing hardening flags or unpinned `vcpkg.json` baselines from multi-kilobyte `compile_commands.json` lines. A local inspector puts units, flags, dependencies and static findings on one screen without running `clangd` or `vcpkg`.

## More tools by Zovo

Built for VS Code, Cursor, Windsurf, VSCodium and air-gapped C++ teams. See full docs and install options at [vscode.zovo.one/extensions/zovo-clangd-vcpkg-viewer/](https://vscode.zovo.one/extensions/zovo-clangd-vcpkg-viewer/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), check enterprise offline deployment at [vscode.zovo.one/enterprise/](https://vscode.zovo.one/enterprise/), view all Zovo extensions at [vscode.zovo.one](https://vscode.zovo.one/), or check [Zovo Pro](https://vscode.zovo.one/pro/).

Related offline Zovo tools: [YAML Tree & Schema Inspector](https://open-vsx.org/extension/zovo/zovo-yaml-tree-inspector), [Large JSON Viewer](https://open-vsx.org/extension/zovo/zovo-json-tree-viewer), [Rust Cargo Deny & Config View](https://open-vsx.org/extension/zovo/zovo-rust-deny-config-viewer).
