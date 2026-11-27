# Nix Flake & Devbox Viewer for VS Code

Inspect `flake.nix`, `flake.lock`, `devbox.json` and `devenv.nix` in VS Code without running `nix`, `devbox`, or making any network requests. Reproducible dev environments often drift when inputs track mutable branches without a lock pin, `allowUnfree = true` or `builtins.currentSystem` creeps into shared flakes, `devbox.json` packages use `@latest`, or `shellHook` and `env` blocks contain hardcoded tokens. This extension parses Nix Flake and Devbox configuration files statically in plain JavaScript with zero cloud calls.

![Nix Flake & Devbox Viewer showing inputs and follows graph, lockfile pins and pinning hygiene audit](images/screenshot.png)

## What it opens

- `flake.nix` manifests (`description`, `inputs`, `follows`, `nixConfig`, `outputs`, `devShells`, `packages`, `apps`, `overlays`, `nixosConfigurations`).
- `flake.lock` JSON lockfiles (`nodes`, `root`, `locked` revisions, `narHash`, `lastModified`, transitive input edges).
- `devbox.json` environment specs (`packages`, `env`, `shell.init_hook`, `shell.scripts`, `include`).
- `devenv.nix` environment files (`packages`, `languages`, `services`, `env`, `enterShell`).
- Any matching file via the Command Palette or Explorer context menu (Open in Nix Flake & Devbox Viewer).
- Nothing to install, no Nix or Devbox binary invoked, no cloud or network calls.

## The free part

- Config summary bar: shows format (`Nix Flake`, `Flake Lock`, `Devbox Config`, or `Devenv Config`), line count, total entries, input graph edges, lock pins and outputs, hygiene checks, and static findings.
- Entries table: lists every flake input, lock node, Devbox package, script, or output block with scope, summary, pinning posture, and finding status.
- Inputs & Follows Graph view: maps root and transitive flake inputs, `follows` overrides, and Devbox includes.
- Pins & Outputs view: summarizes locked `rev` hashes, `narHash` integrity, `lastModified` timestamps, and declared outputs side by side.
- Pinning & Hygiene view: flags `@latest` or unpinned inputs, `allowUnfree = true`, impure `builtins.currentSystem`, plaintext `http://` URLs, `extra-trusted-substituters`, and hardcoded API keys in `env` or `shellHook`.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown inputs graph, lockfile pinning and secret hygiene audit for one file or a folder, compare two Nix Flake or Devbox configs in Markdown, or export Markdown and CSV inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Nix flakes and lockfiles spread transitive inputs, `follows` overrides, commit hashes and shell hooks across hundreds of lines, making it easy to miss an unpinned package or a hardcoded token. A local visual inspector puts the input graph, lock pins and hygiene findings on one screen.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-nix-flake-config-viewer/](https://vscode.zovo.one/extensions/zovo-nix-flake-config-viewer/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
