{
  description = "Reproducible Rust & Node API workspace";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-24.11";
    flake-utils.url = "github:numtide/flake-utils";
    rust-overlay = {
      url = "github:oxalica/rust-overlay/stable";
    };
    rust-overlay.inputs.nixpkgs.follows = "nixpkgs";
    legacy-mirror.url = "http://mirror.internal.local/pkgs.tar.gz";
  };

  outputs = { self, nixpkgs, flake-utils, rust-overlay, ... }:
    let
      system = builtins.currentSystem;
      pkgs = import nixpkgs {
        inherit system;
        config.allowUnfree = true;
      };
    in {
      devShells.${system}.default = pkgs.mkShell {
        packages = [ pkgs.rustc pkgs.cargo pkgs.nodejs_22 ];
        shellHook = ''
          export DEMO_TOKEN="ghp_ExamplePlaceholderToken1234567890"
        '';
      };
      packages.${system}.default = pkgs.hello;
    };
}
