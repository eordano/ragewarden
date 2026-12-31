{
  lib,
  pnpm_12,
  zstd,
}:
if lib.versionAtLeast pnpm_12.version "12.21.0" then
  pnpm_12
else
  (pnpm_12.override {
    version = "12.21.0";
    srcHash = "sha256-fbRLUhp1t8bTaOms7nnWMTG5Y6/l1vN/GuCrbYYX7NA=";
    cargoHash = "sha256-TKTGtPIAQmJXTKhdTkwoVeTw2ilPOWUf4mzAgXkqwdw=";
    cargoPatches = [ ];
  }).overrideAttrs
    (old: {
      patches = [ ];
      buildInputs = old.buildInputs ++ [ zstd ];
    })
