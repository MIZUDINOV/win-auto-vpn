# Builds the release programs. They need no Visual C++ runtime and contain no
# paths of this computer, which Rust would otherwise put into error messages.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$cargo = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { "$env:USERPROFILE\.cargo" }
$rustup = if ($env:RUSTUP_HOME) { $env:RUSTUP_HOME } else { "$env:USERPROFILE\.rustup" }
$target = 'x86_64-pc-windows-msvc'
$flags = '-Ctarget-feature=+crt-static',
    "--remap-path-prefix=$env:USERPROFILE=home",
    "--remap-path-prefix=$rustup=rustup",
    "--remap-path-prefix=$cargo=cargo",
    "--remap-path-prefix=$root=vpn"

$before = $env:CARGO_ENCODED_RUSTFLAGS
Push-Location $root
try {
    # This form allows spaces in the paths.
    $env:CARGO_ENCODED_RUSTFLAGS = $flags -join [char]0x1f
    cargo build --release --target $target -p vpn-ui -p vpn-service
    if ($LASTEXITCODE) { throw 'The build failed' }
} finally {
    $env:CARGO_ENCODED_RUSTFLAGS = $before
    Pop-Location
}

foreach ($name in 'vpn-ui.exe', 'vpn-service.exe') {
    $file = "$root\target\$target\release\$name"
    $text = [Text.Encoding]::GetEncoding(28591).GetString([IO.File]::ReadAllBytes($file))
    foreach ($private in $env:USERPROFILE, $root) {
        foreach ($form in $private, $private.Replace('\', '/'), $private.Replace('\', '\\')) {
            if ($text.IndexOf($form, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                throw "$name contains the path $form"
            }
        }
    }
    $file
}
