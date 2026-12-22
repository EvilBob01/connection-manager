# Vendored alacritty_terminal 0.26.0

Unmodified apart from what the browser (wasm32) build needs:

- `src/lib.rs`: the `event_loop`, `thread` and `tty` modules, which drive a
  local PTY, are left out on `wasm32`.
- `Cargo.toml`: `polling` and `home`, used only by those modules, are
  native-only dependencies; the integration tests are dropped.

Connection Manager uses only the terminal grid, parser and selection.
Licence: Apache-2.0 (see LICENSE-APACHE). Upstream: https://github.com/alacritty/alacritty
