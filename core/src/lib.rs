//! The part of Connection Manager that needs no window, shared by the app and
//! the hub (docs/hub-design.md): saved sessions and settings, the programs and
//! built-in clients that sessions use, and the state of their terminals.
#![cfg_attr(lite, allow(dead_code, unused_imports))]

pub mod config;
pub mod engine;
pub mod launch;
pub mod sessionlog;
pub mod telnet;
pub mod tunnel;
#[cfg(target_arch = "wasm32")]
mod webfs;
