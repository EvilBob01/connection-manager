//! Alacritty - The GPU Enhanced Terminal.

#![warn(rust_2018_idioms, future_incompatible)]
#![deny(clippy::all, clippy::if_not_else, clippy::enum_glob_use)]
#![cfg_attr(clippy, deny(warnings))]

pub mod event;
#[cfg(not(any(target_arch = "wasm32", target_os = "android")))]
pub mod event_loop;
pub mod grid;
pub mod index;
pub mod selection;
pub mod sync;
pub mod term;
#[cfg(not(any(target_arch = "wasm32", target_os = "android")))]
pub mod thread;
#[cfg(not(any(target_arch = "wasm32", target_os = "android")))]
pub mod tty;
pub mod vi_mode;

pub use crate::grid::Grid;
pub use crate::term::Term;
pub use vte;
