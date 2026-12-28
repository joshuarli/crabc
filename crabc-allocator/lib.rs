//! A bitmap-based Rust allocator extracted from Bun. See `README.md` for its design.
#![no_std]
#![deny(unsafe_code)]
#![cfg_attr(bun_asan, feature(sanitize))]
#![feature(thread_local)]

#[cfg(not(target_os = "linux"))]
compile_error!("crabc-allocator requires Linux");

mod arena;
#[forbid(unsafe_code)]
mod bitmap;
#[forbid(unsafe_code)]
mod bits;
#[allow(unsafe_code)]
mod block;
#[allow(unsafe_code)]
mod capi;
#[allow(unsafe_code)]
mod cell;
#[forbid(unsafe_code)]
mod class;
#[allow(unsafe_code)]
mod cpu;
#[forbid(unsafe_code)]
mod free;
#[allow(unsafe_code)]
mod global;
mod heap;
#[forbid(unsafe_code)]
mod huge;
#[forbid(unsafe_code)]
mod inbox;
#[forbid(unsafe_code)]
mod list;
#[forbid(unsafe_code)]
mod lock;
#[forbid(unsafe_code)]
mod map;
#[allow(unsafe_code)]
mod meta;
#[forbid(unsafe_code)]
mod options;
#[forbid(unsafe_code)]
mod orphans;
#[allow(unsafe_code)]
mod os;
mod page;

#[forbid(unsafe_code)]
mod report;
#[forbid(unsafe_code)]
mod run;
#[forbid(unsafe_code)]
mod sample;
#[forbid(unsafe_code)]
mod scavenger;
#[forbid(unsafe_code)]
mod shard;
#[forbid(unsafe_code)]
mod slab;
mod spares;

mod sweep;
#[forbid(unsafe_code)]
mod thread;

pub use global::Global;
pub use os::initialize;
#[allow(unsafe_code)]
pub mod abi;

#[cfg(test)]
extern crate std;
#[cfg(test)]
#[allow(unsafe_code)]
#[path = "donor/allocator.rs"]
mod donor;
#[cfg(test)]
use capi::*;
