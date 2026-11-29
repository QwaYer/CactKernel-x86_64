// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 CactOS Project

//! Rust core of the CactOS VFS.
//!
//! This crate owns the mount table, symlinks, node lifetime and path
//! resolution.  C filesystems are unchanged: they register through the C
//! `vfs_ops_t` table and the core calls into them.  The C-visible symbols that
//! `Cact/fs/vfs/vfs.c` used to define now live as thin thunks in `kernel_abi`,
//! so every C caller and the Rust `sched`/`rust_drm`/`rust_mm` externs bind as
//! before while this crate exposes plain `pub fn`s.
//!
//! The dentry cache, inode/superblock split and mount tree grow on top of it
//! without changing those symbols or the struct layouts.
//!
//! The crate is free of `unsafe`: every raw-pointer access goes through
//! `kernel_rust` (the graph's one `unsafe` crate), the C-ABI entry points live
//! in `kernel_abi`, and this crate forbids `unsafe` outright.

#![no_std]
#![forbid(unsafe_code)]
#![allow(non_camel_case_types)]
#![allow(non_snake_case)]

pub mod abi;
pub mod vfs_pure;

pub mod addr;
pub mod dcache;
pub mod file;
pub mod ops;
pub mod pipe;
pub mod sb;
pub mod vfs;

pub use abi::*;
