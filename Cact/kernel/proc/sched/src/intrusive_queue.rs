// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 CactOS Project

//! Pure generic intrusive singly-linked FIFO queue.
//!
//! A node stores its own link, so a `TaskStruct` is never copied and can sit in
//! a queue without any allocation.  The queue owns no memory and only needs the
//! `Link` accessor, which the kernel implements for `TaskStruct` (mapping the
//! link to its `queue_next` field) and the host tests implement for a plain
//! struct.
//!
//! The accessors are associated functions taking the node as a raw pointer, so
//! the queue itself never dereferences a pointer: it only moves pointer values
//! around, and each `Link` implementation decides how (safely) to reach the
//! link field.  That keeps this module free of `unsafe` while it stays the
//! single source of truth for the MLFQ queue mechanics, unit-tested on the host
//! by `Kernel-Unit-Tests-for-Cact/` (P2.1).

use core::ptr;

/// A node that can be threaded onto an [`IntrusiveQueue`].  `next`/`set_next`
/// are associated functions so a `Link` implementation can reach the link field
/// through whatever safe accessor it has (the kernel's uses `kernel_rust::ptr`).
pub trait Link: Sized {
    /// The next node in the queue, or null.
    fn next(node: *mut Self) -> *mut Self;
    /// Overwrite the next-node link.
    fn set_next(node: *mut Self, next: *mut Self);
}

/// An intrusive FIFO.  Invariants: `count` equals the number of nodes reachable
/// from `head`; `tail` is null iff `head` is null; a popped/removed node's link
/// is cleared.
pub struct IntrusiveQueue<T: Link> {
    head: *mut T,
    tail: *mut T,
    count: u32,
}

impl<T: Link> IntrusiveQueue<T> {
    pub const fn new() -> Self {
        Self { head: ptr::null_mut(), tail: ptr::null_mut(), count: 0 }
    }

    pub fn is_empty(&self) -> bool {
        self.head.is_null()
    }

    pub fn count(&self) -> u32 {
        self.count
    }

    /// The node at the head of the queue, or null when empty.  It is *not*
    /// unlinked, so it is still owned by the queue and must not be modified
    /// (except by the queue itself).
    pub fn head(&self) -> *mut T {
        self.head
    }

    /// Append `node` at the tail.
    pub fn push(&mut self, node: &mut T) {
        let p: *mut T = node;
        T::set_next(p, ptr::null_mut());
        if self.tail.is_null() {
            self.head = p;
        } else {
            // `self.tail` is non-null and, by the invariant, points at a live
            // node still owned by this queue; this only rewrites its link.
            T::set_next(self.tail, p);
        }
        self.tail = p;
        self.count += 1;
    }

    /// Remove and return the head node, or null when empty.
    pub fn pop(&mut self) -> *mut T {
        if self.head.is_null() {
            return ptr::null_mut();
        }
        let t = self.head;
        self.head = T::next(t);
        if self.head.is_null() {
            self.tail = ptr::null_mut();
        }
        // Clearing the popped node's link keeps the invariant.
        T::set_next(t, ptr::null_mut());
        self.count -= 1;
        t
    }

    /// Unlink `node` from anywhere in the queue.  Returns `true` if it was
    /// present.  A null `node` is a no-op.
    pub fn remove(&mut self, node: *mut T) -> bool {
        if node.is_null() {
            return false;
        }
        let mut prev: *mut T = ptr::null_mut();
        let mut cur = self.head;
        while !cur.is_null() {
            if cur == node {
                let node_next = T::next(node);
                if prev.is_null() {
                    self.head = node_next;
                } else {
                    // `prev` was reached by walking this queue's chain, so it is
                    // a live node still owned by the queue.
                    T::set_next(prev, node_next);
                }
                if self.tail == node {
                    self.tail = prev;
                }
                self.count -= 1;
                T::set_next(node, ptr::null_mut());
                return true;
            }
            prev = cur;
            cur = T::next(cur);
        }
        false
    }

    /// Drop every node (their links are cleared).
    pub fn clear(&mut self) {
        while !self.pop().is_null() {}
    }
}
