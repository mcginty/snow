use core::ops::{Deref, DerefMut};

#[cfg(feature = "mlkem")]
use crate::error::Error;

/// Toggle is similar to Option, except that even in the Off/"None" case, there is still
/// an owned allocated inner object. This is useful for holding onto pre-allocated objects
/// that can be toggled as enabled.
#[derive(Clone, Copy)]
pub struct Toggle<T> {
    inner: T,
    on: bool,
}

impl<T> Toggle<T> {
    pub fn on(inner: T) -> Self {
        Self { inner, on: true }
    }

    pub fn off(inner: T) -> Self {
        Self { inner, on: false }
    }

    pub fn enable(&mut self) {
        self.on = true;
    }

    pub fn is_on(&self) -> bool {
        self.on
    }

    pub fn get(&self) -> Option<&T> {
        if self.on { Some(&self.inner) } else { None }
    }
}

impl<T> Deref for Toggle<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.inner
    }
}

impl<T> DerefMut for Toggle<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

/// Split the next `len` bytes off the front of `input`.
#[cfg(feature = "mlkem")]
pub fn take<'a>(input: &mut &'a [u8], len: usize) -> Result<&'a [u8], Error> {
    let (head, tail) = input.split_at_checked(len).ok_or(Error::Input)?;
    *input = tail;
    Ok(head)
}
