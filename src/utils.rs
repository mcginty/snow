use core::ops::{Deref, DerefMut};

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

/// Wrapper that wipes its contents on drop when the `zeroize` feature is enabled.
#[cfg(feature = "zeroize")]
pub(crate) use zeroize::Zeroizing;

/// No-op stand-in for `zeroize::Zeroizing`, so call sites don't need to be feature-gated.
#[cfg(not(feature = "zeroize"))]
pub(crate) struct Zeroizing<T>(T);

#[cfg(not(feature = "zeroize"))]
impl<T> Zeroizing<T> {
    pub(crate) fn new(inner: T) -> Self {
        Self(inner)
    }
}

#[cfg(not(feature = "zeroize"))]
impl<T> Deref for Zeroizing<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

#[cfg(not(feature = "zeroize"))]
impl<T> DerefMut for Zeroizing<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

/// Overwrite `buf` with zeroes in a way the compiler won't optimize out, when the `zeroize`
/// feature is enabled. A no-op otherwise.
#[inline]
pub(crate) fn wipe(buf: &mut [u8]) {
    #[cfg(feature = "zeroize")]
    zeroize::Zeroize::zeroize(buf);
    #[cfg(not(feature = "zeroize"))]
    let _ = buf;
}

#[cfg(all(test, feature = "zeroize"))]
mod tests {
    use super::*;

    #[test]
    fn wipe_zeroes_buffer() {
        let mut buf = [0xAB_u8; 32];
        wipe(&mut buf);
        assert_eq!(buf, [0_u8; 32]);
    }
}
