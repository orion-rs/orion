// MIT License

// Copyright (c) 2026 The orion Developers

// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:

// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.

// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

use crate::{
    errors::UnknownCryptoError,
    hazardous::hash::blake3::{
        cvstack::{FinalizeCommand, PushCommand, TreeStack},
        internal::{CHUNK_LEN, CHUNK_START, ChunkState, IV, OutputReader, PARENT, compress},
    },
    hazardous::mac::blake3::SecretKey,
    util::array_chunks,
};
use core::cmp::min;
use subtle::{Choice, ConstantTimeEq};

/// BLAKE3 internal state.
#[derive(Clone)]
pub struct Blake3State {
    key: [u32; 8],
    flags: u32,
    chunk: ChunkState,
    chain_values: TreeStack,
    total_chunks: u64,
    is_finalized: bool,
    pub(crate) squeezer: Option<OutputReader>,
}

impl PartialEq<Blake3State> for Blake3State {
    fn eq(&self, other: &Blake3State) -> bool {
        let squeezer_eq = match (&self.squeezer, &other.squeezer) {
            (Some(lhs), Some(rhs)) => lhs.ct_eq(rhs),
            (None, None) => Choice::from(1u8),
            _ => Choice::from(0u8),
        };

        (self.key.ct_eq(&other.key)
            & self.chunk.ct_eq(&other.chunk)
            & self.chain_values.ct_eq(&other.chain_values)
            & self.total_chunks.ct_eq(&other.total_chunks)
            & u8::from(self.is_finalized).ct_eq(&u8::from(other.is_finalized))
            & squeezer_eq)
            .into()
    }
}

#[cfg(feature = "zeroize")]
impl Drop for Blake3State {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.key.zeroize();
    }
}

impl core::fmt::Debug for Blake3State {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Blake3State {{***OMITTED***}}",)
    }
}

impl Blake3State {
    fn parse_key(key: &SecretKey) -> [u32; 8] {
        debug_assert_eq!(key.len(), 32);
        let mut words = [0u32; 8];
        for (word, bytes) in words.iter_mut().zip(array_chunks(key.unprotected_as_ref())) {
            *word = u32::from_le_bytes(*bytes);
        }

        words
    }

    pub(crate) fn new(key: &SecretKey, flags: u32) -> Self {
        let key_words = Self::parse_key(key);
        Self {
            key: key_words,
            flags,
            chunk: ChunkState::new(&key_words, 0, CHUNK_START | flags),
            chain_values: TreeStack::new(compress),
            total_chunks: 0,
            is_finalized: false,
            squeezer: None,
        }
    }

    pub(crate) fn new_with_iv(flags: u32) -> Self {
        Self {
            key: IV,
            flags,
            chunk: ChunkState::new(&IV, 0, CHUNK_START | flags),
            chain_values: TreeStack::new(compress),
            total_chunks: 0,
            is_finalized: false,
            squeezer: None,
        }
    }

    pub(crate) fn reset(&mut self) {
        self.chunk = ChunkState::new(&self.key, 0, CHUNK_START | self.flags);
        self.chain_values = TreeStack::new(compress);
        self.total_chunks = 0;
        self.is_finalized = false;
        self.squeezer = None;
    }

    /// Update state with `data`. This can be called multiple times.
    pub(crate) fn absorb(&mut self, data: &[u8], flags: u32) -> Result<(), UnknownCryptoError> {
        if self.is_finalized {
            return Err(UnknownCryptoError);
        }
        debug_assert!(self.squeezer.is_none());

        let mut data_view = data;
        while !data_view.is_empty() {
            if self.chunk.len() == CHUNK_LEN {
                self.flush_state(flags)?;
            }

            let want = CHUNK_LEN
                .checked_sub(self.chunk.len())
                .ok_or(UnknownCryptoError)?;
            let (chunk, rest) = data_view
                .split_at_checked(min(want, data_view.len()))
                .ok_or(UnknownCryptoError)?;
            self.chunk.update(chunk)?;

            data_view = rest;
        }

        Ok(())
    }

    fn flush_state(&mut self, flags: u32) -> Result<(), UnknownCryptoError> {
        // If this errors, then size limit is reached.
        self.total_chunks = self.total_chunks.checked_add(1).ok_or(UnknownCryptoError)?;

        // Get final chaining value
        let is_root = false;
        let cv = self.chunk.finalize_chunk(is_root).truncate();

        // Push it to the tree stack
        self.chain_values.push(PushCommand {
            next_cv: cv,
            total_chunks: self.total_chunks,
            key_words: self.key,
            flags: flags | PARENT,
        })?;

        // Reset state
        self.chunk = ChunkState::new(&self.key, self.total_chunks, flags | CHUNK_START);

        Ok(())
    }

    pub(crate) fn squeeze(
        &mut self,
        out_slice: &mut [u8],
        flags: u32,
    ) -> Result<(), UnknownCryptoError> {
        if let Some(ctx) = self.squeezer.as_mut() {
            ctx.squeeze(out_slice)?;
        } else {
            // should only be callable once.
            debug_assert!(!self.is_finalized);
            self.is_finalized = true;
            let is_root = self.total_chunks == 0;

            let mut squeezer = if is_root {
                self.chunk.root_output(is_root)
            } else {
                let current_state = self.chunk.finalize_chunk(is_root);
                self.chain_values.root_output(FinalizeCommand {
                    current_cv: current_state.truncate(),
                    key_words: self.key,
                    flags: flags | PARENT,
                })?
            };

            squeezer.squeeze(out_slice)?;
            self.squeezer = Some(squeezer);
        }

        Ok(())
    }
}

#[cfg(test)]
mod test {

    #[test]
    #[cfg(feature = "safe_api")]
    // format! is only available with std
    fn test_state_omitted_debug() {
        use super::*;
        let state = Blake3State::new_with_iv(0u32);

        let test_debug_contents = format!("{:?}", state);
        assert!(!test_debug_contents.contains(&format!("{:?}", state.key)));
        assert!(!test_debug_contents.contains(&format!("{:?}", state.flags)));
        assert!(!test_debug_contents.contains(&format!("{:?}", state.chunk)));
        assert!(!test_debug_contents.contains(&format!("{:?}", state.chain_values)));
        assert!(!test_debug_contents.contains(&format!("{:?}", state.total_chunks)));
        assert!(!test_debug_contents.contains(&format!("{:?}", state.is_finalized)));
        // Option<OutputReader> no Debug impl
    }

    #[test]
    fn test_state_partial_eq() {
        use super::*;

        // Input ending in the first block, in a later block and in a later chunk.
        for len in [1, 65, CHUNK_LEN + 1] {
            let mut state0 = Blake3State::new_with_iv(0u32);
            state0.absorb(&[0u8; CHUNK_LEN][..len - 1], 0u32).unwrap();
            let mut state1 = state0.clone();
            let mut state2 = state0.clone();

            // The last, still buffered, byte is all that sets state2 apart.
            state0.absorb(&[1u8], 0u32).unwrap();
            state1.absorb(&[1u8], 0u32).unwrap();
            state2.absorb(&[2u8], 0u32).unwrap();
            assert_eq!(state0, state1);
            assert_ne!(state0, state2);

            state0.squeeze(&mut [0u8; 32], 0u32).unwrap();
            assert_ne!(state0, state1);

            state1.squeeze(&mut [0u8; 32], 0u32).unwrap();
            state2.squeeze(&mut [0u8; 32], 0u32).unwrap();
            assert_eq!(state0, state1);
            assert_ne!(state0, state2);

            state1.squeeze(&mut [0u8; 1], 0u32).unwrap();
            assert_ne!(state0, state1);
        }
    }
}
