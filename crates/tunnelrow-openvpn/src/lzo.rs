//! Opens packets that an old server compressed with LZO. Nothing is ever compressed here.

/// `None` for anything that is not whole, points outside of itself, or gets larger than `most`.
pub(crate) fn open(data: &[u8], most: usize) -> Option<Vec<u8>> {
    let mut input = Input {
        data,
        most,
        out: Vec::new(),
    };
    let mut state = 0;
    if let first @ 18.. = *data.first()? {
        input.byte()?;
        let count = usize::from(first) - 17;
        input.literals(count)?;
        state = count.min(4);
    }
    loop {
        let code = usize::from(input.byte()?);
        let (distance, length, after) = match code {
            0..16 if state == 0 => {
                let count = if code == 0 { input.long(15)? } else { code };
                input.literals(count + 3)?;
                state = 4;
                continue;
            }
            0..16 => {
                let far = (code >> 2) + (usize::from(input.byte()?) << 2);
                if state == 4 {
                    (far + 2049, 3, code & 3)
                } else {
                    (far + 1, 2, code & 3)
                }
            }
            64.. => {
                let far = (code >> 2 & 7) + (usize::from(input.byte()?) << 3);
                (far + 1, (code >> 5) + 1, code & 3)
            }
            32..64 => {
                let length = if code == 32 {
                    input.long(31)?
                } else {
                    code & 31
                };
                let pair = input.pair()?;
                ((pair >> 2) + 1, length + 2, pair & 3)
            }
            _ => {
                let length = if code.is_multiple_of(8) {
                    input.long(7)?
                } else {
                    code & 7
                };
                let pair = input.pair()?;
                let far = ((code & 8) << 11) + (pair >> 2);
                if far == 0 {
                    // The mark of the end, which nothing may follow.
                    return (length == 1 && input.data.is_empty()).then_some(input.out);
                }
                (far + 0x4000, length + 2, pair & 3)
            }
        };
        input.again(distance, length)?;
        input.literals(after)?;
        state = after;
    }
}

struct Input<'a> {
    data: &'a [u8],
    most: usize,
    out: Vec<u8>,
}

impl Input<'_> {
    fn byte(&mut self) -> Option<u8> {
        let (first, rest) = self.data.split_first()?;
        self.data = rest;
        Some(*first)
    }

    fn pair(&mut self) -> Option<usize> {
        Some(usize::from(self.byte()?) | usize::from(self.byte()?) << 8)
    }

    /// A number that goes on for as long as there are zeros.
    fn long(&mut self, base: usize) -> Option<usize> {
        let mut length = base;
        loop {
            match self.byte()? {
                0 if length < self.most => length += 255,
                0 => return None,
                last => return Some(length + usize::from(last)),
            }
        }
    }

    fn literals(&mut self, count: usize) -> Option<()> {
        let (these, rest) = self.data.split_at_checked(count)?;
        if self.out.len() + count > self.most {
            return None;
        }
        self.out.extend_from_slice(these);
        self.data = rest;
        Some(())
    }

    fn again(&mut self, distance: usize, length: usize) -> Option<()> {
        let start = self.out.len().checked_sub(distance)?;
        if self.out.len() + length > self.most {
            return None;
        }
        // What is copied can overlap with what is written.
        for at in start..start + length {
            self.out.push(self.out[at]);
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn opens_what_the_library_made() {
        for (packed, text) in include!("lzo-samples.in") {
            let bytes: Vec<u8> = (0..packed.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&packed[at..at + 2], 16).unwrap())
                .collect();
            assert!(open(&bytes, 70_000).unwrap() == text, "{packed}");
            assert!(open(&bytes, text.len().saturating_sub(1)).is_none() || text.is_empty());
            for length in 0..bytes.len() {
                assert!(open(&bytes[..length], 70_000).is_none());
            }
        }
    }

    proptest! {
        #[test]
        fn nothing_breaks_it(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
            prop_assert!(open(&bytes, 2000).is_none_or(|out| out.len() <= 2000));
        }
    }
}
