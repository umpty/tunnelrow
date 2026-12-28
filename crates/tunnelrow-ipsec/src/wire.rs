//! Messages of ISAKMP, RFC 2408: a header and a chain of payloads. Everything read here is hostile.

pub const HEADER: usize = 28;
const MOST_PAYLOADS: usize = 64;
const MOST_ATTRIBUTES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub ours: [u8; 8],
    pub theirs: [u8; 8],
    pub next: u8,
    pub version: u8,
    pub exchange: u8,
    pub flags: u8,
    pub message: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Payload<'a> {
    pub kind: u8,
    pub body: &'a [u8],
    /// Where the payload after this one starts, from the start of the chain.
    pub end: usize,
}

fn word(bytes: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.get(..4)?.try_into().ok()?))
}

fn half(bytes: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(bytes.get(..2)?.try_into().ok()?))
}

/// The header of a message, and everything behind it. `None` when the length is not what it says.
pub fn open(data: &[u8]) -> Option<(Header, &[u8])> {
    let head = data.get(..HEADER)?;
    let length = usize::try_from(word(&head[24..])?).ok()?;
    if length != data.len() {
        return None;
    }
    let header = Header {
        ours: head[..8].try_into().ok()?,
        theirs: head[8..16].try_into().ok()?,
        next: head[16],
        version: head[17],
        exchange: head[18],
        flags: head[19],
        message: word(&head[20..])?,
    };
    Some((header, &data[HEADER..]))
}

impl Header {
    pub fn message(&self, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER + body.len());
        out.extend(self.ours);
        out.extend(self.theirs);
        out.extend([self.next, self.version, self.exchange, self.flags]);
        out.extend(self.message.to_be_bytes());
        out.extend(size32(HEADER + body.len()));
        out.extend(body);
        out
    }
}

fn size32(size: usize) -> [u8; 4] {
    u32::try_from(size).unwrap_or(u32::MAX).to_be_bytes()
}

/// A size in two bytes. Nothing here is built that large.
pub(crate) fn size16(size: usize) -> [u8; 2] {
    u16::try_from(size).unwrap_or(u16::MAX).to_be_bytes()
}

/// The payloads of a chain. Bytes behind the last one are padding.
pub fn chain(first: u8, data: &[u8]) -> Option<Vec<Payload<'_>>> {
    let mut found = Vec::new();
    let (mut kind, mut at) = (first, 0);
    while kind != 0 {
        let rest = data.get(at..)?;
        let length = usize::from(half(rest.get(2..)?)?);
        let body = rest.get(4..length)?;
        at += length;
        if found.len() == MOST_PAYLOADS {
            return None;
        }
        found.push(Payload {
            kind,
            body,
            end: at,
        });
        kind = rest[0];
    }
    Some(found)
}

pub fn build(payloads: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (at, (_, body)) in payloads.iter().enumerate() {
        out.push(payloads.get(at + 1).map_or(0, |(kind, _)| *kind));
        out.push(0);
        out.extend(size16(body.len() + 4));
        out.extend(body);
    }
    out
}

/// A number that belongs to a transform, by its kind.
pub type Attribute = (u16, u32);

/// Attributes with a value of up to four bytes. Longer ones mean nothing to us.
pub fn attributes(mut data: &[u8]) -> Option<Vec<Attribute>> {
    let mut found = Vec::new();
    while !data.is_empty() {
        let kind = half(data)?;
        let value = half(data.get(2..)?)?;
        if found.len() == MOST_ATTRIBUTES {
            return None;
        }
        if kind & 0x8000 != 0 {
            found.push((kind & 0x7fff, u32::from(value)));
            data = &data[4..];
            continue;
        }
        let length = usize::from(value);
        let bytes = data.get(4..4 + length)?;
        if length <= 4 {
            let value = bytes
                .iter()
                .fold(0, |sum, byte| sum << 8 | u32::from(*byte));
            found.push((kind, value));
        }
        data = &data[4 + length..];
    }
    Some(found)
}

pub fn write_attributes(attributes: &[Attribute]) -> Vec<u8> {
    let mut out = Vec::new();
    for (kind, value) in attributes {
        if let Ok(value) = u16::try_from(*value) {
            out.extend((kind | 0x8000).to_be_bytes());
            out.extend(value.to_be_bytes());
        } else {
            out.extend(kind.to_be_bytes());
            out.extend([0, 4]);
            out.extend(value.to_be_bytes());
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transform {
    pub number: u8,
    pub id: u8,
    pub attributes: Vec<Attribute>,
}

impl Transform {
    pub fn get(&self, kind: u16) -> Option<u32> {
        let found = self.attributes.iter().find(|(other, _)| *other == kind);
        found.map(|(_, value)| *value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    pub number: u8,
    pub protocol: u8,
    pub spi: Vec<u8>,
    pub transforms: Vec<Transform>,
}

const PROPOSAL: u8 = 2;
const TRANSFORM: u8 = 3;
/// The internet, and nothing but identification: the only situation that anybody uses.
const SITUATION: [u8; 8] = [0, 0, 0, 1, 0, 0, 0, 1];

/// What a payload with proposals of IKE version 1 holds.
pub fn proposals(body: &[u8]) -> Option<Vec<Proposal>> {
    let rest = body.strip_prefix(&SITUATION)?;
    let mut found = Vec::new();
    for payload in chain(PROPOSAL, rest)? {
        let [number, protocol, size, count, rest @ ..] = payload.body else {
            return None;
        };
        let spi = rest.get(..usize::from(*size))?;
        let rest = &rest[spi.len()..];
        let mut transforms = Vec::new();
        for payload in chain(if *count == 0 { 0 } else { TRANSFORM }, rest)? {
            let [number, id, _, _, rest @ ..] = payload.body else {
                return None;
            };
            transforms.push(Transform {
                number: *number,
                id: *id,
                attributes: attributes(rest)?,
            });
        }
        if payload.kind != PROPOSAL || transforms.len() != usize::from(*count) {
            return None;
        }
        found.push(Proposal {
            number: *number,
            protocol: *protocol,
            spi: spi.to_vec(),
            transforms,
        });
    }
    Some(found)
}

pub fn write_proposal(proposal: &Proposal) -> Vec<u8> {
    let transforms: Vec<(u8, Vec<u8>)> = proposal
        .transforms
        .iter()
        .map(|transform| {
            let head = [transform.number, transform.id, 0, 0];
            let body = [&head[..], &write_attributes(&transform.attributes)].concat();
            (TRANSFORM, body)
        })
        .collect();
    let short = |size: usize| u8::try_from(size).unwrap_or(u8::MAX);
    let head = [
        proposal.number,
        proposal.protocol,
        short(proposal.spi.len()),
        short(transforms.len()),
    ];
    let body = [&head[..], &proposal.spi, &build(&transforms)].concat();
    [&SITUATION[..], &build(&[(PROPOSAL, body)])].concat()
}

/// What a notification says: its protocol, its kind, whom it is about, and its data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Notice<'a> {
    pub protocol: u8,
    pub kind: u16,
    pub spi: &'a [u8],
    pub data: &'a [u8],
}

/// Reads a notification without the four bytes that version 1 puts before it.
pub fn notice(body: &[u8]) -> Option<Notice<'_>> {
    let [protocol, size, high, low, rest @ ..] = body else {
        return None;
    };
    let size = usize::from(*size);
    Some(Notice {
        protocol: *protocol,
        kind: u16::from_be_bytes([*high, *low]),
        spi: rest.get(..size)?,
        data: rest.get(size..)?,
    })
}

pub fn write_notice(notice: &Notice<'_>) -> Vec<u8> {
    let size = u8::try_from(notice.spi.len()).unwrap_or(u8::MAX);
    let [high, low] = notice.kind.to_be_bytes();
    [&[notice.protocol, size, high, low], notice.spi, notice.data].concat()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn what_is_written_is_read_again() {
        let proposal = Proposal {
            number: 1,
            protocol: 3,
            spi: vec![1, 2, 3, 4],
            transforms: vec![Transform {
                number: 1,
                id: 12,
                attributes: vec![(1, 1), (2, 100_000)],
            }],
        };
        let body = write_proposal(&proposal);
        let read = proposals(&body).unwrap();
        assert_eq!(read, [proposal]);
        assert_eq!(read[0].transforms[0].get(2), Some(100_000));
        for length in 0..body.len() {
            assert_ne!(proposals(&body[..length]).map(|all| all.len()), Some(1));
        }
    }

    #[test]
    fn a_length_that_lies_is_refused() {
        assert_eq!(chain(1, &[0, 0, 0, 3]), None);
        assert_eq!(chain(1, &[0, 0, 0, 9, 1]), None);
        assert_eq!(chain(1, &[1, 0, 0, 4].repeat(100)), None);
        assert_eq!(notice(&[1, 200, 0, 1, 0]), None);
        assert_eq!(attributes(&[0, 1, 0, 9, 1]), None);
    }

    proptest! {
        #[test]
        fn noise_does_no_harm(noise in proptest::collection::vec(any::<u8>(), 0..400), kind: u8) {
            let _ = open(&noise);
            let _ = chain(kind, &noise);
            let _ = notice(&noise);
            let _ = attributes(&noise);
            let _ = proposals(&noise);
            let _ = proposals(&[&SITUATION[..], &noise].concat());
        }
    }
}
