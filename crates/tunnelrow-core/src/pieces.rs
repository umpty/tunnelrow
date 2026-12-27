//! Putting packets together that came in pieces. Only for datagrams that a VPN inside another VPN waits for: all
//! others go on as they are, and the system puts them together.

use crate::packet::{self, Fragment, Parsed};
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

const MOST: usize = 64;
const MOST_PIECES: usize = 48;
const LARGEST: usize = 65_000;
const LIFE: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    tunnel: usize,
    source: IpAddr,
    id: u32,
}

#[derive(Debug)]
struct Partial {
    since: Instant,
    pieces: Vec<(usize, Vec<u8>)>,
    length: Option<usize>,
}

#[derive(Debug, Default)]
pub struct Pieces(HashMap<Key, Partial>);

impl Partial {
    /// Everything in order, when nothing is missing. Pieces that lie over each other never fit.
    fn whole(&self) -> Option<Vec<u8>> {
        let length = self.length?;
        let mut pieces: Vec<&(usize, Vec<u8>)> = self.pieces.iter().collect();
        pieces.sort_unstable_by_key(|(at, _)| *at);
        let mut body = Vec::with_capacity(length);
        for (at, piece) in pieces {
            if *at != body.len() {
                return None;
            }
            body.extend(piece);
        }
        (body.len() == length).then_some(body)
    }
}

impl Pieces {
    /// Takes a piece, and gives the whole packet with the last one.
    pub fn add(
        &mut self,
        tunnel: usize,
        bytes: &[u8],
        parsed: &Parsed,
        now: Instant,
    ) -> Option<Vec<u8>> {
        let (Fragment::First(id) | Fragment::Later(id)) = parsed.fragment else {
            return None;
        };
        let (at, more) = packet::place(bytes, parsed)?;
        let piece = bytes.get(parsed.transport..)?;
        if piece.is_empty() || at + piece.len() > LARGEST {
            return None;
        }
        let key = Key {
            tunnel,
            source: parsed.source,
            id,
        };
        self.0
            .retain(|_, partial| now.duration_since(partial.since) <= LIFE);
        if self.0.len() >= MOST && !self.0.contains_key(&key) {
            return None;
        }
        let partial = self.0.entry(key).or_insert(Partial {
            since: now,
            pieces: Vec::new(),
            length: None,
        });
        if partial.pieces.len() >= MOST_PIECES {
            self.0.remove(&key);
            return None;
        }
        partial.pieces.push((at, piece.to_vec()));
        if !more {
            partial.length = Some(at + piece.len());
        }
        let body = partial.whole()?;
        self.0.remove(&key);
        packet::whole(parsed, &body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pieces(data: &[u8], size: usize) -> (Vec<u8>, Vec<Vec<u8>>) {
        let whole = packet::datagram(
            "10.0.0.1:1".parse().unwrap(),
            "10.0.0.2:2".parse().unwrap(),
            data,
        )
        .unwrap();
        let body = &whole[20..];
        let cut = body.chunks(size).enumerate().map(|(at, piece)| {
            let more = (at + 1) * size < body.len();
            let mut packet = whole[..20].to_vec();
            packet.extend(piece);
            let length = u16::try_from(packet.len()).unwrap();
            packet[2..4].copy_from_slice(&length.to_be_bytes());
            packet[4..6].copy_from_slice(&[0, 9]);
            let field = u16::try_from(at * size / 8).unwrap() | if more { 0x2000 } else { 0 };
            packet[6..8].copy_from_slice(&field.to_be_bytes());
            packet
        });
        let cut = cut.collect();
        (whole, cut)
    }

    fn add(list: &mut Pieces, piece: &[u8], now: Instant) -> Option<Vec<u8>> {
        list.add(0, piece, &packet::parse(piece)?, now)
    }

    #[test]
    fn puts_pieces_together_in_any_order() {
        let (whole, cut) = pieces(&[7; 3000], 1400);
        for order in [[0, 1, 2], [2, 1, 0], [1, 0, 2]] {
            let mut list = Pieces::default();
            let now = Instant::now();
            assert_eq!(add(&mut list, &cut[order[0]], now), None);
            assert_eq!(add(&mut list, &cut[order[1]], now), None);
            let made = add(&mut list, &cut[order[2]], now).unwrap();
            assert_eq!(made[20..], whole[20..]);
            assert!(packet::intact(&made) && list.0.is_empty());
        }
    }

    #[test]
    fn a_flood_of_first_pieces_stays_small() {
        let (_, cut) = pieces(&[7; 3000], 1400);
        let mut list = Pieces::default();
        let now = Instant::now();
        for id in 0..5000_u16 {
            let mut piece = cut[0].clone();
            piece[4..6].copy_from_slice(&id.to_be_bytes());
            assert_eq!(add(&mut list, &piece, now), None);
        }
        assert_eq!(list.0.len(), MOST);
        for piece in &cut[..2] {
            assert_eq!(add(&mut list, piece, now + LIFE * 2), None);
        }
        assert!(add(&mut list, &cut[2], now + LIFE * 2).is_some());
    }

    #[test]
    fn pieces_that_lie_over_each_other_make_nothing() {
        let (_, cut) = pieces(&[7; 3000], 1400);
        let mut list = Pieces::default();
        let now = Instant::now();
        for piece in [&cut[0], &cut[0], &cut[1], &cut[2]] {
            assert_eq!(add(&mut list, piece, now), None);
        }
    }
}
