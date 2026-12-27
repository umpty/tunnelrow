//! Which connection goes through which VPN. An answer only comes in from where the question went out.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

pub const MOST_FLOWS: usize = 65_536;
const MOST_FRAGMENTS: usize = 1024;
const FRAGMENT_LIFE: Duration = Duration::from_secs(15);
const TCP_LIFE: Duration = Duration::from_hours(3);
const OTHER_LIFE: Duration = Duration::from_secs(180);
const LOOKED_AT: usize = 64;

/// The far end and the near port. The near address is always ours.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Key {
    pub protocol: u8,
    pub near: u16,
    pub far: IpAddr,
    pub far_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flow {
    pub tunnel: usize,
    /// The address that the program asked, when it is not the one that answers.
    pub asked: Option<IpAddr>,
    /// The version of the table that this was decided with.
    pub decided: u64,
    pub used: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FragmentKey {
    pub far: IpAddr,
    pub protocol: u8,
    pub id: u32,
    pub incoming: bool,
}

#[derive(Debug, Default)]
pub struct Flows {
    flows: HashMap<Key, Flow>,
    fragments: HashMap<FragmentKey, Flow>,
}

fn life(protocol: u8) -> Duration {
    if protocol == crate::packet::TCP {
        TCP_LIFE
    } else {
        OTHER_LIFE
    }
}

impl Flows {
    pub fn get(&mut self, key: &Key, now: Instant) -> Option<Flow> {
        let flow = self.flows.get_mut(key)?;
        if now.duration_since(flow.used) > life(key.protocol) {
            self.flows.remove(key);
            return None;
        }
        flow.used = now;
        Some(*flow)
    }

    pub fn put(&mut self, key: Key, flow: Flow) {
        if self.flows.len() >= MOST_FLOWS && !self.flows.contains_key(&key) {
            // The oldest of some is good enough, and costs the same with every size of the list.
            let oldest = self
                .flows
                .iter()
                .take(LOOKED_AT)
                .min_by_key(|(_, flow)| flow.used)
                .map(|(key, _)| *key);
            if let Some(oldest) = oldest {
                self.flows.remove(&oldest);
            }
        }
        self.flows.insert(key, flow);
    }

    pub fn fragment(&self, key: &FragmentKey, now: Instant) -> Option<Flow> {
        self.fragments
            .get(key)
            .copied()
            .filter(|flow| now.duration_since(flow.used) <= FRAGMENT_LIFE)
    }

    /// Remembers where the rest of a packet goes. A flood of first fragments only loses fragments.
    pub fn put_fragment(&mut self, key: FragmentKey, flow: Flow) {
        if self.fragments.len() >= MOST_FRAGMENTS {
            self.fragments
                .retain(|_, other| flow.used.duration_since(other.used) <= FRAGMENT_LIFE);
        }
        if self.fragments.len() < MOST_FRAGMENTS {
            self.fragments.insert(key, flow);
        }
    }

    pub fn sweep(&mut self, now: Instant) {
        self.flows
            .retain(|key, flow| now.duration_since(flow.used) <= life(key.protocol));
        self.fragments
            .retain(|_, flow| now.duration_since(flow.used) <= FRAGMENT_LIFE);
    }

    pub fn forget(&mut self, tunnel: usize) {
        self.flows.retain(|_, flow| flow.tunnel != tunnel);
        self.fragments.retain(|_, flow| flow.tunnel != tunnel);
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(near: u16, far: u32) -> Key {
        Key {
            protocol: 17,
            near,
            far: IpAddr::V4(far.into()),
            far_port: 53,
        }
    }

    #[test]
    fn a_flood_does_not_grow_the_list() {
        let now = Instant::now();
        let mut flows = Flows::default();
        for at in 0..u32::try_from(MOST_FLOWS).unwrap() + 5000 {
            flows.put(
                key(1, at),
                Flow {
                    tunnel: 0,
                    asked: None,
                    decided: 0,
                    used: now,
                },
            );
        }
        assert_eq!(flows.len(), MOST_FLOWS);
        for id in 0..5000 {
            let key = FragmentKey {
                far: IpAddr::V4(1.into()),
                protocol: 17,
                id,
                incoming: true,
            };
            flows.put_fragment(
                key,
                Flow {
                    tunnel: 0,
                    asked: None,
                    decided: 0,
                    used: now,
                },
            );
        }
        assert_eq!(flows.fragments.len(), MOST_FRAGMENTS);
    }

    #[test]
    fn an_old_flow_is_gone() {
        let now = Instant::now();
        let mut flows = Flows::default();
        flows.put(
            key(1, 1),
            Flow {
                tunnel: 0,
                asked: None,
                decided: 0,
                used: now,
            },
        );
        assert!(flows.get(&key(1, 1), now + OTHER_LIFE).is_some());
        assert!(flows.get(&key(1, 1), now + OTHER_LIFE * 3).is_none());
        flows.put(
            key(1, 1),
            Flow {
                tunnel: 0,
                asked: None,
                decided: 0,
                used: now,
            },
        );
        flows.sweep(now + OTHER_LIFE * 2);
        assert!(flows.is_empty());
    }
}
