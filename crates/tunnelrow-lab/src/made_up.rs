//! A kind of VPN that connects to nothing. It asks for a password, hands out addresses and answers every packet.
//! It shows what a driver has to do, and the tests of the service run on it.

use std::net::IpAddr;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::thread;
use tunnelrow_core::kind::{Answer, Driver, News, Purpose, Question, Running, Start, Teller};
use tunnelrow_core::profile::{Kind, Offer, Secrets};

pub const PASSWORD: &str = "right";
const QUEUE: usize = 64;

pub struct MadeUp;

enum Order {
    Packet(Vec<u8>),
    Answer(Answer),
    Renew,
}

struct Connection(SyncSender<Order>);

impl Driver for MadeUp {
    fn start(&self, start: Start) -> Result<Box<dyn Running>, String> {
        let Kind::MadeUp(made_up) = &start.profile.kind else {
            return Err("this is another kind of VPN".to_owned());
        };
        let user = made_up.user.clone();
        let kept = match &start.secrets {
            Some(Secrets::Texts(texts)) => texts.get(&Purpose::Password).cloned(),
            _ => None,
        };
        let (orders, heard) = sync_channel(QUEUE);
        thread::Builder::new()
            .name("made-up".to_owned())
            .spawn(move || {
                let kept = kept.map(|text| Answer::Text { text, keep: true });
                if sign_in(kept, &user, &heard, &start.news) {
                    connected(&heard, &start.news);
                }
            })
            .map_err(|error| error.to_string())?;
        Ok(Box::new(Connection(orders)))
    }
}

/// True when the password is right. It never tries one twice.
fn sign_in(mut answer: Option<Answer>, user: &str, heard: &Receiver<Order>, news: &Teller) -> bool {
    let mut why = None;
    loop {
        match answer.take() {
            Some(Answer::Text { text, .. }) if text.text() == PASSWORD => return true,
            Some(Answer::Text { .. }) => {
                news.tell(News::Refused(Purpose::Password));
                why = Some("the server did not take the password".to_owned());
            }
            Some(_) => {
                news.tell(News::Ended {
                    reason: "signing in was cancelled".to_owned(),
                });
                return false;
            }
            None => {}
        }
        news.tell(News::Ask(Question::Text {
            purpose: Purpose::Password,
            user: Some(user.to_owned()),
            reason: why.take(),
        }));
        answer = loop {
            match heard.recv() {
                Ok(Order::Answer(answer)) => break Some(answer),
                Ok(_) => {}
                // The service let go of it.
                Err(_) => return false,
            }
        };
    }
}

fn connected(heard: &Receiver<Order>, news: &Teller) {
    let mut last = 2;
    news.tell(News::Offer(offer(last)));
    while let Ok(order) = heard.recv() {
        let going = match order {
            Order::Packet(packet) => {
                answer(packet).is_none_or(|back| news.tell(News::Packet(back)))
            }
            Order::Renew => {
                last = if last == 2 { 3 } else { 2 };
                news.tell(News::Connecting) && news.tell(News::Offer(offer(last)))
            }
            Order::Answer(_) => true,
        };
        if !going {
            return;
        }
    }
}

/// Everything of 10.66.0.0/16 without one part, with an address that differs after every new connection.
pub fn offer(last: u8) -> Offer {
    Offer {
        addresses: vec![IpAddr::from([10, 66, 0, last])],
        networks: "10.66.0.0/16".parse().into_iter().collect(),
        excluded: "10.66.5.0/24".parse().into_iter().collect(),
        mtu: Some(1400),
        ..Offer::default()
    }
}

/// The packet as it comes back from whoever it went to: sender and receiver change places, and so do the ports.
/// The checksums stay right, because they add up the same.
fn answer(mut packet: Vec<u8>) -> Option<Vec<u8>> {
    let start = usize::from(packet.first()? & 15) * 4;
    if packet[0] >> 4 != 4 || packet.len() < start + 8 {
        return None;
    }
    let (sender, receiver) = packet.get_mut(12..20)?.split_at_mut(4);
    sender.swap_with_slice(receiver);
    let (from, to) = packet.get_mut(start..start + 4)?.split_at_mut(2);
    from.swap_with_slice(to);
    Some(packet)
}

impl Running for Connection {
    fn packet(&mut self, packet: &[u8]) {
        let _ = self.0.try_send(Order::Packet(packet.to_vec()));
    }

    fn answer(&mut self, answer: Answer) {
        let _ = self.0.try_send(Order::Answer(answer));
    }

    fn renew(&mut self) {
        let _ = self.0.try_send(Order::Renew);
    }
}
