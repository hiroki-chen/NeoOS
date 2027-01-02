//! Exhaust two consumers of A -> B and a producer returning C. Consumer
//! 0 takes one slot. Consumer 1 takes a batch of two and returns its first
//! slot immediately. Without exclusive consumption this can restore the
//! old head with a new successor while a stale pop is pending.

#[derive(Clone, Copy, Default)]
struct State {
    head: u8,
    link: [u8; 4],
    token: Option<usize>,
    pc: [u8; 3],
    seen: [u8; 3],
    next: [u8; 2],
    owned: u8,
}

impl State {
    fn step(mut self, id: usize, exclusive: bool) -> Option<Self> {
        let pc = self.pc[id];
        let i = self.seen[id] as usize;
        match pc {
            0 => {
                if exclusive && self.token.is_some() || self.head == 0 {
                    // A miss goes to another slab.
                    self.pc[id] = 6;
                    return Some(self);
                }
                if exclusive {
                    self.token = Some(id);
                }
            }
            1 => self.seen[id] = self.head,
            2 => {
                if i == 0 || self.owned & (1 << i) != 0 {
                    // Stale observation of a node already handed to a user.
                    return None;
                }
                self.next[id] = self.link[i];
            }
            3 => {
                if self.head != self.seen[id] {
                    self.pc[id] = 1;
                    return Some(self);
                }
                self.token = None;
                self.owned |= 1 << i;
                let next = self.next[id] as usize;
                if id == 1 && next != 0 {
                    self.owned |= 1 << next;
                    self.head = self.link[next];
                } else {
                    self.head = next as u8;
                }
                if id == 0 {
                    self.pc[id] = 6;
                    return Some(self);
                }
            }
            4 => self.link[i] = self.head,
            5 => {
                if self.link[i] != self.head {
                    self.pc[id] = 4;
                    return Some(self);
                }
                self.head = i as u8;
                self.owned &= !(1 << i);
            }
            _ => unreachable!(),
        }
        self.pc[id] += 1;
        Some(self)
    }

    fn explore(self, exclusive: bool, counts: &mut [usize; 2]) {
        if self.pc == [6; 3] {
            let mut seen = self.owned;
            let mut p = self.head;
            while p != 0 && seen & (1 << p) == 0 {
                seen |= 1 << p;
                p = self.link[p as usize];
            }
            counts[usize::from(p != 0 || seen != 0b1110)] += 1;
            return;
        }
        for id in 0..3 {
            if self.pc[id] < 6 {
                if let Some(s) = self.step(id, exclusive) {
                    s.explore(exclusive, counts);
                } else {
                    counts[1] += 1;
                }
            }
        }
    }
}

#[test]
fn partial_token_prevents_stale_pops() {
    let initial = State {
        head: 1,
        link: [0, 2, 0, 0],
        seen: [0, 0, 3],
        pc: [0, 0, 4],
        owned: 1 << 3,
        ..State::default()
    };
    let mut broken = [0; 2];
    initial.explore(false, &mut broken);
    let mut checked = [0; 2];
    initial.explore(true, &mut checked);
    println!("good/bad paths without token {broken:?}, with token {checked:?}");
    assert!(broken[1] > 0);
    assert!(checked[0] > 0);
    assert_eq!(checked[1], 0);
}
