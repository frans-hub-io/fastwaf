//! The framing filter and hyper agree on generated request streams.

mod differential;

use proptest::prelude::*;

const PIECES: &[&str] = &[
    "GET /a HTTP/1.1\r\nHost: a\r\n\r\n",
    "POST /b HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\n",
    "POST /c HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n",
    "PUT /d HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
    "GET /e HTTP/1.0\r\nHost: a\r\n\r\n",
    "5\r\nhello\r\n",
    "0005\r\nab\r\nc\r\n",
    "0\r\n\r\n",
    "0\r\nX-T: 1\r\n\r\n",
    "hello",
    "\r\n",
    "\n",
    "\r",
    " ",
    "Host: b\r\n",
    "Content-Length: 5\r\n",
    "Transfer-Encoding: chunked\r\n",
    "GET / HTTP/1.1\r\n",
];

#[test]
fn known_streams_are_compared() {
    let stream = [
        PIECES[0], PIECES[1], "GET /", PIECES[2], PIECES[5], PIECES[8], PIECES[0],
    ];
    assert_eq!(differential::compare(stream.concat().as_bytes()), 4);
    let closing = [PIECES[3], PIECES[0]].concat();
    assert_eq!(differential::compare(closing.as_bytes()), 1);
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 3000, ..ProptestConfig::default() })]

    #[test]
    fn boundaries_agree(
        pieces in prop::collection::vec(prop::sample::select(PIECES), 1..9),
        flip in prop::option::of((any::<prop::sample::Index>(), any::<u8>())),
    ) {
        let mut data = pieces.concat().into_bytes();
        if let Some((at, byte)) = flip {
            let at = at.index(data.len());
            data[at] = byte;
        }
        differential::compare(&data);
    }
}
