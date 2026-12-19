//! The chunked transfer coding (RFC 9112, section 7.1), decoded as it arrives.
//!
//! A [`Decoder`] is fed whatever bytes the connection gave, split anywhere, and hands the body's
//! bytes to a sink as it finds them. It reads each chunk's size (hexadecimal), skips chunk
//! extensions, reads the last chunk and then the trailer section, which it drops. It stops at the
//! end of the message, so bytes after it (the next response on a kept-alive connection) are left
//! to the caller. Bounded: a chunk-size line longer than [`MAX_LINE`], a trailer section larger
//! than [`MAX_TRAILERS`] or a size that does not fit in 64 bits is refused. Malformed input is an
//! error in words, never a panic.
//!
//! A line may end in CRLF or a bare LF (section 2.2 lets a recipient take either).

/// The longest chunk-size line, its extensions included.
pub const MAX_LINE: usize = 4096;

/// The largest trailer section, its lines' ends included.
pub const MAX_TRAILERS: usize = 16 * 1024;

/// Where a [`Decoder`] is in the message.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum State {
    /// Reading a chunk-size line.
    #[default]
    Size,
    /// Inside a chunk's data, this many bytes still to come.
    Data(u64),
    /// After a chunk's data: its line end.
    DataEnd,
    /// Reading the trailer section, line by line.
    Trailers,
    /// The message ended.
    Done,
}

/// A chunked body's decoder: [`feed`](Self::feed) it bytes until it says the body ended.
#[derive(Clone, Debug, Default)]
pub struct Decoder {
    state: State,
    /// The line read so far (a chunk-size line or a trailer line), without its end.
    line: Vec<u8>,
    /// A CR seen as the last byte of the input, which a LF may follow.
    cr: bool,
    /// Trailer bytes read so far.
    trailers: usize,
}

/// What one [`Decoder::feed`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fed {
    /// Bytes of the input taken; those after them belong to whatever follows the body.
    pub used: usize,
    /// Whether the body ended (the last chunk and the trailer section were read).
    pub done: bool,
}

impl Decoder {
    /// A decoder at the start of a chunked body.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether the body ended.
    pub fn done(&self) -> bool {
        self.state == State::Done
    }

    /// Takes what it can of `input`, giving every byte of the body in it to `sink`, in order.
    /// After an error the decoder is of no further use.
    pub fn feed(&mut self, input: &[u8], sink: &mut dyn FnMut(&[u8])) -> Result<Fed, String> {
        let mut at = 0;
        while at < input.len() && self.state != State::Done {
            match self.state {
                State::Data(left) => {
                    let room = input.len() - at;
                    let take = usize::try_from(left).map_or(room, |l| l.min(room));
                    sink(&input[at..at + take]);
                    at += take;
                    let left = left - take as u64;
                    self.state = if left == 0 {
                        State::DataEnd
                    } else {
                        State::Data(left)
                    };
                }
                State::DataEnd => {
                    let b = input[at];
                    at += 1;
                    match (self.cr, b) {
                        (false, b'\r') => self.cr = true,
                        (_, b'\n') => {
                            self.cr = false;
                            self.state = State::Size;
                        }
                        _ => return Err("no line end after a chunk's data".to_owned()),
                    }
                }
                State::Size | State::Trailers => {
                    let Some(line) = self.line_from(input, &mut at)? else {
                        continue;
                    };
                    if self.state == State::Size {
                        let size = chunk_size(&line)?;
                        self.state = if size == 0 {
                            State::Trailers
                        } else {
                            State::Data(size)
                        };
                    } else if line.is_empty() {
                        self.state = State::Done;
                    }
                }
                State::Done => {}
            }
        }
        Ok(Fed {
            used: at,
            done: self.done(),
        })
    }

    /// Reads on in a line from `input` at `at`: the whole line (without its end) once its LF
    /// arrived, `None` if the input ended first. Bounded by [`MAX_LINE`] for a chunk-size line and
    /// [`MAX_TRAILERS`] for the trailer section.
    fn line_from(&mut self, input: &[u8], at: &mut usize) -> Result<Option<Vec<u8>>, String> {
        while *at < input.len() {
            let b = input[*at];
            *at += 1;
            if self.state == State::Trailers {
                self.trailers += 1;
                if self.trailers > MAX_TRAILERS {
                    return Err(format!("trailers larger than {MAX_TRAILERS} bytes"));
                }
            }
            if b == b'\n' {
                self.cr = false;
                return Ok(Some(std::mem::take(&mut self.line)));
            }
            if self.cr {
                return Err("a CR without its LF in a chunk's line".to_owned());
            }
            if b == b'\r' {
                self.cr = true;
                continue;
            }
            self.line.push(b);
            if self.state == State::Size && self.line.len() > MAX_LINE {
                return Err(format!("a chunk-size line longer than {MAX_LINE} bytes"));
            }
        }
        Ok(None)
    }
}

/// The size a chunk-size line names: hexadecimal digits, then optional whitespace and chunk
/// extensions (`;name[=value]`), which are skipped.
fn chunk_size(line: &[u8]) -> Result<u64, String> {
    let digits = line.iter().take_while(|b| b.is_ascii_hexdigit()).count();
    if digits == 0 {
        return Err(format!(
            "bad chunk size {:?}",
            String::from_utf8_lossy(&line[..line.len().min(32)])
        ));
    }
    let rest = &line[digits..];
    let rest = rest.trim_ascii_start();
    if !rest.is_empty() && rest[0] != b';' {
        return Err(format!(
            "bad chunk size {:?}",
            String::from_utf8_lossy(&line[..line.len().min(32)])
        ));
    }
    let mut size: u64 = 0;
    for &b in &line[..digits] {
        let d = u64::from(match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            _ => b - b'A' + 10,
        });
        size = size
            .checked_mul(16)
            .and_then(|s| s.checked_add(d))
            .ok_or("a chunk size larger than 64 bits")?;
    }
    Ok(size)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The whole of `input` fed at once: the body, the bytes used and whether it ended.
    fn decode(input: &[u8]) -> Result<(Vec<u8>, Fed), String> {
        let mut body = Vec::new();
        let fed = Decoder::new().feed(input, &mut |d| body.extend_from_slice(d))?;
        Ok((body, fed))
    }

    /// `input` fed in pieces of the lengths `cuts` gives (cycled), every piece from where the
    /// last one's used bytes ended: the body, the bytes used in all, and whether it ended.
    fn decode_in_pieces(input: &[u8], cuts: &[usize]) -> Result<(Vec<u8>, usize, bool), String> {
        let mut d = Decoder::new();
        let mut body = Vec::new();
        let mut at = 0;
        let mut k = 0;
        while at < input.len() && !d.done() {
            let end = (at + cuts[k % cuts.len()].max(1)).min(input.len());
            k += 1;
            let fed = d.feed(&input[at..end], &mut |b| body.extend_from_slice(b))?;
            if !d.done() {
                assert_eq!(
                    fed.used,
                    end - at,
                    "a decoder takes all it is given before the end"
                );
            }
            at += fed.used;
        }
        Ok((body, at, d.done()))
    }

    #[test]
    fn valid_bodies() {
        let after = b"HTTP/1.1 200 OK\r\n";
        for (input, body) in [
            (&b"0\r\n\r\n"[..], &b""[..]),
            (b"5\r\nhello\r\n0\r\n\r\n", b"hello"),
            (b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n", b"hello world"),
            (b"A\r\n0123456789\r\n0\r\n\r\n", b"0123456789"),
            (b"a\r\n0123456789\r\n0\r\n\r\n", b"0123456789"),
            (b"0005\r\nhello\r\n0000\r\n\r\n", b"hello"),
            (b"5;name=value\r\nhello\r\n0;last\r\n\r\n", b"hello"),
            (b"5 ;ext\r\nhello\r\n0\r\n\r\n", b"hello"),
            (b"5\nhello\n0\n\n", b"hello"),
            (
                b"5\r\nhello\r\n0\r\nExpires: never\r\nX-Trail: 1\r\n\r\n",
                b"hello",
            ),
        ] {
            let (got, fed) = decode(input).unwrap_or_else(|e| panic!("{input:?}: {e}"));
            assert_eq!(got, body, "{input:?}");
            assert_eq!(
                fed,
                Fed {
                    used: input.len(),
                    done: true
                },
                "{input:?}"
            );
            // What follows the body is left alone.
            let mut more = input.to_vec();
            more.extend_from_slice(after);
            let (got, fed) = decode(&more).unwrap();
            assert_eq!(
                (got.as_slice(), fed.used, fed.done),
                (body, input.len(), true)
            );
        }
    }

    #[test]
    fn malformed_bodies_are_refused_in_words() {
        let long_line = format!("5;{}\r\nhello\r\n0\r\n\r\n", "x".repeat(MAX_LINE));
        let big_trailers = format!("0\r\nX: {}\r\n\r\n", "y".repeat(MAX_TRAILERS));
        for (input, words) in [
            (&b"x\r\n"[..], "bad chunk size"),
            (b"\r\n", "bad chunk size"),
            (b"-5\r\nhello\r\n", "bad chunk size"),
            (b"5x\r\nhello\r\n", "bad chunk size"),
            (b"0x5\r\nhello\r\n", "bad chunk size"),
            (
                b"5\r\nhelloX\r\n0\r\n\r\n",
                "no line end after a chunk's data",
            ),
            (b"5\r\nhello\rX", "no line end after a chunk's data"),
            (b"5\rX\nhello", "a CR without its LF"),
            (b"10000000000000000\r\n", "larger than 64 bits"),
            (long_line.as_bytes(), "longer than 4096 bytes"),
            (big_trailers.as_bytes(), "trailers larger than"),
        ] {
            let e = decode(input).unwrap_err();
            assert!(e.contains(words), "{input:?}: {e}");
        }
        // The largest size that fits is a size, not an error (its data never comes here).
        let (body, fed) = decode(b"ffffffffffffffff\r\nab").unwrap();
        assert_eq!((body.as_slice(), fed.done), (&b"ab"[..], false));
    }

    #[test]
    fn an_unfinished_body_is_not_done() {
        for input in [
            &b"5\r\nhel"[..],
            b"5\r\nhello\r\n",
            b"0\r\n",
            b"0\r\nX: 1\r\n",
            b"5",
        ] {
            let (_, fed) = decode(input).unwrap();
            assert_eq!(
                fed,
                Fed {
                    used: input.len(),
                    done: false
                },
                "{input:?}"
            );
        }
    }

    #[test]
    fn every_split_point_gives_what_the_whole_gives() {
        let input =
            b"4;a=b\r\nWiki\r\n6\r\npedia \r\nE\r\nin \r\n\r\nchunks.\r\n0\r\nT: x\r\n\r\nNEXT";
        let (whole, fed) = decode(input).unwrap();
        assert_eq!(whole, b"Wikipedia in \r\n\r\nchunks.");
        assert_eq!(fed.used, input.len() - 4);
        // One byte at a time.
        assert_eq!(
            decode_in_pieces(input, &[1]).unwrap(),
            (whole.clone(), input.len() - 4, true)
        );
        // Two pieces, cut at every point.
        for cut in 1..input.len() {
            let mut d = Decoder::new();
            let mut body = Vec::new();
            let first = d
                .feed(&input[..cut], &mut |b| body.extend_from_slice(b))
                .unwrap();
            let second = d
                .feed(&input[first.used..], &mut |b| body.extend_from_slice(b))
                .unwrap();
            assert_eq!(body, whole, "cut at {cut}");
            assert_eq!(first.used + second.used, input.len() - 4, "cut at {cut}");
            assert!(second.done, "cut at {cut}");
        }
    }

    /// A small deterministic generator (xorshift64*), for the property below.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        fn below(&mut self, n: u64) -> usize {
            (self.next() % n) as usize
        }
    }

    /// `body` in the chunked coding, cut into chunks of the lengths `rng` picks, sizes in either
    /// case and with leading zeros now and then, with extensions and trailers now and then.
    fn chunk(body: &[u8], rng: &mut Rng) -> Vec<u8> {
        let mut out = Vec::new();
        let mut at = 0;
        while at < body.len() {
            let n = (1 + rng.below(40)).min(body.len() - at);
            let size = match rng.below(3) {
                0 => format!("{n:x}"),
                1 => format!("{n:X}"),
                _ => format!("00{n:x}"),
            };
            out.extend_from_slice(size.as_bytes());
            if rng.below(4) == 0 {
                out.extend_from_slice(b";ext=\"v\"");
            }
            out.extend_from_slice(b"\r\n");
            out.extend_from_slice(&body[at..at + n]);
            out.extend_from_slice(b"\r\n");
            at += n;
        }
        out.extend_from_slice(b"0\r\n");
        if rng.below(2) == 0 {
            out.extend_from_slice(b"Trailer-Field: value\r\n");
        }
        out.extend_from_slice(b"\r\n");
        out
    }

    #[test]
    fn any_body_chunked_any_way_decodes_to_itself() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for _ in 0..500 {
            let len = rng.below(300);
            let body: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            let coded = chunk(&body, &mut rng);
            let cuts: Vec<usize> = (0..1 + rng.below(5)).map(|_| 1 + rng.below(50)).collect();
            let (got, used, done) = decode_in_pieces(&coded, &cuts).unwrap();
            assert_eq!(got, body);
            assert_eq!((used, done), (coded.len(), true));
        }
    }

    #[test]
    fn malformed_input_never_panics() {
        let mut rng = Rng(7);
        for _ in 0..2000 {
            let len = rng.below(64);
            let input: Vec<u8> = (0..len)
                .map(|_| b"0123456789abcdefxX;= \r\n"[rng.below(23)])
                .collect();
            let cuts = [1 + rng.below(8)];
            let _ = decode_in_pieces(&input, &cuts);
        }
    }
}
