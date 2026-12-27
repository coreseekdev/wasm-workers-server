use crate::fs;
use std::collections::HashMap;
use std::io::{self, BufReader, Read};

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

pub fn boundary_from_content_type(content_type: &str) -> Option<String> {
    for part in content_type.split(';').skip(1) {
        let trimmed = part.trim();
        let (k, v) = trimmed.split_once('=')?;
        if k.trim().eq_ignore_ascii_case("boundary") {
            let val = v.trim().trim_matches('"').to_string();
            if !val.is_empty() && val.len() <= 200 && val.is_ascii() {
                return Some(val);
            }
        }
    }
    None
}

fn parse_disposition_params(value: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut i = 0usize;
    let bytes = value.as_bytes();
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t' || bytes[i] == b';') {
            i += 1;
        }
        let start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b';' {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] != b'=' {
            if bytes[i] == b';' {
                i += 1;
                continue;
            }
            break;
        }
        let key = value[start..i].trim().to_ascii_lowercase();
        i += 1;
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        let val;
        if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let mut s = String::new();
            while i < bytes.len() {
                let b = bytes[i];
                if b == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    s.push('"');
                    i += 2;
                    continue;
                }
                if b == b'"' {
                    i += 1;
                    break;
                }
                s.push(b as char);
                i += 1;
            }
            val = s;
        } else {
            let vs = i;
            while i < bytes.len() && bytes[i] != b';' {
                i += 1;
            }
            val = value[vs..i].trim().to_string();
        }
        if key == "filename*" && val.to_ascii_lowercase().starts_with("utf-8''") {
            out.insert("filename".to_string(), percent_decode(&val[7..]));
        } else if !key.is_empty() {
            out.insert(key, val);
        }
    }
    out
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex_val(b[i + 1]), hex_val(b[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    NeedPreamble,
    NeedHeaders,
    InPartBody,
    Done,
}

pub struct Multipart<R: Read> {
    reader: BufReader<R>,
    boundary_marker: Vec<u8>,
    delimiter: Vec<u8>,
    buf: Vec<u8>,
    pos: usize,
    eof: bool,
    state: State,
    current_part_consumed_boundary: bool,
}

impl<R: Read> Multipart<R> {
    pub fn new(reader: R, boundary: &str) -> io::Result<Self> {
        if boundary.is_empty()
            || boundary.len() > 200
            || boundary.contains('\r')
            || boundary.contains('\n')
        {
            return Err(invalid("invalid multipart boundary"));
        }
        let marker = format!("--{boundary}");
        let delimiter = format!("\r\n--{boundary}");
        Ok(Self {
            reader: BufReader::with_capacity(16 * 1024, reader),
            boundary_marker: marker.into_bytes(),
            delimiter: delimiter.into_bytes(),
            buf: Vec::with_capacity(32 * 1024),
            pos: 0,
            eof: false,
            state: State::NeedPreamble,
            current_part_consumed_boundary: false,
        })
    }

    fn find_subslice(&self, from: usize) -> Option<usize> {
        let needle = &self.delimiter;
        if self.buf.len().saturating_sub(from) < needle.len() {
            return None;
        }
        self.buf[from..]
            .windows(needle.len())
            .position(|w| w == needle)
            .map(|p| from + p)
    }

    fn compact(&mut self) {
        if self.pos > 0 {
            let consumed = self.pos;
            self.buf.drain(..consumed);
            self.pos = 0;
        }
    }

    fn ensure_available(&mut self, needed: usize) -> io::Result<usize> {
        while self.buf.len().saturating_sub(self.pos) < needed && !self.eof {
            let mut chunk = [0u8; 16 * 1024];
            let n = self.reader.read(&mut chunk)?;
            if n == 0 {
                self.eof = true;
            } else {
                self.buf.extend_from_slice(&chunk[..n]);
            }
        }
        Ok(self.buf.len() - self.pos)
    }

    fn read_line(&mut self) -> io::Result<Option<Vec<u8>>> {
        let mut line = Vec::with_capacity(128);
        loop {
            if self.pos >= self.buf.len() {
                self.compact();
                if self.eof {
                    return Ok(if line.is_empty() { None } else { Some(line) });
                }
                self.ensure_available(1)?;
                if self.pos >= self.buf.len() {
                    continue;
                }
            }
            let b = self.buf[self.pos];
            self.pos += 1;
            if b == b'\n' {
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(Some(line));
            }
            line.push(b);
            if line.len() > 8192 {
                return Err(invalid("multipart line exceeds 8192 bytes"));
            }
        }
    }

    fn line_is_preamble_boundary(&self, line: &[u8]) -> Option<bool> {
        let trimmed = trim_spaces(line);
        if trimmed == self.boundary_marker.as_slice() {
            Some(false)
        } else {
            let mut close = self.boundary_marker.clone();
            close.extend_from_slice(b"--");
            if trimmed == close.as_slice() {
                Some(true)
            } else {
                None
            }
        }
    }

    fn consume_boundary_trailer(&mut self) -> io::Result<State> {
        // Caller guarantees pos is at delimiter start; advance past delimiter.
        if self.buf.len() - self.pos < self.delimiter.len() {
            self.compact();
            self.ensure_available(self.delimiter.len() + 8)?;
        }
        self.pos += self.delimiter.len();
        loop {
            self.ensure_available(2)?;
            let avail = self.buf.len() - self.pos;
            if avail == 0 {
                if self.eof {
                    self.state = State::Done;
                    return Ok(self.state);
                }
            }
            let b = self.buf[self.pos];
            if b == b' ' || b == b'\t' {
                self.pos += 1;
                continue;
            }
            if b == b'-' {
                if avail < 2 {
                    return Err(invalid("truncated closing multipart boundary"));
                }
                if self.buf[self.pos + 1] != b'-' {
                    return Err(invalid("malformed multipart boundary suffix"));
                }
                self.pos += 2;
                // Consume trailing optional CRLF on closing boundary.
                let _ = self.read_line();
                self.state = State::Done;
                return Ok(self.state);
            }
            if b == b'\r' {
                if avail < 2 {
                    self.ensure_available(2)?;
                }
                if self.buf[self.pos + 1] != b'\n' {
                    return Err(invalid("expected CRLF after multipart boundary"));
                }
                self.pos += 2;
                self.state = State::NeedHeaders;
                return Ok(self.state);
            }
            if b == b'\n' {
                self.pos += 1;
                self.state = State::NeedHeaders;
                return Ok(self.state);
            }
            return Err(invalid("unexpected bytes after multipart boundary"));
        }
    }

    pub fn next_field(&mut self) -> io::Result<Option<Field<'_, R>>> {
        match self.state {
            State::Done => return Ok(None),
            State::InPartBody => {
                self.drain_body()?;
            }
            State::NeedPreamble => loop {
                let line = match self.read_line()? {
                    Some(l) => l,
                    None => {
                        self.state = State::Done;
                        return Ok(None);
                    }
                };
                if let Some(is_close) = self.line_is_preamble_boundary(&line) {
                    if is_close {
                        self.state = State::Done;
                        return Ok(None);
                    }
                    self.state = State::NeedHeaders;
                    break;
                }
            },
            State::NeedHeaders => {}
        }
        if self.state == State::Done {
            return Ok(None);
        }

        let mut headers = HashMap::new();
        let mut count = 0;
        loop {
            let line = self
                .read_line()?
                .ok_or_else(|| invalid("unexpected EOF in part headers"))?;
            if line.is_empty() {
                break;
            }
            count += 1;
            if count > 64 {
                return Err(invalid("too many part headers"));
            }
            let s = std::str::from_utf8(&line).map_err(|_| invalid("non-UTF8 part header"))?;
            if let Some((k, v)) = s.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }

        let (mut name, mut filename) = (String::new(), None);
        if let Some(cd) = headers.get("content-disposition") {
            let params = parse_disposition_params(cd);
            name = params.get("name").cloned().unwrap_or_default();
            filename = params.get("filename").cloned();
        }
        let content_type = headers.get("content-type").cloned();

        self.compact();
        self.state = State::InPartBody;
        self.current_part_consumed_boundary = false;

        Ok(Some(Field {
            multipart: self,
            name,
            filename,
            content_type,
            headers,
        }))
    }

    fn valid_trailer_after_delim(&self, after_start: usize) -> bool {
        let mut k = after_start;
        while k < self.buf.len() && (self.buf[k] == b' ' || self.buf[k] == b'\t') {
            k += 1;
        }
        if k + 1 >= self.buf.len() {
            if !self.eof {
                return false;
            }
            return self.buf[k] == b'-' && k + 1 < self.buf.len() && self.buf[k + 1] == b'-';
        }
        if self.buf[k] == b'-' {
            return self.buf[k + 1] == b'-';
        }
        if self.buf[k] == b'\r' {
            return self.buf[k + 1] == b'\n';
        }
        false
    }

    fn read_body_chunk(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.state != State::InPartBody || out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.eof && self.pos >= self.buf.len() {
                self.state = State::Done;
                return Ok(0);
            }

            let mut confirmed: Option<usize> = None;
            let mut search = self.pos;
            while let Some(idx) = self.find_subslice(search) {
                let after_start = idx + self.delimiter.len();
                if self.buf.len() - after_start < 4 && !self.eof {
                    // Not enough lookahead yet; don't emit any of this candidate tail.
                    break;
                }
                if self.valid_trailer_after_delim(after_start) {
                    confirmed = Some(idx);
                    break;
                }
                search = idx + 1;
            }

            if let Some(idx) = confirmed {
                if idx == self.pos {
                    self.consume_boundary_trailer()?;
                    self.current_part_consumed_boundary = true;
                    return Ok(0);
                }
                let n = (idx - self.pos).min(out.len());
                out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
                self.pos += n;
                return Ok(n);
            }

            if self.eof {
                if self.pos >= self.buf.len() {
                    self.state = State::Done;
                    return Ok(0);
                }
                let n = (self.buf.len() - self.pos).min(out.len());
                out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
                self.pos += n;
                return Ok(n);
            }

            let keep = self.delimiter.len() + 16;
            let avail = self.buf.len() - self.pos;
            if avail > keep {
                let n = (avail - keep).min(out.len());
                out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
                self.pos += n;
                return Ok(n);
            }

            self.compact();
            self.ensure_available(16 * 1024)?;
        }
    }

    fn drain_body(&mut self) -> io::Result<()> {
        let mut scratch = [0u8; 8192];
        loop {
            let n = self.read_body_chunk(&mut scratch)?;
            if n == 0 {
                return Ok(());
            }
        }
    }
}

impl Multipart<crate::web::Body> {
    pub fn from_request(req: crate::web::Request) -> io::Result<Multipart<crate::web::Body>> {
        let ct = req
            .content_type()
            .ok_or_else(|| invalid("missing content-type header"))?;
        let boundary = boundary_from_content_type(ct)
            .ok_or_else(|| invalid("missing boundary in content-type"))?;
        Multipart::new(req.into_body(), &boundary)
    }
}

fn trim_spaces(mut s: &[u8]) -> &[u8] {
    while s.first() == Some(&b' ') || s.first() == Some(&b'\t') {
        s = &s[1..];
    }
    while s.last() == Some(&b' ') || s.last() == Some(&b'\t') {
        s = &s[s.len() - 1..];
    }
    s
}

pub struct Field<'a, R: Read> {
    multipart: &'a mut Multipart<R>,
    name: String,
    filename: Option<String>,
    content_type: Option<String>,
    headers: HashMap<String, String>,
}

impl<R: Read> Field<'_, R> {
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn filename(&self) -> Option<&str> {
        self.filename.as_deref()
    }
    pub fn content_type(&self) -> Option<&str> {
        self.content_type.as_deref()
    }
    pub fn headers(&self) -> &HashMap<String, String> {
        &self.headers
    }

    pub fn safe_filename(&self) -> Option<io::Result<String>> {
        self.filename.as_deref().map(fs::safe_filename)
    }

    pub fn save_to(
        &mut self,
        dest_guest_path: &str,
        max_bytes: u64,
        overwrite: bool,
    ) -> io::Result<fs::SavedFile> {
        fs::save_stream(self, dest_guest_path, max_bytes, overwrite)
    }

    pub fn bytes_limited(&mut self, max_bytes: u64) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        self.take(max_bytes.saturating_add(1))
            .read_to_end(&mut out)?;
        if out.len() as u64 > max_bytes {
            return Err(invalid(format!("field exceeds {max_bytes} byte limit")));
        }
        Ok(out)
    }
}

impl<R: Read> Read for Field<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.multipart.read_body_chunk(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    struct DripReader<R: Read> {
        inner: R,
        max_chunk: usize,
    }

    impl<R: Read> Read for DripReader<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = buf.len().min(self.max_chunk).max(1);
            self.inner.read(&mut buf[..n])
        }
    }

    fn sample_body() -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(
            b"--XyZ\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello world\r\n",
        );
        b.extend_from_slice(b"--XyZ\r\nContent-Disposition: form-data; name=\"file\"; filename=\"C:\\fakepath\\photo.png\"\r\nContent-Type: image/png\r\n\r\n");
        b.extend_from_slice(&[
            0u8, 1, 2, 13, 10, 45, 45, 88, 121, 90, 10, 10, 255, 13, 10, 13,
        ]);
        b.extend_from_slice(b"\r\n--XyZ\r\nContent-Disposition: form-data; name=\"empty\"; filename=\"\"\r\n\r\n\r\n--XyZ--\r\n");
        b
    }

    #[test]
    fn multipart_handles_boundary_splits_and_skipped_fields() {
        for chunk in [1usize, 2, 3, 7, 16, 65536] {
            let reader = DripReader {
                inner: io::Cursor::new(sample_body()),
                max_chunk: chunk,
            };
            let mut mp = Multipart::new(reader, "XyZ").unwrap();
            let mut f1 = mp.next_field().unwrap().unwrap();
            assert_eq!(f1.name(), "title");
            let t = f1.bytes_limited(1024).unwrap();
            assert_eq!(t, b"hello world");
            drop(f1);

            let mut f2 = mp.next_field().unwrap().unwrap();
            assert_eq!(f2.name(), "file");
            assert_eq!(f2.safe_filename().unwrap().unwrap(), "photo.png");
            let bin = f2.bytes_limited(4096).unwrap();
            assert_eq!(
                bin,
                vec![0u8, 1, 2, 13, 10, 45, 45, 88, 121, 90, 10, 10, 255, 13, 10, 13]
            );
            drop(f2);

            let mut f3 = mp.next_field().unwrap().unwrap();
            assert_eq!(f3.name(), "empty");
            assert_eq!(f3.bytes_limited(10).unwrap(), Vec::<u8>::new());
            drop(f3);
            assert!(mp.next_field().unwrap().is_none());
        }
    }

    #[test]
    fn multipart_skips_unread_previous_field() {
        let reader = DripReader {
            inner: io::Cursor::new(sample_body()),
            max_chunk: 3,
        };
        let mut mp = Multipart::new(reader, "XyZ").unwrap();
        let f1 = mp.next_field().unwrap().unwrap();
        drop(f1); // not read at all
        let f2 = mp.next_field().unwrap().unwrap();
        drop(f2);
        let f3 = mp.next_field().unwrap().unwrap();
        assert_eq!(f3.name(), "empty");
        assert!(mp.next_field().unwrap().is_none());
    }

    #[test]
    fn boundary_param_parsing() {
        assert_eq!(
            boundary_from_content_type("multipart/form-data; boundary=abc123").unwrap(),
            "abc123"
        );
        assert_eq!(
            boundary_from_content_type("Multipart/Form-Data; charset=utf-8; boundary=\"a b=c\"")
                .unwrap(),
            "a b=c"
        );
        assert!(boundary_from_content_type("application/json").is_none());
    }
}
