// HPACK (RFC 7541) + HTTP/2 frame decoding for decrypted TLS/QUIC plaintext.
// Huffman table generated from RFC 7541 Appendix B.

pub static HUFFMAN_CODES: &[(u32, u8)] = &[
    (0x1ff8,13),(0x7fffd8,23),(0xfffffe2,28),(0xfffffe3,28),(0xfffffe4,28),(0xfffffe5,28),(0xfffffe6,28),(0xfffffe7,28),(0xfffffe8,28),(0xffffea,24),(0x3ffffffc,30),(0xfffffe9,28),(0xfffffea,28),(0x3ffffffd,30),(0xfffffeb,28),(0xfffffec,28),(0xfffffed,28),(0xfffffee,28),(0xfffffef,28),(0xffffff0,28),(0xffffff1,28),(0xffffff2,28),(0x3ffffffe,30),(0xffffff3,28),(0xffffff4,28),(0xffffff5,28),(0xffffff6,28),(0xffffff7,28),(0xffffff8,28),(0xffffff9,28),(0xffffffa,28),(0xffffffb,28),(0x14,6),(0x3f8,10),(0x3f9,10),(0xffa,12),(0x1ff9,13),(0x15,6),(0xf8,8),(0x7fa,11),(0x3fa,10),(0x3fb,10),(0xf9,8),(0x7fb,11),(0xfa,8),(0x16,6),(0x17,6),(0x18,6),(0x0,5),(0x1,5),(0x2,5),(0x19,6),(0x1a,6),(0x1b,6),(0x1c,6),(0x1d,6),(0x1e,6),(0x1f,6),(0x5c,7),(0xfb,8),(0x7ffc,15),(0x20,6),(0xffb,12),(0x3fc,10),(0x1ffa,13),(0x21,6),(0x5d,7),(0x5e,7),(0x5f,7),(0x60,7),(0x61,7),(0x62,7),(0x63,7),(0x64,7),(0x65,7),(0x66,7),(0x67,7),(0x68,7),(0x69,7),(0x6a,7),(0x6b,7),(0x6c,7),(0x6d,7),(0x6e,7),(0x6f,7),(0x70,7),(0x71,7),(0x72,7),(0xfc,8),(0x73,7),(0xfd,8),(0x1ffb,13),(0x7fff0,19),(0x1ffc,13),(0x3ffc,14),(0x22,6),(0x7ffd,15),(0x3,5),(0x23,6),(0x4,5),(0x24,6),(0x5,5),(0x25,6),(0x26,6),(0x27,6),(0x6,5),(0x74,7),(0x75,7),(0x28,6),(0x29,6),(0x2a,6),(0x7,5),(0x2b,6),(0x76,7),(0x2c,6),(0x8,5),(0x9,5),(0x2d,6),(0x77,7),(0x78,7),(0x79,7),(0x7a,7),(0x7b,7),(0x7ffe,15),(0x7fc,11),(0x3ffd,14),(0x1ffd,13),(0xffffffc,28),(0xfffe6,20),(0x3fffd2,22),(0xfffe7,20),(0xfffe8,20),(0x3fffd3,22),(0x3fffd4,22),(0x3fffd5,22),(0x7fffd9,23),(0x3fffd6,22),(0x7fffda,23),(0x7fffdb,23),(0x7fffdc,23),(0x7fffdd,23),(0x7fffde,23),(0xffffeb,24),(0x7fffdf,23),(0xffffec,24),(0xffffed,24),(0x3fffd7,22),(0x7fffe0,23),(0xffffee,24),(0x7fffe1,23),(0x7fffe2,23),(0x7fffe3,23),(0x7fffe4,23),(0x1fffdc,21),(0x3fffd8,22),(0x7fffe5,23),(0x3fffd9,22),(0x7fffe6,23),(0x7fffe7,23),(0xffffef,24),(0x3fffda,22),(0x1fffdd,21),(0xfffe9,20),(0x3fffdb,22),(0x3fffdc,22),(0x7fffe8,23),(0x7fffe9,23),(0x1fffde,21),(0x7fffea,23),(0x3fffdd,22),(0x3fffde,22),(0xfffff0,24),(0x1fffdf,21),(0x3fffdf,22),(0x7fffeb,23),(0x7fffec,23),(0x1fffe0,21),(0x1fffe1,21),(0x3fffe0,22),(0x1fffe2,21),(0x7fffed,23),(0x3fffe1,22),(0x7fffee,23),(0x7fffef,23),(0xfffea,20),(0x3fffe2,22),(0x3fffe3,22),(0x3fffe4,22),(0x7ffff0,23),(0x3fffe5,22),(0x3fffe6,22),(0x7ffff1,23),(0x3ffffe0,26),(0x3ffffe1,26),(0xfffeb,20),(0x7fff1,19),(0x3fffe7,22),(0x7ffff2,23),(0x3fffe8,22),(0x1ffffec,25),(0x3ffffe2,26),(0x3ffffe3,26),(0x3ffffe4,26),(0x7ffffde,27),(0x7ffffdf,27),(0x3ffffe5,26),(0xfffff1,24),(0x1ffffed,25),(0x7fff2,19),(0x1fffe3,21),(0x3ffffe6,26),(0x7ffffe0,27),(0x7ffffe1,27),(0x3ffffe7,26),(0x7ffffe2,27),(0xfffff2,24),(0x1fffe4,21),(0x1fffe5,21),(0x3ffffe8,26),(0x3ffffe9,26),(0xffffffd,28),(0x7ffffe3,27),(0x7ffffe4,27),(0x7ffffe5,27),(0xfffec,20),(0xfffff3,24),(0xfffed,20),(0x1fffe6,21),(0x3fffe9,22),(0x1fffe7,21),(0x1fffe8,21),(0x7ffff3,23),(0x3fffea,22),(0x3fffeb,22),(0x1ffffee,25),(0x1ffffef,25),(0xfffff4,24),(0xfffff5,24),(0x3ffffea,26),(0x7ffff4,23),(0x3ffffeb,26),(0x7ffffe6,27),(0x3ffffec,26),(0x3ffffed,26),(0x7ffffe7,27),(0x7ffffe8,27),(0x7ffffe9,27),(0x7ffffea,27),(0x7ffffeb,27),(0xffffffe,28),(0x7ffffec,27),(0x7ffffed,27),(0x7ffffee,27),(0x7ffffef,27),(0x7fffff0,27),(0x3ffffee,26),(0x3fffffff,30)];

pub static STATIC_TABLE: &[(&str, &str)] = &[
    (":authority",""),(":method","GET"),(":method","POST"),(":path","/"),(":path","/index.html"),(":scheme","http"),(":scheme","https"),(":status","200"),(":status","204"),(":status","206"),(":status","304"),(":status","400"),(":status","404"),(":status","500"),("accept-charset",""),("accept-encoding","gzip, deflate"),("accept-language",""),("accept-ranges",""),("accept",""),("access-control-allow-origin",""),("age",""),("allow",""),("authorization",""),("cache-control",""),("content-disposition",""),("content-encoding",""),("content-language",""),("content-length",""),("content-location",""),("content-range",""),("content-type",""),("cookie",""),("date",""),("etag",""),("expect",""),("expires",""),("from",""),("host",""),("if-match",""),("if-modified-since",""),("if-none-match",""),("if-range",""),("if-unmodified-since",""),("last-modified",""),("link",""),("location",""),("max-forwards",""),("proxy-authenticate",""),("proxy-authorization",""),("range",""),("referer",""),("refresh",""),("retry-after",""),("server",""),("set-cookie",""),("strict-transport-security",""),("transfer-encoding",""),("user-agent",""),("vary",""),("via",""),("www-authenticate","")];

use std::collections::BTreeMap;
use std::sync::OnceLock;

// ---------- Huffman decoding (canonical tree built once) ----------

struct HuffNode {
    sym: i32,
    child: [i32; 2],
}

fn huffman_tree() -> &'static Vec<HuffNode> {
    static TREE: OnceLock<Vec<HuffNode>> = OnceLock::new();
    TREE.get_or_init(|| {
        let mut nodes = vec![HuffNode { sym: -1, child: [-1, -1] }];
        for (sym, &(code, bits)) in HUFFMAN_CODES.iter().enumerate() {
            if sym == 256 { break } // EOS is padding-only; never emitted
            let mut cur = 0usize;
            for bitpos in (0..bits).rev() {
                let bit = ((code >> bitpos) & 1) as usize;
                let next = nodes[cur].child[bit];
                let nidx = if next < 0 {
                    nodes.push(HuffNode { sym: -1, child: [-1, -1] });
                    let idx = (nodes.len() - 1) as i32;
                    nodes[cur].child[bit] = idx;
                    idx as usize
                } else {
                    next as usize
                };
                cur = nidx;
            }
            nodes[cur].sym = sym as i32;
        }
        nodes
    })
}

pub fn huffman_decode(data: &[u8]) -> Option<Vec<u8>> {
    let tree = huffman_tree();
    let mut out = Vec::new();
    let mut cur = 0usize;
    let mut pad_bits = 0u32;
    for &byte in data {
        for bitpos in (0..8).rev() {
            let bit = ((byte >> bitpos) & 1) as usize;
            let next = tree[cur].child[bit];
            if next < 0 { return None }
            cur = next as usize;
            pad_bits += 1;
            if tree[cur].sym >= 0 {
                out.push(tree[cur].sym as u8);
                cur = 0;
                pad_bits = 0;
            }
        }
    }
    // trailing partial path must be all-ones padding of at most 7 bits
    if cur != 0 && pad_bits > 7 { return None }
    Some(out)
}

// ---------- HPACK integer / string primitives ----------

fn hpack_int(data: &[u8], pos: &mut usize, prefix: u32) -> Option<u64> {
    let first = *data.get(*pos)? as u64;
    *pos += 1;
    let mask = (1u64 << prefix) - 1;
    let mut val = first & mask;
    if val < mask { return Some(val) }
    let mut shift = 0u32;
    loop {
        let b = *data.get(*pos)? as u64;
        *pos += 1;
        val = val.checked_add((b & 0x7f) << shift)?;
        shift += 7;
        if shift > 56 { return None }
        if b & 0x80 == 0 { break }
    }
    Some(val)
}

fn hpack_string(data: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    let first = *data.get(*pos)?;
    let huff = first & 0x80 != 0;
    let len = hpack_int(data, pos, 7)? as usize;
    let end = pos.checked_add(len)?;
    if end > data.len() { return None }
    let raw = &data[*pos..end];
    *pos = end;
    if huff { huffman_decode(raw) } else { Some(raw.to_vec()) }
}

// ---------- HPACK decoder with dynamic table ----------

pub struct HpackDecoder {
    dyn_table: Vec<(Vec<u8>, Vec<u8>)>, // newest first
    dyn_size: usize,
    dyn_max: usize,
}

impl HpackDecoder {
    pub fn new() -> Self {
        HpackDecoder { dyn_table: Vec::new(), dyn_size: 0, dyn_max: 4096 }
    }

    fn lookup(&self, idx: u64) -> Option<(Vec<u8>, Vec<u8>)> {
        let statics = STATIC_TABLE;
        if idx == 0 { return None }
        if (idx as usize) <= statics.len() {
            let (n, v) = statics[idx as usize - 1];
            return Some((n.as_bytes().to_vec(), v.as_bytes().to_vec()))
        }
        let di = idx as usize - statics.len() - 1;
        self.dyn_table.get(di).cloned()
    }

    fn insert(&mut self, name: Vec<u8>, value: Vec<u8>) {
        let entry_size = name.len() + value.len() + 32;
        if entry_size > self.dyn_max {
            self.dyn_table.clear();
            self.dyn_size = 0;
            return
        }
        while self.dyn_size + entry_size > self.dyn_max {
            if let Some((n, v)) = self.dyn_table.pop() {
                self.dyn_size -= n.len() + v.len() + 32;
            } else { break }
        }
        self.dyn_size += entry_size;
        self.dyn_table.insert(0, (name, value));
    }

    pub fn decode_block(&mut self, block: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < block.len() {
            let b = block[pos];
            if b & 0x80 != 0 {
                // indexed header field
                let Some(idx) = hpack_int(block, &mut pos, 7) else { break };
                if let Some((n, v)) = self.lookup(idx) { out.push((n, v)) }
            } else if b & 0xc0 == 0x40 {
                // literal with incremental indexing
                let Some(idx) = hpack_int(block, &mut pos, 6) else { break };
                let name = if idx == 0 {
                    let Some(n) = hpack_string(block, &mut pos) else { break };
                    n
                } else {
                    match self.lookup(idx) { Some((n, _)) => n, None => break }
                };
                let Some(value) = hpack_string(block, &mut pos) else { break };
                self.insert(name.clone(), value.clone());
                out.push((name, value));
            } else if b & 0xe0 == 0x20 {
                // dynamic table size update
                let Some(sz) = hpack_int(block, &mut pos, 5) else { break };
                self.dyn_max = sz as usize;
                while self.dyn_size > self.dyn_max {
                    if let Some((n, v)) = self.dyn_table.pop() {
                        self.dyn_size -= n.len() + v.len() + 32;
                    } else { break }
                }
            } else {
                // literal without indexing (0000) / never indexed (0001)
                let prefix = if b & 0x10 != 0 { 4 } else { 4 };
                let Some(idx) = hpack_int(block, &mut pos, prefix) else { break };
                let name = if idx == 0 {
                    let Some(n) = hpack_string(block, &mut pos) else { break };
                    n
                } else {
                    match self.lookup(idx) { Some((n, _)) => n, None => break }
                };
                let Some(value) = hpack_string(block, &mut pos) else { break };
                out.push((name, value));
            }
        }
        out
    }
}

// ---------- HTTP/2 frame layer ----------

pub struct H2StreamData {
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    pub data: Vec<u8>,
    pub end_stream: bool,
}

struct FragState {
    stream: u32,
    frag: Vec<u8>,
}

/// Parse one direction's worth of HTTP/2 frames. `skip_preface` strips the
/// client connection preface if present. Returns per-stream headers/data.
pub fn parse_h2_direction(data: &[u8]) -> BTreeMap<u32, H2StreamData> {
    let mut out = BTreeMap::<u32, H2StreamData>::new();
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    let mut pos = if data.starts_with(PREFACE) { PREFACE.len() } else { 0 };
    let mut dec = HpackDecoder::new();
    let mut frag: Option<FragState> = None;
    while pos + 9 <= data.len() {
        let len = ((data[pos] as usize) << 16) | ((data[pos + 1] as usize) << 8) | data[pos + 2] as usize;
        let ftype = data[pos + 3];
        let flags = data[pos + 4];
        let stream = u32::from_be_bytes([data[pos + 5] & 0x7f, data[pos + 6], data[pos + 7], data[pos + 8]]);
        pos += 9;
        if pos + len > data.len() { break }
        let payload = &data[pos..pos + len];
        pos += len;
        match ftype {
            1 => {
                // HEADERS
                let mut p = payload;
                if flags & 0x8 != 0 {
                    // PADDED
                    if p.is_empty() { continue }
                    let padlen = p[0] as usize;
                    if padlen + 1 > p.len() { continue }
                    p = &p[1..p.len() - padlen];
                }
                if flags & 0x20 != 0 {
                    // PRIORITY
                    if p.len() < 5 { continue }
                    p = &p[5..];
                }
                let block = p.to_vec();
                let end_headers = flags & 0x4 != 0;
                if end_headers {
                    let headers = dec.decode_block(&block);
                    let e = out.entry(stream).or_insert(H2StreamData { headers: Vec::new(), data: Vec::new(), end_stream: false });
                    e.headers = headers;
                    if flags & 0x1 != 0 { e.end_stream = true }
                } else {
                    frag = Some(FragState { stream, frag: block });
                }
            }
            9 => {
                // CONTINUATION
                if let Some(mut f) = frag.take() {
                    if f.stream == stream {
                        f.frag.extend_from_slice(payload);
                        if flags & 0x4 != 0 {
                            let headers = dec.decode_block(&f.frag);
                            let e = out.entry(stream).or_insert(H2StreamData { headers: Vec::new(), data: Vec::new(), end_stream: false });
                            e.headers = headers;
                        } else {
                            frag = Some(f);
                        }
                    }
                }
            }
            0 => {
                // DATA
                let mut p = payload;
                if flags & 0x8 != 0 {
                    if p.is_empty() { continue }
                    let padlen = p[0] as usize;
                    if padlen + 1 > p.len() { continue }
                    p = &p[1..p.len() - padlen];
                }
                let e = out.entry(stream).or_insert(H2StreamData { headers: Vec::new(), data: Vec::new(), end_stream: false });
                e.data.extend_from_slice(p);
                if flags & 0x1 != 0 { e.end_stream = true }
            }
            _ => {}
        }
    }
    out
}

/// Heuristic: does this blob look like one direction of an HTTP/2 connection?
pub fn looks_like_h2(data: &[u8]) -> bool {
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    if data.starts_with(PREFACE) { return true }
    if data.len() < 9 { return false }
    let len = ((data[0] as usize) << 16) | ((data[1] as usize) << 8) | data[2] as usize;
    let ftype = data[3];
    // server-first frame is almost always SETTINGS (type 4) with plausible len
    if ftype == 4 && len <= 4096 && len % 6 == 0 && data[5] & 0x80 == 0 && 9 + len <= data.len() { return true }
    // client direction without preface in a truncated capture: SETTINGS too,
    // or HEADERS on stream 1/3/5
    if ftype == 1 && (stream_id_ok(data)) && len <= 16384 && 9 + len <= data.len() { return true }
    false
}

fn stream_id_ok(data: &[u8]) -> bool {
    if data.len() < 9 { return false }
    let stream = u32::from_be_bytes([data[5] & 0x7f, data[6], data[7], data[8]]);
    stream % 2 == 1
}
