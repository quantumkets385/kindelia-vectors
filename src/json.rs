use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Arr(Vec<Value>),
    Obj(BTreeMap<String, Value>),
}

impl Value {
    pub fn as_obj(&self) -> Result<&BTreeMap<String, Value>, String> {
        match self {
            Value::Obj(m) => Ok(m),
            _ => Err("expected json object".to_string()),
        }
    }

    pub fn as_arr(&self) -> Result<&[Value], String> {
        match self {
            Value::Arr(a) => Ok(a),
            _ => Err("expected json array".to_string()),
        }
    }

    pub fn as_str(&self) -> Result<&str, String> {
        match self {
            Value::Str(s) => Ok(s),
            _ => Err("expected json string".to_string()),
        }
    }

    pub fn as_i64(&self) -> Result<i64, String> {
        match self {
            Value::Int(n) => Ok(*n),
            _ => Err("expected json integer".to_string()),
        }
    }

    pub fn as_u64(&self) -> Result<u64, String> {
        let n = self.as_i64()?;
        u64::try_from(n).map_err(|_| format!("negative u64: {}", n))
    }

    pub fn as_bool(&self) -> Result<bool, String> {
        match self {
            Value::Bool(b) => Ok(*b),
            _ => Err("expected json bool".to_string()),
        }
    }

    pub fn get(&self, key: &str) -> Result<&Value, String> {
        self.as_obj()?
            .get(key)
            .ok_or_else(|| format!("missing key: {}", key))
    }
}

struct Parser<'a> {
    buf: &'a [u8],
    off: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while self.off < self.buf.len() && self.buf[self.off].is_ascii_whitespace() {
            self.off += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.buf.get(self.off).copied()
    }

    fn next(&mut self) -> Result<u8, String> {
        let b = self
            .peek()
            .ok_or_else(|| "unexpected end of json".to_string())?;
        self.off += 1;
        Ok(b)
    }

    fn expect(&mut self, want: u8) -> Result<(), String> {
        let got = self.next()?;
        if got != want {
            return Err(format!(
                "expected '{}' at {}, got '{}'",
                want as char, self.off, got as char
            ));
        }
        Ok(())
    }

    fn parse_val(&mut self) -> Result<Value, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_obj(),
            Some(b'[') => self.parse_arr(),
            Some(b'"') => self.parse_str().map(Value::Str),
            Some(b't') => self.parse_lit(b"true", Value::Bool(true)),
            Some(b'f') => self.parse_lit(b"false", Value::Bool(false)),
            Some(b'n') => self.parse_lit(b"null", Value::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_int(),
            Some(c) => Err(format!("unexpected byte 0x{:02x} at {}", c, self.off)),
            None => Err("unexpected end of json".to_string()),
        }
    }

    fn parse_lit(&mut self, lit: &[u8], val: Value) -> Result<Value, String> {
        if self.buf[self.off..].starts_with(lit) {
            self.off += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid literal at {}", self.off))
        }
    }

    fn parse_str(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let b = self.next()?;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.next()?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        _ => return Err(format!("unsupported escape at {}", self.off)),
                    }
                }
                0x20..=0x7e => out.push(b as char),
                _ => return Err(format!("non-ascii string byte at {}", self.off)),
            }
        }
    }

    fn parse_int(&mut self) -> Result<Value, String> {
        let start = self.off;
        if self.peek() == Some(b'-') {
            self.off += 1;
        }
        while let Some(b'0'..=b'9') = self.peek() {
            self.off += 1;
        }
        let s = std::str::from_utf8(&self.buf[start..self.off])
            .map_err(|_| "invalid utf-8 in integer".to_string())?;
        let n: i64 = s.parse().map_err(|_| format!("invalid integer '{}'", s))?;
        Ok(Value::Int(n))
    }

    fn parse_arr(&mut self) -> Result<Value, String> {
        self.expect(b'[')?;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.off += 1;
            return Ok(Value::Arr(items));
        }
        loop {
            items.push(self.parse_val()?);
            self.skip_ws();
            match self.next()? {
                b',' => continue,
                b']' => return Ok(Value::Arr(items)),
                c => return Err(format!("expected ',' or ']', got 0x{:02x}", c)),
            }
        }
    }

    fn parse_obj(&mut self) -> Result<Value, String> {
        self.expect(b'{')?;
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.off += 1;
            return Ok(Value::Obj(map));
        }
        loop {
            self.skip_ws();
            let k = self.parse_str()?;
            self.skip_ws();
            self.expect(b':')?;
            let v = self.parse_val()?;
            map.insert(k, v);
            self.skip_ws();
            match self.next()? {
                b',' => continue,
                b'}' => return Ok(Value::Obj(map)),
                c => return Err(format!("expected ',' or '}}', got 0x{:02x}", c)),
            }
        }
    }
}

pub fn parse(src: &str) -> Result<Value, String> {
    let mut p = Parser {
        buf: src.as_bytes(),
        off: 0,
    };
    let val = p.parse_val()?;
    p.skip_ws();
    if p.off != p.buf.len() {
        return Err(format!("trailing bytes at {}", p.off));
    }
    Ok(val)
}
