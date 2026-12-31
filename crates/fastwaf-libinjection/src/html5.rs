//! HTML5 tokenizer used by the XSS detector.
//!
//! A port of upstream `src/libinjection_html5.c`. Upstream implements each
//! state as a function and moves between states with direct (tail) calls;
//! here a state function returns `Step::Goto` and [`Html5State::next_token`]
//! loops, so deeply chained transitions (for example `</></></>...`) need no
//! stack. Every transition either consumes input or ends in a token, so
//! tokenizing is linear in the input length.

use core::fmt;

use crate::stop::{Stop, StopFn};

const CHAR_NULL: u8 = 0;
const CHAR_BANG: u8 = b'!';
const CHAR_DOUBLE: u8 = b'"';
const CHAR_PERCENT: u8 = b'%';
const CHAR_SINGLE: u8 = b'\'';
const CHAR_DASH: u8 = b'-';
const CHAR_SLASH: u8 = b'/';
const CHAR_LT: u8 = b'<';
const CHAR_EQUALS: u8 = b'=';
const CHAR_GT: u8 = b'>';
const CHAR_QUESTION: u8 = b'?';
const CHAR_RIGHTB: u8 = b']';
const CHAR_TICK: u8 = b'`';

/// Type of an HTML5 token (upstream `enum html5_type`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Html5TokenType {
    /// Text outside tags (`DATA_TEXT`).
    DataText,
    /// Tag name after `<` (`TAG_NAME_OPEN`).
    TagNameOpen,
    /// The `>` closing a start tag (`TAG_NAME_CLOSE`).
    TagNameClose,
    /// The `/>` closing a self-closing tag (`TAG_NAME_SELFCLOSE`).
    TagNameSelfClose,
    /// Unused by the tokenizer, kept for parity (`TAG_DATA`).
    TagData,
    /// End tag name after `</` (`TAG_CLOSE`).
    TagClose,
    /// Attribute name (`ATTR_NAME`).
    AttrName,
    /// Attribute value (`ATTR_VALUE`).
    AttrValue,
    /// Comment, bogus comment or `<% %>` block (`TAG_COMMENT`).
    TagComment,
    /// `<!DOCTYPE ...>` (`DOCTYPE`).
    Doctype,
}

impl Html5TokenType {
    /// Upstream enumerator name, e.g. `DATA_TEXT` (`h5_type_to_string` in `testdriver.c`).
    pub fn upstream_name(self) -> &'static str {
        match self {
            Html5TokenType::DataText => "DATA_TEXT",
            Html5TokenType::TagNameOpen => "TAG_NAME_OPEN",
            Html5TokenType::TagNameClose => "TAG_NAME_CLOSE",
            Html5TokenType::TagNameSelfClose => "TAG_NAME_SELFCLOSE",
            Html5TokenType::TagData => "TAG_DATA",
            Html5TokenType::TagClose => "TAG_CLOSE",
            Html5TokenType::AttrName => "ATTR_NAME",
            Html5TokenType::AttrValue => "ATTR_VALUE",
            Html5TokenType::TagComment => "TAG_COMMENT",
            Html5TokenType::Doctype => "DOCTYPE",
        }
    }
}

/// Context the input is assumed to start in (upstream `enum html5_flags`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Html5Flags {
    /// Ordinary HTML text (`DATA_STATE`).
    DataState,
    /// Inside an unquoted attribute value (`VALUE_NO_QUOTE`).
    ValueNoQuote,
    /// Inside a `'` quoted attribute value (`VALUE_SINGLE_QUOTE`).
    ValueSingleQuote,
    /// Inside a `"` quoted attribute value (`VALUE_DOUBLE_QUOTE`).
    ValueDoubleQuote,
    /// Inside a `` ` `` quoted attribute value, an IE extension (`VALUE_BACK_QUOTE`).
    ValueBackQuote,
}

/// Invalid tokenizer state (upstream `LIBINJECTION_RESULT_ERROR`).
///
/// Upstream returns it when the cursor is past the end of input; the port
/// keeps the check, but no input is known to reach it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Html5Error;

impl fmt::Display for Html5Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("html5 tokenizer reached an invalid state")
    }
}

impl std::error::Error for Html5Error {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Eof,
    Data,
    TagOpen,
    EndTagOpen,
    TagNameClose,
    TagName,
    BeforeAttributeName,
    AttributeName,
    AfterAttributeName,
    BeforeAttributeValue,
    AttributeValueDoubleQuote,
    AttributeValueSingleQuote,
    AttributeValueBackQuote,
    AttributeValueNoQuote,
    AfterAttributeValueQuoted,
    SelfClosingStartTag,
    BogusComment,
    BogusComment2,
    MarkupDeclarationOpen,
    Comment,
    Cdata,
    Doctype,
}

enum Step {
    Token,
    End,
    Error,
    Goto(State),
}

/// HTML5 tokenizer state (upstream `h5_state_t`).
#[derive(Clone, Debug)]
pub struct Html5State<'a> {
    s: &'a [u8],
    pos: usize,
    is_close: bool,
    state: State,
    token_start: usize,
    token_len: usize,
    token_type: Html5TokenType,
    stop: Stop<'a>,
}

/// `h5_is_white`: `strchr(" \t\n\v\f\r", ch)`, which also matches NUL.
fn h5_is_white(ch: u8) -> bool {
    matches!(ch, 0 | b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

impl<'a> Html5State<'a> {
    /// New tokenizer over `input` starting in context `flags` (`libinjection_h5_init`).
    pub fn new(input: &'a [u8], flags: Html5Flags) -> Html5State<'a> {
        let state = match flags {
            Html5Flags::DataState => State::Data,
            Html5Flags::ValueNoQuote => State::BeforeAttributeName,
            Html5Flags::ValueSingleQuote => State::AttributeValueSingleQuote,
            Html5Flags::ValueDoubleQuote => State::AttributeValueDoubleQuote,
            Html5Flags::ValueBackQuote => State::AttributeValueBackQuote,
        };
        Html5State {
            s: input,
            pos: 0,
            is_close: false,
            state,
            token_start: 0,
            token_len: 0,
            token_type: Html5TokenType::DataText,
            stop: Stop::NEVER,
        }
    }

    /// Asks `stop` during the scan ([`crate::STOP_CHECK_BYTES`]); once it returns true the
    /// input ends there.
    pub(crate) fn with_stop(mut self, stop: StopFn<'a>) -> Html5State<'a> {
        self.stop = Stop::new(stop);
        self
    }

    pub(crate) fn stopped(&self) -> bool {
        self.stop.stopped()
    }

    /// Advances to the next token: `Ok(true)` if one was produced,
    /// `Ok(false)` at end of input (`libinjection_h5_next`).
    pub fn next_token(&mut self) -> Result<bool, Html5Error> {
        let mut state = self.state;
        loop {
            if self.stop.at(self.pos) {
                return Ok(false);
            }
            let step = match state {
                State::Eof => Step::End,
                State::Data => self.state_data(),
                State::TagOpen => self.state_tag_open(),
                State::EndTagOpen => self.state_end_tag_open(),
                State::TagNameClose => self.state_tag_name_close(),
                State::TagName => self.state_tag_name(),
                State::BeforeAttributeName => self.state_before_attribute_name(),
                State::AttributeName => self.state_attribute_name(),
                State::AfterAttributeName => self.state_after_attribute_name(),
                State::BeforeAttributeValue => self.state_before_attribute_value(),
                State::AttributeValueDoubleQuote => self.state_attribute_value_quote(CHAR_DOUBLE),
                State::AttributeValueSingleQuote => self.state_attribute_value_quote(CHAR_SINGLE),
                State::AttributeValueBackQuote => self.state_attribute_value_quote(CHAR_TICK),
                State::AttributeValueNoQuote => self.state_attribute_value_no_quote(),
                State::AfterAttributeValueQuoted => self.state_after_attribute_value_quoted(),
                State::SelfClosingStartTag => self.state_self_closing_start_tag(),
                State::BogusComment => self.state_bogus_comment(),
                State::BogusComment2 => self.state_bogus_comment2(),
                State::MarkupDeclarationOpen => self.state_markup_declaration_open(),
                State::Comment => self.state_comment(),
                State::Cdata => self.state_cdata(),
                State::Doctype => self.state_doctype(),
            };
            match step {
                Step::Token => return Ok(true),
                Step::End => return Ok(false),
                Step::Error => return Err(Html5Error),
                Step::Goto(next) => state = next,
            }
        }
    }

    /// Type of the current token.
    pub fn token_type(&self) -> Html5TokenType {
        self.token_type
    }

    /// Byte offset of the current token in the input.
    pub fn token_start(&self) -> usize {
        self.token_start
    }

    /// Bytes of the current token.
    pub fn token(&self) -> &'a [u8] {
        let end = self.token_start.saturating_add(self.token_len);
        self.s.get(self.token_start..end).unwrap_or(&[])
    }

    fn at(&self, i: usize) -> u8 {
        self.s.get(i).copied().unwrap_or(0)
    }

    fn len(&self) -> usize {
        self.s.len()
    }

    fn emit(&mut self, start: usize, len: usize, kind: Html5TokenType) {
        self.token_start = start;
        self.token_len = len;
        self.token_type = kind;
    }

    fn find(&self, from: usize, c: u8) -> Option<usize> {
        self.s
            .get(from..)?
            .iter()
            .position(|&b| b == c)
            .map(|i| i + from)
    }

    /// `h5_skip_white`: next non-white byte, or `None` at end of input.
    fn skip_white(&mut self) -> Option<u8> {
        while self.pos < self.len() {
            let ch = self.s[self.pos];
            match ch {
                0x00 | 0x20 | 0x09 | 0x0a | 0x0b | 0x0c | 0x0d => self.pos += 1,
                _ => return Some(ch),
            }
        }
        None
    }

    /// `h5_state_data`
    fn state_data(&mut self) -> Step {
        if self.len() < self.pos {
            return Step::Error;
        }
        match self.find(self.pos, CHAR_LT) {
            None => {
                self.emit(self.pos, self.len() - self.pos, Html5TokenType::DataText);
                self.state = State::Eof;
                if self.token_len == 0 {
                    return Step::End;
                }
            }
            Some(idx) => {
                self.emit(self.pos, idx - self.pos, Html5TokenType::DataText);
                self.pos = idx + 1;
                self.state = State::TagOpen;
                if self.token_len == 0 {
                    return Step::Goto(State::TagOpen);
                }
            }
        }
        Step::Token
    }

    /// `h5_state_tag_open`
    fn state_tag_open(&mut self) -> Step {
        if self.pos >= self.len() {
            return Step::End;
        }
        let ch = self.s[self.pos];
        if ch == CHAR_BANG {
            self.pos += 1;
            Step::Goto(State::MarkupDeclarationOpen)
        } else if ch == CHAR_SLASH {
            self.pos += 1;
            self.is_close = true;
            Step::Goto(State::EndTagOpen)
        } else if ch == CHAR_QUESTION {
            self.pos += 1;
            Step::Goto(State::BogusComment)
        } else if ch == CHAR_PERCENT {
            self.pos += 1;
            Step::Goto(State::BogusComment2)
        } else if ch.is_ascii_alphabetic() || ch == CHAR_NULL {
            Step::Goto(State::TagName)
        } else {
            if self.pos == 0 {
                return Step::Goto(State::Data);
            }
            self.emit(self.pos - 1, 1, Html5TokenType::DataText);
            self.state = State::Data;
            Step::Token
        }
    }

    /// `h5_state_end_tag_open`
    fn state_end_tag_open(&mut self) -> Step {
        if self.pos >= self.len() {
            return Step::End;
        }
        let ch = self.s[self.pos];
        if ch == CHAR_GT {
            return Step::Goto(State::Data);
        } else if ch.is_ascii_alphabetic() {
            return Step::Goto(State::TagName);
        }
        self.is_close = false;
        Step::Goto(State::BogusComment)
    }

    /// `h5_state_tag_name_close`
    fn state_tag_name_close(&mut self) -> Step {
        self.is_close = false;
        self.emit(self.pos, 1, Html5TokenType::TagNameClose);
        self.pos += 1;
        self.state = if self.pos < self.len() {
            State::Data
        } else {
            State::Eof
        };
        Step::Token
    }

    /// `h5_state_tag_name`
    fn state_tag_name(&mut self) -> Step {
        let mut pos = self.pos;
        while pos < self.len() {
            let ch = self.s[pos];
            if ch == 0 {
                pos += 1;
            } else if h5_is_white(ch) {
                self.emit(self.pos, pos - self.pos, Html5TokenType::TagNameOpen);
                self.pos = pos + 1;
                self.state = State::BeforeAttributeName;
                return Step::Token;
            } else if ch == CHAR_SLASH {
                self.emit(self.pos, pos - self.pos, Html5TokenType::TagNameOpen);
                self.pos = pos + 1;
                self.state = State::SelfClosingStartTag;
                return Step::Token;
            } else if ch == CHAR_GT {
                if self.is_close {
                    self.emit(self.pos, pos - self.pos, Html5TokenType::TagClose);
                    self.pos = pos + 1;
                    self.is_close = false;
                    self.state = State::Data;
                } else {
                    self.emit(self.pos, pos - self.pos, Html5TokenType::TagNameOpen);
                    self.pos = pos;
                    self.state = State::TagNameClose;
                }
                return Step::Token;
            } else {
                pos += 1;
            }
        }
        self.emit(self.pos, self.len() - self.pos, Html5TokenType::TagNameOpen);
        self.state = State::Eof;
        Step::Token
    }

    /// `h5_state_before_attribute_name`, including its manual tail call into
    /// `h5_state_self_closing_start_tag`.
    fn state_before_attribute_name(&mut self) -> Step {
        loop {
            match self.skip_white() {
                None => return Step::End,
                Some(CHAR_SLASH) => {
                    self.pos += 1;
                    if self.pos < self.len() && self.s[self.pos] != CHAR_GT {
                        continue;
                    }
                    return Step::Goto(State::SelfClosingStartTag);
                }
                Some(CHAR_GT) => {
                    self.state = State::Data;
                    self.emit(self.pos, 1, Html5TokenType::TagNameClose);
                    self.pos += 1;
                    return Step::Token;
                }
                Some(_) => return Step::Goto(State::AttributeName),
            }
        }
    }

    /// `h5_state_attribute_name`
    fn state_attribute_name(&mut self) -> Step {
        let mut pos = self.pos + 1;
        while pos < self.len() {
            let ch = self.s[pos];
            let next = if h5_is_white(ch) {
                Some((State::AfterAttributeName, pos + 1))
            } else if ch == CHAR_SLASH {
                Some((State::SelfClosingStartTag, pos + 1))
            } else if ch == CHAR_EQUALS {
                Some((State::BeforeAttributeValue, pos + 1))
            } else if ch == CHAR_GT {
                Some((State::TagNameClose, pos))
            } else {
                None
            };
            if let Some((state, new_pos)) = next {
                self.emit(self.pos, pos - self.pos, Html5TokenType::AttrName);
                self.state = state;
                self.pos = new_pos;
                return Step::Token;
            }
            pos += 1;
        }
        self.emit(
            self.pos,
            self.len().saturating_sub(self.pos),
            Html5TokenType::AttrName,
        );
        self.state = State::Eof;
        self.pos = self.len();
        Step::Token
    }

    /// `h5_state_after_attribute_name`
    fn state_after_attribute_name(&mut self) -> Step {
        match self.skip_white() {
            None => Step::End,
            Some(CHAR_SLASH) => {
                self.pos += 1;
                Step::Goto(State::SelfClosingStartTag)
            }
            Some(CHAR_EQUALS) => {
                self.pos += 1;
                Step::Goto(State::BeforeAttributeValue)
            }
            Some(CHAR_GT) => Step::Goto(State::TagNameClose),
            Some(_) => Step::Goto(State::AttributeName),
        }
    }

    /// `h5_state_before_attribute_value`
    fn state_before_attribute_value(&mut self) -> Step {
        match self.skip_white() {
            None => {
                self.state = State::Eof;
                Step::End
            }
            Some(CHAR_DOUBLE) => Step::Goto(State::AttributeValueDoubleQuote),
            Some(CHAR_SINGLE) => Step::Goto(State::AttributeValueSingleQuote),
            Some(CHAR_TICK) => Step::Goto(State::AttributeValueBackQuote),
            Some(_) => Step::Goto(State::AttributeValueNoQuote),
        }
    }

    /// `h5_state_attribute_value_quote`
    fn state_attribute_value_quote(&mut self, qchar: u8) -> Step {
        if self.pos > 0 {
            self.pos += 1;
        }
        match self.find(self.pos, qchar) {
            None => {
                self.emit(
                    self.pos,
                    self.len().saturating_sub(self.pos),
                    Html5TokenType::AttrValue,
                );
                self.state = State::Eof;
            }
            Some(idx) => {
                self.emit(self.pos, idx - self.pos, Html5TokenType::AttrValue);
                self.state = State::AfterAttributeValueQuoted;
                self.pos += self.token_len + 1;
            }
        }
        Step::Token
    }

    /// `h5_state_attribute_value_no_quote`
    fn state_attribute_value_no_quote(&mut self) -> Step {
        let mut pos = self.pos;
        while pos < self.len() {
            let ch = self.s[pos];
            if h5_is_white(ch) {
                self.emit(self.pos, pos - self.pos, Html5TokenType::AttrValue);
                self.pos = pos + 1;
                self.state = State::BeforeAttributeName;
                return Step::Token;
            } else if ch == CHAR_GT {
                self.emit(self.pos, pos - self.pos, Html5TokenType::AttrValue);
                self.pos = pos;
                self.state = State::TagNameClose;
                return Step::Token;
            }
            pos += 1;
        }
        self.state = State::Eof;
        self.emit(
            self.pos,
            self.len().saturating_sub(self.pos),
            Html5TokenType::AttrValue,
        );
        Step::Token
    }

    /// `h5_state_after_attribute_value_quoted_state`
    fn state_after_attribute_value_quoted(&mut self) -> Step {
        if self.pos >= self.len() {
            return Step::End;
        }
        let ch = self.s[self.pos];
        if h5_is_white(ch) {
            self.pos += 1;
            Step::Goto(State::BeforeAttributeName)
        } else if ch == CHAR_SLASH {
            self.pos += 1;
            Step::Goto(State::SelfClosingStartTag)
        } else if ch == CHAR_GT {
            self.emit(self.pos, 1, Html5TokenType::TagNameClose);
            self.pos += 1;
            self.state = State::Data;
            Step::Token
        } else {
            Step::Goto(State::BeforeAttributeName)
        }
    }

    /// `h5_state_self_closing_start_tag`
    fn state_self_closing_start_tag(&mut self) -> Step {
        if self.pos >= self.len() {
            return Step::End;
        }
        if self.s[self.pos] == CHAR_GT {
            self.emit(self.pos - 1, 2, Html5TokenType::TagNameSelfClose);
            self.state = State::Data;
            self.pos += 1;
            Step::Token
        } else {
            Step::Goto(State::BeforeAttributeName)
        }
    }

    /// `h5_state_bogus_comment`
    fn state_bogus_comment(&mut self) -> Step {
        match self.find(self.pos, CHAR_GT) {
            None => {
                self.emit(
                    self.pos,
                    self.len().saturating_sub(self.pos),
                    Html5TokenType::TagComment,
                );
                self.pos = self.len();
                self.state = State::Eof;
            }
            Some(idx) => {
                self.emit(self.pos, idx - self.pos, Html5TokenType::TagComment);
                self.pos = idx + 1;
                self.state = State::Data;
            }
        }
        Step::Token
    }

    /// `h5_state_bogus_comment2`: `<% ... %>`.
    fn state_bogus_comment2(&mut self) -> Step {
        let mut pos = self.pos;
        loop {
            match self.find(pos, CHAR_PERCENT) {
                Some(idx) if idx + 1 < self.len() => {
                    if self.s[idx + 1] != CHAR_GT {
                        pos = idx + 1;
                        continue;
                    }
                    self.emit(self.pos, idx - self.pos, Html5TokenType::TagComment);
                    self.pos = idx + 2;
                    self.state = State::Data;
                    return Step::Token;
                }
                _ => {
                    self.emit(
                        self.pos,
                        self.len().saturating_sub(self.pos),
                        Html5TokenType::TagComment,
                    );
                    self.pos = self.len();
                    self.state = State::Eof;
                    return Step::Token;
                }
            }
        }
    }

    /// `h5_state_markup_declaration_open`
    fn state_markup_declaration_open(&mut self) -> Step {
        let rest = self.s.get(self.pos..).unwrap_or(&[]);
        if rest.len() >= 7 && rest[..7].eq_ignore_ascii_case(b"DOCTYPE") {
            Step::Goto(State::Doctype)
        } else if rest.len() >= 7 && &rest[..7] == b"[CDATA[" {
            self.pos += 7;
            Step::Goto(State::Cdata)
        } else if rest.len() >= 2 && rest[0] == b'-' && rest[1] == b'-' {
            self.pos += 2;
            Step::Goto(State::Comment)
        } else {
            Step::Goto(State::BogusComment)
        }
    }

    fn comment_to_eof(&mut self) -> Step {
        self.state = State::Eof;
        self.emit(
            self.pos,
            self.len().saturating_sub(self.pos),
            Html5TokenType::TagComment,
        );
        Step::Token
    }

    /// `h5_state_comment`: ends at EOF, `-->` or `-!>`; NUL bytes after the first dash are skipped.
    fn state_comment(&mut self) -> Step {
        let end = self.len();
        let mut pos = self.pos;
        loop {
            let idx = match self.find(pos, CHAR_DASH) {
                Some(idx) if idx + 3 <= end => idx,
                _ => return self.comment_to_eof(),
            };
            let mut offset = 1;
            while idx + offset < end && self.s[idx + offset] == 0 {
                offset += 1;
            }
            if idx + offset == end {
                return self.comment_to_eof();
            }
            let ch = self.s[idx + offset];
            if ch != CHAR_DASH && ch != CHAR_BANG {
                pos = idx + 1;
                continue;
            }
            offset += 1;
            if idx + offset == end {
                return self.comment_to_eof();
            }
            if self.s[idx + offset] != CHAR_GT {
                pos = idx + 1;
                continue;
            }
            offset += 1;
            self.emit(self.pos, idx - self.pos, Html5TokenType::TagComment);
            self.pos = idx + offset;
            self.state = State::Data;
            return Step::Token;
        }
    }

    /// `h5_state_cdata`
    fn state_cdata(&mut self) -> Step {
        let mut pos = self.pos;
        loop {
            match self.find(pos, CHAR_RIGHTB) {
                Some(idx) if idx + 3 <= self.len() => {
                    if self.at(idx + 1) == CHAR_RIGHTB && self.at(idx + 2) == CHAR_GT {
                        self.state = State::Data;
                        self.emit(self.pos, idx - self.pos, Html5TokenType::DataText);
                        self.pos = idx + 3;
                        return Step::Token;
                    }
                    pos = idx + 1;
                }
                _ => {
                    self.state = State::Eof;
                    self.emit(
                        self.pos,
                        self.len().saturating_sub(self.pos),
                        Html5TokenType::DataText,
                    );
                    return Step::Token;
                }
            }
        }
    }

    /// `h5_state_doctype`
    fn state_doctype(&mut self) -> Step {
        self.token_start = self.pos;
        self.token_type = Html5TokenType::Doctype;
        match self.find(self.pos, CHAR_GT) {
            None => {
                self.state = State::Eof;
                self.token_len = self.len().saturating_sub(self.pos);
            }
            Some(idx) => {
                self.state = State::Data;
                self.token_len = idx - self.pos;
                self.pos = idx + 1;
            }
        }
        Step::Token
    }
}
