//! SecLang parser for the subset CRS uses (`SecRule`, `SecAction`, `SecMarker`,
//! `SecRuleUpdateTargetById`, other directives kept as [`DirectiveKind::Other`]).
//!
//! Lexing follows the Apache configuration rules ModSecurity and Coraza use: a line ending in
//! `\` continues on the next line, a line whose first non-blank character is `#` is a comment
//! (only outside a continuation), arguments are separated by blanks, and a double-quoted
//! argument keeps every byte except that `\"` stands for `"`. Inside the action list, values may
//! be single-quoted with `\'` standing for `'`; commas inside quotes do not split actions.

use std::fmt;

/// A parse error with its location.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError {
    /// Source file name.
    pub file: String,
    /// 1-based line of the directive's first line.
    pub line: usize,
    /// What went wrong.
    pub message: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}: {}", self.file, self.line, self.message)
    }
}

impl std::error::Error for ParseError {}

/// One directive with its location.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Directive {
    /// 1-based line of the directive's first line.
    pub line: usize,
    /// The directive.
    pub kind: DirectiveKind,
}

/// Directive kinds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirectiveKind {
    /// `SecRule VARIABLES OPERATOR [ACTIONS]`.
    Rule(SecRule),
    /// `SecAction ACTIONS`: a rule without variables or operator (it always matches).
    Action(Vec<Action>),
    /// `SecMarker NAME`.
    Marker(String),
    /// `SecRuleUpdateTargetById ID TARGETS`.
    UpdateTarget {
        /// Rule id (or range) as written.
        id: String,
        /// Targets to add or (negated) to exclude.
        targets: Vec<Variable>,
    },
    /// Any other directive, with its raw arguments.
    Other {
        /// Directive name.
        name: String,
        /// Arguments.
        args: Vec<String>,
    },
}

/// A `SecRule`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecRule {
    /// Variables.
    pub variables: Vec<Variable>,
    /// Operator.
    pub operator: OperatorSpec,
    /// Actions.
    pub actions: Vec<Action>,
}

/// A variable of a `SecRule` or `SecRuleUpdateTargetById`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Variable {
    /// `!VAR`: exclusion.
    pub negated: bool,
    /// `&VAR`: count of the collection's members.
    pub count: bool,
    /// Collection or variable name, uppercase (`ARGS`, `REQUEST_HEADERS`, `TX`).
    pub name: String,
    /// Selector after `:`.
    pub selector: Option<Selector>,
}

/// A collection selector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Selector {
    /// `:name` or `:'name'`.
    Name(String),
    /// `:/regex/`.
    Regex(String),
}

impl fmt::Display for Variable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.negated {
            f.write_str("!")?;
        }
        if self.count {
            f.write_str("&")?;
        }
        f.write_str(&self.name)?;
        match &self.selector {
            Some(Selector::Name(n)) => write!(f, ":{n}"),
            Some(Selector::Regex(r)) => write!(f, ":/{r}/"),
            None => Ok(()),
        }
    }
}

/// An operator: `[!]@name argument`, or a bare regex (implicit `@rx`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperatorSpec {
    /// `!@op`.
    pub negated: bool,
    /// Operator name without `@`, as written (`rx`, `pmFromFile`).
    pub name: String,
    /// Argument, trimmed.
    pub argument: String,
}

/// An action: `name` or `name:value`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Action {
    /// Name, lowercase.
    pub name: String,
    /// Value with quotes and `\'` escapes removed.
    pub value: Option<String>,
}

/// Parses one configuration file.
pub fn parse_file(file: &str, text: &str) -> Result<Vec<Directive>, ParseError> {
    let mut out = Vec::new();
    for (line, logical) in logical_lines(text) {
        let err = |message: String| ParseError {
            file: file.to_owned(),
            line,
            message,
        };
        let args = split_args(&logical).map_err(err)?;
        let Some((name, rest)) = args.split_first() else {
            continue;
        };
        let kind = match name.to_ascii_lowercase().as_str() {
            "secrule" => {
                if rest.len() < 2 || rest.len() > 3 {
                    return Err(err(format!(
                        "SecRule needs 2 or 3 arguments, got {}",
                        rest.len()
                    )));
                }
                let variables = parse_variables(&rest[0]).map_err(err)?;
                let operator = parse_operator(&rest[1]);
                let actions = match rest.get(2) {
                    Some(a) => parse_actions(a).map_err(err)?,
                    None => Vec::new(),
                };
                DirectiveKind::Rule(SecRule {
                    variables,
                    operator,
                    actions,
                })
            }
            "secaction" => {
                if rest.len() != 1 {
                    return Err(err("SecAction needs 1 argument".to_owned()));
                }
                DirectiveKind::Action(parse_actions(&rest[0]).map_err(err)?)
            }
            "secmarker" => {
                if rest.len() != 1 {
                    return Err(err("SecMarker needs 1 argument".to_owned()));
                }
                DirectiveKind::Marker(rest[0].clone())
            }
            "secruleupdatetargetbyid" => {
                if rest.len() < 2 {
                    return Err(err("SecRuleUpdateTargetById needs 2 arguments".to_owned()));
                }
                DirectiveKind::UpdateTarget {
                    id: rest[0].clone(),
                    targets: parse_variables(&rest[1]).map_err(err)?,
                }
            }
            _ => DirectiveKind::Other {
                name: name.clone(),
                args: rest.to_vec(),
            },
        };
        out.push(Directive { line, kind });
    }
    Ok(out)
}

/// Joins continuation lines and drops comments and blank lines. Returns (first line, text).
pub fn logical_lines(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut cur: Option<(usize, String)> = None;
    for (i, raw) in text.lines().enumerate() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if cur.is_none() {
            let t = line.trim_start();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
        }
        let (body, cont) = match line.trim_end().strip_suffix('\\') {
            Some(b) => (b, true),
            None => (line, false),
        };
        let entry = cur.get_or_insert_with(|| (i + 1, String::new()));
        entry.1.push_str(body);
        if !cont {
            out.extend(cur.take());
        }
    }
    out.extend(cur.take());
    out
}

/// Splits a logical line into arguments: blank-separated, double quotes group, `\"` inside
/// quotes is `"`, every other byte is kept.
pub fn split_args(line: &str) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut chars = line.chars().peekable();
    loop {
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            chars.next();
        }
        let Some(&c) = chars.peek() else {
            break;
        };
        let mut arg = String::new();
        if c == '"' {
            chars.next();
            let mut closed = false;
            while let Some(c) = chars.next() {
                match c {
                    '\\' if chars.peek() == Some(&'"') => {
                        chars.next();
                        arg.push('"');
                    }
                    '"' => {
                        closed = true;
                        break;
                    }
                    _ => arg.push(c),
                }
            }
            if !closed {
                return Err("unterminated double quote".to_owned());
            }
        } else {
            while let Some(&c) = chars.peek() {
                if c.is_whitespace() {
                    break;
                }
                arg.push(c);
                chars.next();
            }
        }
        args.push(arg);
    }
    Ok(args)
}

/// Parses a `|`-separated variable list. Selectors may be `/regex/` (a `|` inside the slashes
/// does not split) or `'quoted'`.
pub fn parse_variables(s: &str) -> Result<Vec<Variable>, String> {
    let b: Vec<char> = s.trim().chars().collect();
    let mut i = 0;
    let mut out = Vec::new();
    while i < b.len() {
        let mut v = Variable {
            negated: false,
            count: false,
            name: String::new(),
            selector: None,
        };
        loop {
            match b.get(i) {
                Some('!') => v.negated = true,
                Some('&') => v.count = true,
                _ => break,
            }
            i += 1;
        }
        while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == '_') {
            v.name.push(b[i].to_ascii_uppercase());
            i += 1;
        }
        if v.name.is_empty() {
            return Err(format!("bad variable list {s:?}"));
        }
        if b.get(i) == Some(&':') {
            i += 1;
            match b.get(i) {
                Some('/') if v.name != "XML" => {
                    i += 1;
                    let mut re = String::new();
                    let mut closed = false;
                    while i < b.len() {
                        if b[i] == '\\' && i + 1 < b.len() {
                            if b[i + 1] == '/' {
                                re.push('/');
                            } else {
                                re.push('\\');
                                re.push(b[i + 1]);
                            }
                            i += 2;
                            continue;
                        }
                        if b[i] == '/' {
                            closed = true;
                            i += 1;
                            break;
                        }
                        re.push(b[i]);
                        i += 1;
                    }
                    if !closed {
                        return Err(format!("unterminated selector regex in {s:?}"));
                    }
                    v.selector = Some(Selector::Regex(re));
                }
                Some('\'') => {
                    i += 1;
                    let mut name = String::new();
                    let mut closed = false;
                    while i < b.len() {
                        if b[i] == '\\' && b.get(i + 1) == Some(&'\'') {
                            name.push('\'');
                            i += 2;
                            continue;
                        }
                        if b[i] == '\'' {
                            closed = true;
                            i += 1;
                            break;
                        }
                        name.push(b[i]);
                        i += 1;
                    }
                    if !closed {
                        return Err(format!("unterminated quoted selector in {s:?}"));
                    }
                    v.selector = Some(Selector::Name(name));
                }
                _ => {
                    let mut name = String::new();
                    while i < b.len() && b[i] != '|' {
                        name.push(b[i]);
                        i += 1;
                    }
                    let name = name.trim().to_owned();
                    if name.is_empty() {
                        return Err(format!("empty selector in {s:?}"));
                    }
                    v.selector = Some(Selector::Name(name));
                }
            }
        }
        while i < b.len() && b[i].is_whitespace() {
            i += 1;
        }
        match b.get(i) {
            None => {}
            Some('|') => i += 1,
            Some(c) => return Err(format!("unexpected {c:?} in variable list {s:?}")),
        }
        while i < b.len() && b[i].is_whitespace() {
            i += 1;
        }
        out.push(v);
    }
    if out.is_empty() {
        return Err("empty variable list".to_owned());
    }
    Ok(out)
}

/// Parses an operator argument.
pub fn parse_operator(s: &str) -> OperatorSpec {
    let t = s.trim_start();
    let (negated, t) = match t.strip_prefix('!') {
        Some(rest) => (true, rest.trim_start()),
        None => (false, t),
    };
    match t.strip_prefix('@') {
        Some(rest) => {
            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            OperatorSpec {
                negated,
                name: rest[..end].to_owned(),
                argument: rest[end..].trim().to_owned(),
            }
        }
        None => OperatorSpec {
            negated,
            name: "rx".to_owned(),
            argument: t.to_owned(),
        },
    }
}

/// Parses an action list.
pub fn parse_actions(s: &str) -> Result<Vec<Action>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    let mut chars = s.chars().peekable();
    let mut items: Vec<String> = Vec::new();
    while let Some(c) = chars.next() {
        match c {
            '\\' if in_quote && chars.peek() == Some(&'\'') => {
                cur.push('\\');
                cur.push('\'');
                chars.next();
            }
            '\'' => {
                in_quote = !in_quote;
                cur.push(c);
            }
            ',' if !in_quote => items.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    if in_quote {
        return Err("unterminated single quote in actions".to_owned());
    }
    items.push(cur);
    for item in items {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let (name, value) = match item.split_once(':') {
            Some((n, v)) => (n.trim(), Some(unquote(v.trim()))),
            None => (item, None),
        };
        out.push(Action {
            name: name.to_ascii_lowercase(),
            value,
        });
    }
    Ok(out)
}

fn unquote(v: &str) -> String {
    let inner = if v.len() >= 2 && v.starts_with('\'') && v.ends_with('\'') {
        &v[1..v.len() - 1]
    } else {
        v
    };
    inner.replace("\\'", "'")
}

impl SecRule {
    /// Values of every action named `name` (lowercase).
    pub fn action_values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        actions_named(&self.actions, name)
    }

    /// First value of the action `name`.
    pub fn action(&self, name: &str) -> Option<&str> {
        self.actions
            .iter()
            .filter(|a| a.name == name)
            .find_map(|a| a.value.as_deref())
    }

    /// True when the action list contains `name` (with or without a value).
    pub fn has_action(&self, name: &str) -> bool {
        self.actions.iter().any(|a| a.name == name)
    }
}

/// Values of every action named `name` in `actions`.
pub fn actions_named<'a>(
    actions: &'a [Action],
    name: &'a str,
) -> impl Iterator<Item = &'a str> + 'a {
    actions
        .iter()
        .filter(move |a| a.name == name)
        .filter_map(|a| a.value.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn continuation_comments_and_quotes() {
        let text = "# comment\n\nSecRule ARGS|!ARGS:foo \"@rx a\\\"b\" \\\n    \"id:1,\\\n    phase:2,\\\n    msg:'it\\'s, ok',\\\n    t:none,t:lowercase\"\n  # indented comment\nSecMarker \"END-X\"\n";
        let d = parse_file("t.conf", text).unwrap();
        assert_eq!(d.len(), 2);
        assert_eq!(d[0].line, 3);
        let DirectiveKind::Rule(r) = &d[0].kind else {
            panic!()
        };
        assert_eq!(r.variables.len(), 2);
        assert!(r.variables[1].negated);
        assert_eq!(r.variables[1].selector, Some(Selector::Name("foo".into())));
        assert_eq!(r.operator.name, "rx");
        assert_eq!(r.operator.argument, "a\"b");
        assert_eq!(r.action("id"), Some("1"));
        assert_eq!(r.action("msg"), Some("it's, ok"));
        assert_eq!(
            r.action_values("t").collect::<Vec<_>>(),
            vec!["none", "lowercase"]
        );
        assert_eq!(d[1].kind, DirectiveKind::Marker("END-X".into()));
    }

    #[test]
    fn variables_with_regex_selectors_and_counts() {
        let v = parse_variables("REQUEST_COOKIES|!REQUEST_COOKIES:/^(?:a|b)\\/c$/|&TX:x|XML:/*|REQUEST_HEADERS:'User-Agent'").unwrap();
        assert_eq!(v.len(), 5);
        assert_eq!(v[1].selector, Some(Selector::Regex("^(?:a|b)/c$".into())));
        assert!(v[2].count);
        assert_eq!(v[2].name, "TX");
        assert_eq!(v[3].selector, Some(Selector::Name("/*".into())));
        assert_eq!(v[4].selector, Some(Selector::Name("User-Agent".into())));
        assert!(parse_variables("").is_err());
        assert!(parse_variables("ARGS:/x").is_err());
    }

    #[test]
    fn operators() {
        let o = parse_operator("!@within %{tx.allowed}");
        assert!(o.negated);
        assert_eq!(
            (o.name.as_str(), o.argument.as_str()),
            ("within", "%{tx.allowed}")
        );
        let o = parse_operator("^abc$");
        assert_eq!((o.name.as_str(), o.argument.as_str()), ("rx", "^abc$"));
        let o = parse_operator("@detectSQLi");
        assert_eq!((o.name.as_str(), o.argument.as_str()), ("detectSQLi", ""));
    }

    #[test]
    fn unterminated_quotes_fail() {
        assert!(parse_file("t", "SecRule ARGS \"@rx a").is_err());
        assert!(parse_actions("id:1,msg:'x").is_err());
        assert!(parse_file("t", "SecRule ARGS").is_err());
    }
}
