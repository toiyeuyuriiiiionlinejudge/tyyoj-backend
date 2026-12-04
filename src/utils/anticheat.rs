//! Tokenized Winnowing plagiarism detector for contest integrity enforcement.

use std::collections::HashSet;
use std::sync::LazyLock;

const KGRAM_SIZE: usize = 5;
const WINNOW_WINDOW: usize = 4;
const MIN_TOKENS_FOR_COMPARISON: usize = 8;

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

static CPP_KEYWORDS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    [
        "if",
        "else",
        "for",
        "while",
        "do",
        "switch",
        "case",
        "default",
        "break",
        "continue",
        "return",
        "goto",
        "sizeof",
        "int",
        "long",
        "short",
        "unsigned",
        "signed",
        "double",
        "float",
        "bool",
        "void",
        "char",
        "string",
        "auto",
        "size_t",
        "int8_t",
        "int16_t",
        "int32_t",
        "int64_t",
        "uint8_t",
        "uint16_t",
        "uint32_t",
        "uint64_t",
        "vector",
        "map",
        "unordered_map",
        "set",
        "unordered_set",
        "pair",
        "tuple",
        "queue",
        "stack",
        "priority_queue",
        "deque",
        "array",
        "struct",
        "class",
        "enum",
        "union",
        "namespace",
        "using",
        "typedef",
        "template",
        "typename",
        "public",
        "private",
        "protected",
        "static",
        "const",
        "constexpr",
        "virtual",
        "override",
        "try",
        "catch",
        "throw",
        "new",
        "delete",
        "true",
        "false",
        "nullptr",
        "null",
        "cin",
        "cout",
        "cerr",
        "endl",
        "printf",
        "scanf",
        "puts",
        "gets",
        "getline",
        "std",
        "define",
    ]
    .into_iter()
    .collect()
});

static PYTHON_KEYWORDS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    [
        "if", "elif", "else", "for", "while", "break", "continue", "return", "yield", "pass",
        "in", "is", "and", "or", "not", "def", "class", "lambda", "with", "as", "from", "import",
        "try", "except", "finally", "raise", "async", "await", "global", "nonlocal", "assert",
        "del", "True", "False", "None", "print", "input", "int", "float", "str", "bool", "list",
        "dict", "set", "tuple", "range",
    ]
    .into_iter()
    .collect()
});

static PASCAL_KEYWORDS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    [
        "program",
        "uses",
        "var",
        "const",
        "type",
        "array",
        "record",
        "procedure",
        "function",
        "begin",
        "end",
        "if",
        "then",
        "else",
        "for",
        "to",
        "downto",
        "do",
        "while",
        "repeat",
        "until",
        "case",
        "of",
        "break",
        "continue",
        "exit",
        "and",
        "or",
        "not",
        "xor",
        "div",
        "mod",
        "integer",
        "longint",
        "int64",
        "real",
        "double",
        "boolean",
        "char",
        "string",
        "true",
        "false",
        "nil",
        "read",
        "readln",
        "write",
        "writeln",
    ]
    .into_iter()
    .collect()
});

static JAVA_KEYWORDS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    [
        "System",
        "out",
        "println",
        "Scanner",
        "public",
        "private",
        "protected",
        "class",
        "interface",
        "extends",
        "implements",
        "static",
        "final",
        "void",
        "int",
        "long",
        "double",
        "float",
        "boolean",
        "char",
        "String",
        "if",
        "else",
        "for",
        "while",
        "do",
        "switch",
        "case",
        "default",
        "break",
        "continue",
        "return",
        "try",
        "catch",
        "finally",
        "throw",
        "throws",
        "new",
        "import",
        "package",
        "true",
        "false",
        "null",
    ]
    .into_iter()
    .collect()
});

static RUST_KEYWORDS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    [
        "fn", "let", "mut", "const", "static", "pub", "mod", "use", "crate", "self", "super",
        "struct", "enum", "trait", "impl", "type", "where", "if", "else", "for", "while", "loop",
        "match", "in", "break", "continue", "return", "as", "async", "await", "true", "false",
        "i8", "i16", "i32", "i64", "u8", "u16", "u32", "u64", "usize", "isize", "f32", "f64",
        "bool", "char", "str", "String", "Vec", "println",
    ]
    .into_iter()
    .collect()
});

static GO_KEYWORDS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    [
        "func",
        "package",
        "import",
        "var",
        "const",
        "type",
        "struct",
        "interface",
        "map",
        "chan",
        "if",
        "else",
        "for",
        "range",
        "switch",
        "case",
        "default",
        "break",
        "continue",
        "return",
        "defer",
        "go",
        "select",
        "fallthrough",
        "int",
        "int64",
        "float64",
        "bool",
        "string",
        "byte",
        "true",
        "false",
        "nil",
        "fmt",
        "Println",
        "Scan",
    ]
    .into_iter()
    .collect()
});

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LangKind {
    Cpp,
    Java,
    Rust,
    Go,
    Python,
    Pascal,
}

fn classify_lang(lang: &str) -> LangKind {
    let lower = lang.trim().to_ascii_lowercase();
    if lower.contains("py") {
        LangKind::Python
    } else if lower.starts_with("pas") || lower.contains("pascal") {
        LangKind::Pascal
    } else if lower.contains("java") {
        LangKind::Java
    } else if lower == "rs" || lower.contains("rust") {
        LangKind::Rust
    } else if lower == "go" || lower.contains("golang") {
        LangKind::Go
    } else {
        LangKind::Cpp
    }
}

fn resolve_keyword(kind: LangKind, raw_ident: &str) -> &'static str {
    match kind {
        LangKind::Cpp => CPP_KEYWORDS.get(raw_ident).copied().unwrap_or("ID"),
        LangKind::Java => JAVA_KEYWORDS.get(raw_ident).copied().unwrap_or("ID"),
        LangKind::Rust => RUST_KEYWORDS.get(raw_ident).copied().unwrap_or("ID"),
        LangKind::Go => GO_KEYWORDS.get(raw_ident).copied().unwrap_or("ID"),
        LangKind::Python => PYTHON_KEYWORDS.get(raw_ident).copied().unwrap_or("ID"),
        LangKind::Pascal => {
            let lower = raw_ident.to_ascii_lowercase();
            PASCAL_KEYWORDS.get(lower.as_str()).copied().unwrap_or("ID")
        }
    }
}

/// Pairwise source similarity score produced by Winnowing fingerprint comparison.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SimilarityResult {
    /// Jaccard similarity across deduplicated Winnowing fingerprints (`0.0..=1.0`).
    pub similarity: f64,
    /// Number of shared Winnowing fingerprints between the two submissions.
    pub matched_fingerprints: usize,
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn skip_c_string(bytes: &[u8], start: usize, quote: u8) -> usize {
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == quote {
            return i + 1;
        }
        if bytes[i] == b'\n' {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

fn is_c_char_literal(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    let limit = (start + 18).min(bytes.len());
    while i < limit {
        if bytes[i] == b'\n' {
            return None;
        }
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'\'' {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

fn skip_python_triple_string(bytes: &[u8], start: usize, quote: u8) -> usize {
    let mut i = start + 3;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if i + 2 < bytes.len()
            && bytes[i] == quote
            && bytes[i + 1] == quote
            && bytes[i + 2] == quote
        {
            return i + 3;
        }
        i += 1;
    }
    bytes.len()
}

fn skip_pascal_string(bytes: &[u8], start: usize) -> usize {
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\'' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                i += 2;
                continue;
            }
            return i + 1;
        }
        if bytes[i] == b'\n' {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

fn is_only_horizontal_ws_before(bytes: &[u8], pos: usize) -> bool {
    let mut j = pos;
    while j > 0 {
        j -= 1;
        if bytes[j] == b'\n' {
            return true;
        }
        if bytes[j] != b' ' && bytes[j] != b'\t' && bytes[j] != b'\r' {
            return false;
        }
    }
    true
}

fn is_only_ws_or_comment_to_eol(bytes: &[u8], pos: usize) -> bool {
    let mut j = pos;
    while j < bytes.len() {
        match bytes[j] {
            b' ' | b'\t' | b'\r' => j += 1,
            b'\n' | b'#' => return true,
            _ => return false,
        }
    }
    true
}

fn skip_line_with_continuations(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            let trimmed_back = if i > 0 && bytes[i - 1] == b'\r' {
                i - 1
            } else {
                i
            };
            if trimmed_back > 0 && bytes[trimmed_back - 1] == b'\\' {
                i += 1;
                continue;
            }
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn match_two_char_op(bytes: &[u8], i: usize) -> Option<&'static str> {
    if i + 1 >= bytes.len() {
        return None;
    }
    match [bytes[i], bytes[i + 1]] {
        [b'=', b'='] => Some("=="),
        [b'!', b'='] => Some("!="),
        [b'<', b'='] => Some("<="),
        [b'>', b'='] => Some(">="),
        [b'&', b'&'] => Some("&&"),
        [b'|', b'|'] => Some("||"),
        [b'<', b'<'] => Some("<<"),
        [b'>', b'>'] => Some(">>"),
        [b'+', b'+'] => Some("++"),
        [b'-', b'-'] => Some("--"),
        [b'+', b'='] => Some("+="),
        [b'-', b'='] => Some("-="),
        [b'*', b'='] => Some("*="),
        [b'/', b'='] => Some("/="),
        [b'%', b'='] => Some("%="),
        [b'-', b'>'] => Some("->"),
        [b':', b':'] => Some("::"),
        [b':', b'='] => Some(":="),
        [b'.', b'.'] => Some(".."),
        [b'=', b'>'] => Some("=>"),
        [b'*', b'*'] => Some("**"),
        [b'/', b'/'] => Some("//"),
        _ => None,
    }
}

fn match_one_char_op(b: u8) -> Option<&'static str> {
    match b {
        b'{' => Some("{"),
        b'}' => Some("}"),
        b'(' => Some("("),
        b')' => Some(")"),
        b'[' => Some("["),
        b']' => Some("]"),
        b';' => Some(";"),
        b',' => Some(","),
        b'.' => Some("."),
        b':' => Some(":"),
        b'?' => Some("?"),
        b'+' => Some("+"),
        b'-' => Some("-"),
        b'*' => Some("*"),
        b'/' => Some("/"),
        b'%' => Some("%"),
        b'=' => Some("="),
        b'<' => Some("<"),
        b'>' => Some(">"),
        b'!' => Some("!"),
        b'&' => Some("&"),
        b'|' => Some("|"),
        b'^' => Some("^"),
        b'~' => Some("~"),
        b'#' => Some("#"),
        b'@' => Some("@"),
        b'\'' => Some("'"),
        _ => None,
    }
}

fn is_python_string_prefix(ident: &str) -> bool {
    matches!(
        ident.to_ascii_lowercase().as_str(),
        "f" | "r" | "b" | "u" | "fr" | "rf" | "br" | "rb"
    )
}

/// Tokenizes source code into a normalized sequence of structural tokens,
/// stripping comments, normalizing string/numeric literals, and mapping
/// non-keyword identifiers to `"ID"`.
fn tokenize(source: &str, lang: &str) -> Vec<&'static str> {
    let kind = classify_lang(lang);
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut tokens = Vec::with_capacity(len / 4);
    let mut i = 0;

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }

        // Language-specific comments and preprocessor normalization
        match kind {
            LangKind::Cpp | LangKind::Java | LangKind::Rust | LangKind::Go => {
                if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
                    i += 2;
                    while i < len && bytes[i] != b'\n' {
                        i += 1;
                    }
                    continue;
                }
                if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    i += 2;
                    while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                        i += 1;
                    }
                    i = (i + 2).min(len);
                    continue;
                }
                if kind == LangKind::Cpp && b == b'#' && is_only_horizontal_ws_before(bytes, i) {
                    let mut j = i + 1;
                    while j < len && (bytes[j] == b' ' || bytes[j] == b'\t') {
                        j += 1;
                    }
                    let d_start = j;
                    while j < len && bytes[j].is_ascii_alphabetic() {
                        j += 1;
                    }
                    let directive = std::str::from_utf8(&bytes[d_start..j]).unwrap_or("");
                    if directive == "include" || directive == "pragma" {
                        i = skip_line_with_continuations(bytes, j);
                        continue;
                    }
                }
            }
            LangKind::Python => {
                if b == b'#' {
                    i += 1;
                    while i < len && bytes[i] != b'\n' {
                        i += 1;
                    }
                    continue;
                }
            }
            LangKind::Pascal => {
                if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
                    i += 2;
                    while i < len && bytes[i] != b'\n' {
                        i += 1;
                    }
                    continue;
                }
                if b == b'{' {
                    i += 1;
                    while i < len && bytes[i] != b'}' {
                        i += 1;
                    }
                    i = (i + 1).min(len);
                    continue;
                }
                if b == b'(' && i + 1 < len && bytes[i + 1] == b'*' {
                    i += 2;
                    while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b')') {
                        i += 1;
                    }
                    i = (i + 2).min(len);
                    continue;
                }
            }
        }

        // String & character literals
        if kind == LangKind::Pascal {
            if b == b'\'' {
                i = skip_pascal_string(bytes, i);
                tokens.push("STR");
                continue;
            }
        } else if kind == LangKind::Python {
            if b == b'"' || b == b'\'' {
                if i + 2 < len && bytes[i + 1] == b && bytes[i + 2] == b {
                    let is_docstring = is_only_horizontal_ws_before(bytes, i);
                    let end = skip_python_triple_string(bytes, i, b);
                    if is_docstring && is_only_ws_or_comment_to_eol(bytes, end) {
                        i = end;
                        continue;
                    }
                    i = end;
                    tokens.push("STR");
                    continue;
                }
                i = skip_c_string(bytes, i, b);
                tokens.push("STR");
                continue;
            }
        } else {
            if b == b'"' {
                i = skip_c_string(bytes, i, b'"');
                tokens.push("STR");
                continue;
            }
            if b == b'\''
                && let Some(end) = is_c_char_literal(bytes, i)
            {
                i = end;
                tokens.push("STR");
                continue;
            }
        }

        // Numeric literals
        if b.is_ascii_digit() {
            i += 1;
            while i < len {
                let c = bytes[i];
                if c.is_ascii_alphanumeric() || c == b'_' {
                    if (c == b'e' || c == b'E')
                        && i + 1 < len
                        && (bytes[i + 1] == b'+' || bytes[i + 1] == b'-')
                    {
                        i += 2;
                        continue;
                    }
                    i += 1;
                } else if c == b'.' && !(i + 1 < len && bytes[i + 1] == b'.') {
                    i += 1;
                } else {
                    break;
                }
            }
            tokens.push("NUM");
            continue;
        }

        // Identifiers & language keywords
        if is_ident_start(b) {
            let start = i;
            i += 1;
            while i < len && is_ident_continue(bytes[i]) {
                i += 1;
            }
            let raw_ident = std::str::from_utf8(&bytes[start..i]).unwrap_or("");
            if kind == LangKind::Python
                && i < len
                && (bytes[i] == b'"' || bytes[i] == b'\'')
                && is_python_string_prefix(raw_ident)
            {
                let q = bytes[i];
                if i + 2 < len && bytes[i + 1] == q && bytes[i + 2] == q {
                    i = skip_python_triple_string(bytes, i, q);
                } else {
                    i = skip_c_string(bytes, i, q);
                }
                tokens.push("STR");
                continue;
            }

            tokens.push(resolve_keyword(kind, raw_ident));
            continue;
        }

        // Operators and punctuation
        if let Some(op2) = match_two_char_op(bytes, i) {
            tokens.push(op2);
            i += 2;
            continue;
        }
        if let Some(op1) = match_one_char_op(b) {
            tokens.push(op1);
            i += 1;
            continue;
        }

        i += 1;
    }

    tokens
}

fn hash_kgram(kgram: &[&str]) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    for token in kgram {
        for &byte in token.as_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

fn extract_winnowed_fingerprints(source: &str, lang: &str) -> HashSet<u64> {
    let tokens = tokenize(source, lang);
    if tokens.len() < MIN_TOKENS_FOR_COMPARISON || tokens.len() < KGRAM_SIZE {
        return HashSet::new();
    }

    let kgram_count = tokens.len() - KGRAM_SIZE + 1;
    let mut hashes = Vec::with_capacity(kgram_count);
    for idx in 0..kgram_count {
        hashes.push(hash_kgram(&tokens[idx..idx + KGRAM_SIZE]));
    }

    if hashes.len() < WINNOW_WINDOW {
        return hashes.into_iter().collect();
    }

    let mut fingerprints = HashSet::with_capacity(hashes.len());
    let window_count = hashes.len() - WINNOW_WINDOW + 1;
    for start in 0..window_count {
        let mut min_hash = hashes[start];
        for offset in 1..WINNOW_WINDOW {
            let candidate = hashes[start + offset];
            if candidate <= min_hash {
                min_hash = candidate;
            }
        }
        fingerprints.insert(min_hash);
    }
    fingerprints
}

/// Computes structural Winnowing similarity (`k = 5`, `w = 4`) between two submissions.
///
/// Submissions shorter than 8 normalized tokens return `0.0` similarity and `0` matched
/// fingerprints to avoid false positives on trivial boilerplate stubs.
pub fn compute_similarity(
    src_a: &str,
    lang_a: &str,
    src_b: &str,
    lang_b: &str,
) -> SimilarityResult {
    let set_a = extract_winnowed_fingerprints(src_a, lang_a);
    let set_b = extract_winnowed_fingerprints(src_b, lang_b);
    if set_a.is_empty() || set_b.is_empty() {
        return SimilarityResult {
            similarity: 0.0,
            matched_fingerprints: 0,
        };
    }

    let matched = set_a.intersection(&set_b).count();
    let union = set_a.len() + set_b.len() - matched;
    let similarity = if union == 0 {
        0.0
    } else {
        matched as f64 / union as f64
    };
    SimilarityResult {
        similarity,
        matched_fingerprints: matched,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_renamed_and_reformatted_cpp_plagiarism() {
        let orig = r#"
        #include <iostream>
        #include <vector>
        using namespace std;

        // Compute longest increasing subsequence in O(N log N)
        int main() {
            int n;
            cin >> n;
            vector<int> a(n), tails;
            for (int i = 0; i < n; i++) {
                cin >> a[i];
            }
            for (int x : a) {
                auto it = lower_bound(tails.begin(), tails.end(), x);
                if (it == tails.end()) {
                    tails.push_back(x);
                } else {
                    *it = x;
                }
            }
            cout << tails.size() << endl;
            return 0;
        }
        "#;

        let copied = r#"
        #include <bits/stdc++.h>
        using namespace std;
        /* Completely renamed identifiers and reformatted braces */
        int main()
        {
            int count_items; cin >> count_items;
            vector<int> nums(count_items), lis_buf;
            for (int idx = 0; idx < count_items; idx++) { cin >> nums[idx]; }
            for (int val : nums)
            {
                auto pos_ptr = lower_bound(lis_buf.begin(), lis_buf.end(), val);
                if (pos_ptr == lis_buf.end()) {
                    lis_buf.push_back(val);
                } else {
                    *pos_ptr = val;
                }
            }
            cout << lis_buf.size() << endl;
            return 0;
        }
        "#;

        let res = compute_similarity(orig, "CPP20", copied, "CPP20");
        assert!(
            res.similarity >= 0.90,
            "expected >= 0.90 similarity for renamed C++ copy, got {}",
            res.similarity
        );
        assert!(res.matched_fingerprints > 0);
    }

    #[test]
    fn detects_renamed_python_plagiarism() {
        let py_a = r#"
        def solve():
            """Read array and output prefix maximums."""
            n = int(input())
            arr = list(map(int, input().split()))
            best = arr[0]
            ans = []
            for x in arr:
                if x > best:
                    best = x
                ans.append(best)
            print(*ans)
        "#;

        let py_b = r#"
        def solve():
            # Same logic with renamed locals and spacing
            size_n = int(input())
            values = list(map(int, input().split()))
            cur_max = values[0]
            out = []
            for item in values:
                if item > cur_max:
                    cur_max = item
                out.append(cur_max)
            print(*out)
        "#;

        let res = compute_similarity(py_a, "PY3", py_b, "PY3");
        assert!(
            res.similarity >= 0.90,
            "expected >= 0.90 similarity for renamed Python copy, got {}",
            res.similarity
        );
    }

    #[test]
    fn detects_renamed_pascal_plagiarism() {
        let pas_a = r#"
        program PrefixSum;
        var
            n, i, ans: longint;
            a: array[1..1000] of longint;
        begin
            readln(n);
            ans := 0;
            for i := 1 to n do
            begin
                read(a[i]);
                ans := ans + a[i];
            end;
            writeln(ans);
        end.
        "#;

        let pas_b = r#"
        PROGRAM TotalArray;
        (* Different case, comments, and renamed identifiers *)
        VAR
            cnt, idx, res: longint;
            arr: array[1..1000] of longint;
        BEGIN
            readln(cnt); { read length }
            res := 0;
            FOR idx := 1 TO cnt DO
            BEGIN
                read(arr[idx]);
                res := res + arr[idx];
            END;
            writeln(res);
        END.
        "#;

        let res = compute_similarity(pas_a, "PAS", pas_b, "PAS");
        assert!(
            res.similarity >= 0.90,
            "expected >= 0.90 similarity for renamed Pascal copy, got {}",
            res.similarity
        );
    }

    #[test]
    fn distinguishes_unrelated_algorithms() {
        let dijkstra = r#"
        #include <bits/stdc++.h>
        using namespace std;
        int main() {
            int n, m;
            cin >> n >> m;
            vector<vector<pair<int,int>>> adj(n + 1);
            for (int i = 0; i < m; i++) {
                int u, v, w;
                cin >> u >> v >> w;
                adj[u].push_back({v, w});
            }
            vector<long long> dist(n + 1, 1e18);
            priority_queue<pair<long long, int>, vector<pair<long long, int>>, greater<>> pq;
            dist[1] = 0;
            pq.push({0, 1});
            while (!pq.empty()) {
                auto [d, u] = pq.top();
                pq.pop();
                if (d != dist[u]) continue;
                for (auto [v, w] : adj[u]) {
                    if (d + w < dist[v]) {
                        dist[v] = d + w;
                        pq.push({dist[v], v});
                    }
                }
            }
            cout << dist[n] << endl;
        }
        "#;

        let knapsack = r#"
        #include <bits/stdc++.h>
        using namespace std;
        int main() {
            int n, cap;
            cin >> n >> cap;
            vector<int> wt(n), val(n);
            for (int i = 0; i < n; i++) cin >> wt[i] >> val[i];
            vector<int> dp(cap + 1, 0);
            for (int i = 0; i < n; i++) {
                for (int w = cap; w >= wt[i]; w--) {
                    dp[w] = max(dp[w], dp[w - wt[i]] + val[i]);
                }
            }
            cout << dp[cap] << endl;
        }
        "#;

        let brute_sum = r#"
        #include <iostream>
        int main() {
            int k, total = 0;
            std::cin >> k;
            while (k--) {
                int x;
                std::cin >> x;
                total += x;
            }
            std::cout << total;
        }
        "#;

        let sim_dk = compute_similarity(dijkstra, "CPP20", knapsack, "CPP20");
        let sim_db = compute_similarity(dijkstra, "CPP20", brute_sum, "CPP20");
        assert!(
            sim_dk.similarity < 0.35,
            "expected Dijkstra vs Knapsack < 0.35, got {}",
            sim_dk.similarity
        );
        assert!(
            sim_db.similarity < 0.35,
            "expected Dijkstra vs BruteSum < 0.35, got {}",
            sim_db.similarity
        );
    }

    #[test]
    fn ignores_short_trivial_stubs() {
        let stub_a = "return 0;";
        let stub_b = "return 0;";
        let res_cpp = compute_similarity(stub_a, "CPP20", stub_b, "CPP20");
        assert_eq!(res_cpp.similarity, 0.0);
        assert_eq!(res_cpp.matched_fingerprints, 0);

        let py_stub = "print(0)";
        let res_py = compute_similarity(py_stub, "PY3", py_stub, "PY3");
        assert_eq!(res_py.similarity, 0.0);
        assert_eq!(res_py.matched_fingerprints, 0);
    }
}
