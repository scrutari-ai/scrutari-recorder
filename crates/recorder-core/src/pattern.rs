use regex::{Regex, RegexBuilder};

const COMPILED_PATTERN_SIZE_LIMIT: usize = 1_048_576;

pub(crate) fn is_rule_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

pub(crate) fn compile_pattern(pattern: &str) -> Result<Regex, Box<regex::Error>> {
    RegexBuilder::new(pattern)
        .size_limit(COMPILED_PATTERN_SIZE_LIMIT)
        .build()
        .map_err(Box::new)
}
