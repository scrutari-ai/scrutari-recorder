//! A name an operator gives: the agent and the server of a proxied session.

pub const MAX_LABEL_BYTES: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Label(String);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LabelError {
    #[error("a name is 1 to 32 characters long")]
    Length,
    #[error("a name holds lower-case letters, digits and hyphens only")]
    Character,
}

impl Label {
    pub fn parse(text: &str) -> Result<Self, LabelError> {
        if text.is_empty() || text.len() > MAX_LABEL_BYTES {
            return Err(LabelError::Length);
        }
        let allowed = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-';
        if !text.bytes().all(allowed) {
            return Err(LabelError::Character);
        }
        Ok(Self(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::{Label, LabelError};

    #[test]
    fn a_name_is_short_and_plain() {
        for name in ["a", "billing-bot", "agent-2", &"x".repeat(32)] {
            assert_eq!(Label::parse(name).unwrap().as_str(), name);
        }
        assert_eq!(Label::parse(""), Err(LabelError::Length));
        assert_eq!(Label::parse(&"x".repeat(33)), Err(LabelError::Length));
        for name in ["Billing", "a b", "a_b", "a__b", "a/b", "é", "a\"b"] {
            assert_eq!(Label::parse(name), Err(LabelError::Character), "{name}");
        }
    }
}
