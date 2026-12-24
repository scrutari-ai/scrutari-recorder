use std::fmt;

use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::ser::{Serialize, SerializeMap, Serializer};
use serde_json::Number;

pub(crate) type Members = Vec<(String, Node)>;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Node {
    Null,
    Bool(bool),
    Number(Number),
    Text(String),
    List(Vec<Node>),
    Object(Members),
}

impl Node {
    pub(crate) fn text(value: &str) -> Self {
        Self::Text(value.to_owned())
    }

    pub(crate) fn object<const N: usize>(members: [(&str, Self); N]) -> Self {
        Self::Object(
            members
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value))
                .collect(),
        )
    }

    pub(crate) fn get(&self, key: &str) -> Option<&Self> {
        let Self::Object(members) = self else {
            return None;
        };
        members
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            _ => None,
        }
    }

    pub(crate) fn as_list(&self) -> Option<&[Self]> {
        match self {
            Self::List(items) => Some(items),
            _ => None,
        }
    }

    pub(crate) const fn as_list_mut(&mut self) -> Option<&mut Vec<Self>> {
        match self {
            Self::List(items) => Some(items),
            _ => None,
        }
    }

    pub(crate) const fn as_object_mut(&mut self) -> Option<&mut Members> {
        match self {
            Self::Object(members) => Some(members),
            _ => None,
        }
    }
}

pub(crate) fn member_mut<'a>(members: &'a mut Members, key: &str) -> Option<&'a mut Node> {
    members
        .iter_mut()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

pub(crate) fn member_or_insert<'a>(
    members: &'a mut Members,
    key: &str,
    default: Node,
) -> Option<&'a mut Node> {
    if !members.iter().any(|(name, _)| name == key) {
        members.push((key.to_owned(), default));
    }
    member_mut(members, key)
}

pub(crate) fn remove_member(members: &mut Members, key: &str) {
    members.retain(|(name, _)| name != key);
}

impl Serialize for Node {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Null => serializer.serialize_unit(),
            Self::Bool(value) => serializer.serialize_bool(*value),
            Self::Number(value) => value.serialize(serializer),
            Self::Text(value) => serializer.serialize_str(value),
            Self::List(items) => serializer.collect_seq(items),
            Self::Object(members) => {
                let mut map = serializer.serialize_map(Some(members.len()))?;
                for (key, value) in members {
                    map.serialize_entry(key, value)?;
                }
                map.end()
            }
        }
    }
}

struct NodeVisitor;

impl<'de> Visitor<'de> for NodeVisitor {
    type Value = Node;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_unit<E>(self) -> Result<Node, E> {
        Ok(Node::Null)
    }

    fn visit_bool<E>(self, value: bool) -> Result<Node, E> {
        Ok(Node::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Node, E> {
        Ok(Node::Number(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Node, E> {
        Ok(Node::Number(value.into()))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Node, E> {
        Ok(Number::from_f64(value).map_or(Node::Null, Node::Number))
    }

    fn visit_str<E>(self, value: &str) -> Result<Node, E> {
        Ok(Node::text(value))
    }

    fn visit_string<E>(self, value: String) -> Result<Node, E> {
        Ok(Node::Text(value))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Node, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = sequence.next_element()? {
            items.push(item);
        }
        Ok(Node::List(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Node, A::Error> {
        let mut members = Members::new();
        while let Some((key, value)) = map.next_entry::<String, Node>()? {
            match member_mut(&mut members, &key) {
                Some(existing) => *existing = value,
                None => members.push((key, value)),
            }
        }
        Ok(Node::Object(members))
    }
}

impl<'de> Deserialize<'de> for Node {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(NodeVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::{Node, member_or_insert, remove_member};

    const DOCUMENT: &str = r#"{"zeta":1,"alpha":{"nested":[true,null,-2,1.5,"text"]},"mid":"x","big":18446744073709551615}"#;

    #[test]
    fn a_document_keeps_its_key_order_and_its_values() {
        let node: Node = serde_json::from_str(DOCUMENT).unwrap();
        assert_eq!(serde_json::to_string(&node).unwrap(), DOCUMENT);
        assert_eq!(node.get("mid").and_then(Node::as_str), Some("x"));
        assert_eq!(
            node.get("alpha")
                .unwrap()
                .get("nested")
                .unwrap()
                .as_list()
                .unwrap()
                .len(),
            5
        );
        assert!(node.get("absent").is_none());
        assert!(Node::Null.get("zeta").is_none());
    }

    #[test]
    fn a_repeated_key_keeps_its_first_place_and_its_last_value() {
        let node: Node = serde_json::from_str(r#"{"a":1,"b":2,"a":3}"#).unwrap();
        assert_eq!(serde_json::to_string(&node).unwrap(), r#"{"a":3,"b":2}"#);
    }

    #[test]
    fn members_are_added_at_the_end_and_removed_in_place() {
        let mut node: Node = serde_json::from_str(r#"{"b":1,"a":2}"#).unwrap();
        let members = node.as_object_mut().unwrap();
        *member_or_insert(members, "c", Node::Null).unwrap() = Node::text("new");
        assert_eq!(
            member_or_insert(members, "b", Node::Null).unwrap(),
            &Node::Number(1.into())
        );
        remove_member(members, "b");
        assert_eq!(
            serde_json::to_string(&node).unwrap(),
            r#"{"a":2,"c":"new"}"#
        );
    }
}
