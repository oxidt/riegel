//! JSON fields a newer build wrote that this build does not know. They are
//! kept on read and written back unchanged, so a device that updates later
//! never strips them from the synced vault.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use zeroize::Zeroize;

/// Unknown fields of an object, flattened into it. Strings (keys and
/// values) are wiped on drop; numbers and booleans can't be.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UnknownFields(pub Map<String, Value>);

impl UnknownFields {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Zeroize for UnknownFields {
    fn zeroize(&mut self) {
        wipe_map(&mut self.0);
    }
}

impl Drop for UnknownFields {
    fn drop(&mut self) {
        self.zeroize();
    }
}

fn wipe_map(map: &mut Map<String, Value>) {
    for (mut key, mut value) in std::mem::take(map) {
        key.zeroize();
        wipe(&mut value);
    }
}

pub(crate) fn wipe(value: &mut Value) {
    match value {
        Value::String(s) => s.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(wipe),
        Value::Object(map) => wipe_map(map),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_flattened_and_wipes() {
        #[derive(Serialize, Deserialize)]
        struct Known {
            name: String,
            #[serde(flatten)]
            unknown: UnknownFields,
        }
        let json = r#"{"name":"a","tags":["x",{"k":"v"}],"n":3}"#;
        let mut known: Known = serde_json::from_str(json).unwrap();
        assert_eq!(known.unknown.0.len(), 2);
        let back: Value = serde_json::from_str(&serde_json::to_string(&known).unwrap()).unwrap();
        assert_eq!(back, serde_json::from_str::<Value>(json).unwrap());
        known.unknown.zeroize();
        assert!(known.unknown.is_empty());
    }
}
