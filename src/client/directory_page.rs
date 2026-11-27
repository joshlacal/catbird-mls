//! Limits for unauthenticated public device and revocation directory reads.
use serde::{
    de::{Error as _, SeqAccess, Visitor},
    Deserialize, Deserializer,
};
use serde_json::{value::RawValue, Value};
use std::fmt;

use crate::MLSError;

// A page may contain 100 records with inline base64 repository proofs (up to 16 KiB each).
pub const MAX_PDS_LIST_PAGE_BYTES: usize = 3 * 1024 * 1024;
const MAX_PDS_DIRECTORY_BYTES: usize = 16 * 1024 * 1024;
const MAX_PDS_RECORD_BYTES: usize = 32 * 1024;
pub fn account_pds_page_bytes(total: &mut usize, page: usize) -> Result<(), MLSError> {
    let next = total.saturating_add(page);
    if page > MAX_PDS_LIST_PAGE_BYTES || next > MAX_PDS_DIRECTORY_BYTES {
        return Err(MLSError::invalid_input("PDS directory exceeds byte limit"));
    }
    *total = next;
    Ok(())
}

fn directory_records<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<Value>, D::Error> {
    struct Records;
    impl<'de> Visitor<'de> for Records {
        type Value = Vec<Value>;
        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a bounded PDS record page")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Self::Value, A::Error> {
            let mut records = Vec::new();
            while let Some(raw) = sequence.next_element::<&RawValue>()? {
                if records.len() >= super::PDS_LIST_RECORDS_PAGE_LIMIT
                    || raw.get().len() > MAX_PDS_RECORD_BYTES
                {
                    return Err(A::Error::custom("PDS directory record limit"));
                }
                records.push(serde_json::from_str(raw.get()).map_err(A::Error::custom)?);
            }
            Ok(records)
        }
    }
    deserializer.deserialize_seq(Records)
}

pub(super) fn parse_directory_page(
    did: &str,
    collection: &str,
    bytes: &[u8],
) -> Result<(Vec<Value>, Option<String>), MLSError> {
    #[derive(Deserialize)]
    struct Page<'a> {
        #[serde(borrow)]
        records: Option<&'a RawValue>,
        cursor: Option<String>,
    }
    if bytes.len() > MAX_PDS_LIST_PAGE_BYTES {
        return Err(MLSError::invalid_input(
            "PDS directory page exceeds byte limit",
        ));
    }
    let invalid_page = |e: serde_json::Error| {
        MLSError::invalid_input(format!(
            "invalid listRecords({collection}) page for {did}: {e}"
        ))
    };
    let page: Page = serde_json::from_slice(bytes).map_err(invalid_page)?;
    let raw = page
        .records
        .map(RawValue::get)
        .filter(|raw| raw.starts_with('['))
        .ok_or_else(|| {
            MLSError::insufficient_permissions(format!(
                "I4: PDS listRecords({did}, {collection}) has no records array"
            ))
        })?;
    let records =
        directory_records(&mut serde_json::Deserializer::from_str(raw)).map_err(invalid_page)?;
    if page.cursor.as_ref().is_some_and(|c| c.len() > 2048) {
        return Err(MLSError::invalid_input(
            "PDS directory cursor exceeds byte limit",
        ));
    }
    let cursor = page
        .cursor
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    Ok((records, cursor))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pages_enforce_record_count_size_and_cumulative_budget() {
        let small = br#"{"records":[{"value":1}],"cursor":" next "}"#;
        let (records, cursor) = parse_directory_page("peer", "device", small).unwrap();
        assert_eq!(records[0]["value"], 1);
        assert_eq!(cursor.as_deref(), Some("next"));
        for missing in [br#"{}"#.as_slice(), br#"{"records":"missing"}"#] {
            let error = parse_directory_page("peer", "device", missing).unwrap_err();
            assert!(error.to_string().contains("no records array"));
        }
        let too_many = serde_json::to_vec(
            &serde_json::json!({"records": vec![0; super::super::PDS_LIST_RECORDS_PAGE_LIMIT + 1]}),
        )
        .unwrap();
        assert!(parse_directory_page("peer", "device", &too_many).is_err());
        let overflow =
            serde_json::to_vec(&serde_json::json!({"records":["x".repeat(MAX_PDS_RECORD_BYTES)]}))
                .unwrap();
        assert!(parse_directory_page("peer", "device", &overflow).is_err());
        let mut total = MAX_PDS_DIRECTORY_BYTES - 1;
        account_pds_page_bytes(&mut total, 1).unwrap();
        assert!(account_pds_page_bytes(&mut total, 1).is_err());
    }
}
