//! The archive of records: the encrypted records of a vault, downloaded from the cabinet and kept apart from the recovery
//! package. It holds no keys: alone it opens nothing, and it can be stored anywhere.
//!
//! ```json
//! {"format": "limvault/records-archive/1", "vault": "<66 hex>",
//!  "records": [{"id": "<32 hex>", "erased": false, "title": "<hex>", "sealed": "<hex>"}]}
//! ```

use crate::error::RecoverError;
use serde::Deserialize;

pub const FORMAT: &str = "limvault/records-archive/1";

#[derive(Deserialize)]
struct Document {
    format: String,
    vault: String,
    records: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    id: String,
    #[serde(default)]
    erased: bool,
    title: String,
    sealed: String,
}

pub struct ArchivedRecord {
    pub id: [u8; 16],
    /// Marked erased in the vault; its content is kept all the same.
    pub erased: bool,
    pub title: Vec<u8>,
    pub sealed: Vec<u8>,
}

pub struct Archive {
    pub vault: [u8; 33],
    pub records: Vec<ArchivedRecord>,
}

impl Archive {
    pub fn from_bytes(bytes: &[u8]) -> Result<Archive, RecoverError> {
        let bad = || RecoverError::Package("the file is not an archive of records".into());
        let doc: Document = serde_json::from_slice(bytes).map_err(|_| bad())?;
        if doc.format != FORMAT {
            return Err(bad());
        }
        let unhex = |s: &str| hex::decode(s).map_err(|_| bad());
        let records = doc
            .records
            .iter()
            .map(|e| {
                Ok(ArchivedRecord {
                    id: unhex(&e.id)?.try_into().map_err(|_| bad())?,
                    erased: e.erased,
                    title: unhex(&e.title)?,
                    sealed: unhex(&e.sealed)?,
                })
            })
            .collect::<Result<_, RecoverError>>()?;
        Ok(Archive { vault: unhex(&doc.vault)?.try_into().map_err(|_| bad())?, records })
    }
}
