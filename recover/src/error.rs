use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoverError {
    /// The phrase is not a valid recovery phrase, or the key derivation did not run.
    BadPhrase,
    /// The package file is damaged, or the keys do not open it.
    Package(String),
}

impl fmt::Display for RecoverError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RecoverError::BadPhrase => write!(out, "the recovery phrase is not valid"),
            RecoverError::Package(m) => write!(out, "{m}"),
        }
    }
}

impl std::error::Error for RecoverError {}
