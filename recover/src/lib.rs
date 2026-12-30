//! The recovery program: opens a recovery package with the recovery phrase and the password and gives back what the vault
//! holds, with no service, no site and no network.
//!
//! - `phrase`: the two halves of the recovery key, made from the recovery phrase (and the password for the second half).
//! - `package`: the package file and the code that puts the three key shares back together.
//! - `archive`: the file of encrypted records that the package opens.
//! - `cli`: the commands of the `recover` program.

pub mod archive;
pub mod cli;
pub mod error;
pub mod package;
pub mod phrase;

pub use error::RecoverError;
