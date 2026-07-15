use std::{error::Error as StdError, fmt};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid(&'static str),
    CommitAmbiguous(String),
    External(String),
}

impl Error {
    pub fn external(error: impl fmt::Display) -> Self {
        Self::External(error.to_string())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(message) => formatter.write_str(message),
            Self::CommitAmbiguous(message) => formatter.write_str(message),
            Self::External(message) => formatter.write_str(message),
        }
    }
}

impl StdError for Error {}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::External(error.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;
