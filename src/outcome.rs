//! What became of an operation that failed: certainly nothing, or nobody knows.
use opcua::types::StatusCode;
use std::sync::atomic::{AtomicBool, Ordering};

/// What a failed operation left behind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Nothing happened: nothing was sent, or the server turned the request down before acting on it. The same
    /// operation may be sent again.
    NotDone,
    /// The request that changes something left, and no answer says what became of it: silence, a broken connection,
    /// or a status that does not say "not executed". Sending it again may do it twice.
    Unknown,
}

/// Why an operation failed, and what it left behind.
#[derive(Debug, Clone, PartialEq)]
pub struct Error {
    outcome: Outcome,
    message: String,
    status: Option<StatusCode>,
}

impl Error {
    pub(crate) fn new(message: impl Into<String>) -> Error {
        Error { outcome: Outcome::NotDone, message: message.into(), status: None }
    }

    /// An error of the caller's own with [`Outcome::NotDone`]: something it refuses before it asks for the operation.
    pub fn not_done(message: impl Into<String>) -> Error {
        Error::new(message)
    }

    /// `what: why`
    pub(crate) fn failed(what: &str, why: impl std::fmt::Display) -> Error {
        Error::new(format!("{what}: {why}"))
    }

    pub(crate) fn with(mut self, status: StatusCode) -> Error {
        self.status = Some(status);
        self
    }

    pub(crate) fn unknown(mut self) -> Error {
        self.outcome = Outcome::Unknown;
        self
    }

    /// Did nothing happen, or is it unknown? A read or a wait changes nothing: theirs is always [`Outcome::NotDone`].
    pub fn outcome(&self) -> Outcome {
        self.outcome
    }

    /// May the same operation be sent again without the risk of doing it twice?
    pub fn may_retry(&self) -> bool {
        self.outcome == Outcome::NotDone
    }

    /// The status the server answered with, when the failure is one.
    pub fn status(&self) -> Option<StatusCode> {
        self.status
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

/// Does this status of a write or a call say that the server did nothing? Only the codes with which a server turns a
/// request down before acting on it: the node or method is not there, the caller may not, the value or the arguments
/// are not what the node or method takes. Everything else that is not Good leaves the outcome unknown: an Uncertain
/// status, BadTimeout, BadInternalError, BadDeviceFailure, BadCommunicationError, BadUnexpectedError, a vendor's own
/// code.
///
/// A method's own code may answer with one of the argument codes after it acted; the standard reserves them for the
/// check before the call, and a server that follows it is what this list assumes. `BadInvalidArgument` is left out for
/// that reason: method implementations do answer with it after they acted.
pub fn certainly_not_done(status: StatusCode) -> bool {
    [
        StatusCode::BadNodeIdUnknown,
        StatusCode::BadNodeIdInvalid,
        StatusCode::BadAttributeIdInvalid,
        StatusCode::BadNotWritable,
        StatusCode::BadWriteNotSupported,
        StatusCode::BadUserAccessDenied,
        StatusCode::BadTypeMismatch,
        StatusCode::BadOutOfRange,
        StatusCode::BadIndexRangeInvalid,
        StatusCode::BadIndexRangeNoData,
        StatusCode::BadMethodInvalid,
        StatusCode::BadNotExecutable,
        StatusCode::BadArgumentsMissing,
        StatusCode::BadTooManyArguments,
        StatusCode::BadNotSupported,
        StatusCode::BadNotImplemented,
    ]
    .contains(&status)
}

/// What one attempt did on the wire. `sending` right before the request that changes something leaves, `refused` when
/// the server answered that it did not do it. A failure in between leaves the outcome unknown.
#[derive(Default)]
pub(crate) struct Flight(AtomicBool);

impl Flight {
    pub fn sending(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn refused(&self) {
        self.0.store(false, Ordering::SeqCst);
    }

    pub fn unknown(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_refusal_before_acting_says_that_nothing_was_done() {
        for st in [
            StatusCode::BadNodeIdUnknown,
            StatusCode::BadNotWritable,
            StatusCode::BadUserAccessDenied,
            StatusCode::BadTypeMismatch,
            StatusCode::BadOutOfRange,
            StatusCode::BadMethodInvalid,
            StatusCode::BadArgumentsMissing,
            StatusCode::BadTooManyArguments,
        ] {
            assert!(certainly_not_done(st), "{st}");
        }
        assert!(!certainly_not_done(StatusCode::BadInvalidArgument), "a method's own code can answer this after acting");
        for st in [
            StatusCode::Uncertain,
            StatusCode::UncertainLastUsableValue,
            StatusCode::Bad,
            StatusCode::BadTimeout,
            StatusCode::BadInternalError,
            StatusCode::BadDeviceFailure,
            StatusCode::BadCommunicationError,
            StatusCode::BadUnexpectedError,
            StatusCode::BadInvalidState,
            StatusCode::BadResourceUnavailable,
            StatusCode::BadWaitingForResponse,
            StatusCode::BadNoCommunication,
            StatusCode::BadRequestTimeout,
            StatusCode::BadSessionClosed,
            StatusCode::BadConnectionClosed,
            StatusCode::GoodCompletesAsynchronously,
        ] {
            assert!(!certainly_not_done(st), "{st}");
        }
    }

    #[test]
    fn an_attempt_is_unknown_between_sending_and_an_answer() {
        let f = Flight::default();
        assert!(!f.unknown(), "nothing left yet");
        f.sending();
        assert!(f.unknown());
        f.refused();
        assert!(!f.unknown());
    }
}
