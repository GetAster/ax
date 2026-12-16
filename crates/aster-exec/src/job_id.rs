//! Shared parsing for job identifiers used in paths and service names.
pub(crate) fn parse(value: &str) -> Result<uuid::Uuid, uuid::Error> {
    uuid::Uuid::parse_str(value)
}
