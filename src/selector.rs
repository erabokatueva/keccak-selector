//! Signature parsing and selector derivation.

use crate::keccak::{keccak256, to_hex};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    pub name: String,
    pub params: Vec<String>,
}

impl Signature {
    /// Canonical form used for hashing: no whitespace, aliases expanded.
    pub fn canonical(&self) -> String {
        format!("{}({})", self.name, self.params.join(","))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectorError {
    MissingParentheses,
    EmptyName,
    InvalidName(String),
    EmptyParameter,
    UnsupportedType(String),
}

impl std::fmt::Display for SelectorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SelectorError::MissingParentheses => write!(f, "expected name(type,...)"),
            SelectorError::EmptyName => write!(f, "function name is empty"),
            SelectorError::InvalidName(name) => write!(f, "invalid function name: {}", name),
            SelectorError::EmptyParameter => write!(f, "empty parameter in the argument list"),
            SelectorError::UnsupportedType(ty) => write!(f, "unsupported parameter type: {}", ty),
        }
    }
}

impl std::error::Error for SelectorError {}

fn normalize_type(raw: &str) -> Result<String, SelectorError> {
    if raw.is_empty() {
        return Err(SelectorError::EmptyParameter);
    }
    let split = raw.find('[').unwrap_or(raw.len());
    let (base, suffix) = raw.split_at(split);
    if base.is_empty() || !base.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(SelectorError::UnsupportedType(raw.to_string()));
    }
    if !suffix.chars().all(|c| c == '[' || c == ']' || c.is_ascii_digit()) {
        return Err(SelectorError::UnsupportedType(raw.to_string()));
    }
    let expanded = match base {
        "uint" => "uint256",
        "int" => "int256",
        "byte" => "bytes1",
        other => other,
    };
    Ok(format!("{}{}", expanded, suffix))
}

/// Parses a signature such as `transfer(address,uint256)`.
pub fn parse_signature(raw: &str) -> Result<Signature, SelectorError> {
    let trimmed = raw.trim();
    let open = trimmed.find('(').ok_or(SelectorError::MissingParentheses)?;
    if !trimmed.ends_with(')') {
        return Err(SelectorError::MissingParentheses);
    }
    let name = trimmed[..open].trim();
    if name.is_empty() {
        return Err(SelectorError::EmptyName);
    }
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$') {
        return Err(SelectorError::InvalidName(name.to_string()));
    }
    let inner = &trimmed[open + 1..trimmed.len() - 1];
    let mut params = Vec::new();
    if !inner.trim().is_empty() {
        for piece in inner.split(',') {
            params.push(normalize_type(piece.trim())?);
        }
    }
    Ok(Signature { name: name.to_string(), params })
}

/// Returns the first four bytes of the Keccak-256 digest of the canonical form.
pub fn selector_for(signature: &Signature) -> [u8; 4] {
    let digest = keccak256(signature.canonical().as_bytes());
    [digest[0], digest[1], digest[2], digest[3]]
}

/// Renders the selector as lowercase hex.
pub fn selector_hex(signature: &Signature) -> String {
    to_hex(&selector_for(signature))
}

#[cfg(test)]
mod tests {
    use super::{parse_signature, selector_hex, SelectorError};

    #[test]
    fn parses_transfer_signature() {
        let signature = parse_signature("transfer(address,uint256)").expect("valid");
        assert_eq!(signature.params, vec!["address", "uint256"]);
        assert_eq!(signature.canonical(), "transfer(address,uint256)");
    }

    #[test]
    fn expands_aliases_and_drops_spacing() {
        let signature = parse_signature(" approve( address , uint ) ").expect("valid");
        assert_eq!(signature.canonical(), "approve(address,uint256)");
    }

    #[test]
    fn matches_the_known_transfer_selector() {
        let signature = parse_signature("transfer(address,uint256)").expect("valid");
        assert_eq!(selector_hex(&signature), "a9059cbb");
    }

    #[test]
    fn rejects_malformed_signatures() {
        assert_eq!(
            parse_signature("transfer").unwrap_err(),
            SelectorError::MissingParentheses
        );
        assert_eq!(parse_signature("(uint256)").unwrap_err(), SelectorError::EmptyName);
        assert_eq!(parse_signature("f(a,,b)").unwrap_err(), SelectorError::EmptyParameter);
    }
}
