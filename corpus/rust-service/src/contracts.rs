pub fn contract()-> &'static str { include_str!("../docs/contract.md") }
pub fn message()-> &'static str { include_str!("../templates/message.txt") }
#[cfg(test)] mod tests { #[test] fn contracts_document(){ assert!(super::contract().contains("CONTRACT_OK")); } #[test] fn contracts_template(){ assert!(super::message().contains("WELCOME")); } #[test] fn contracts_version(){ assert_eq!(env!("CARGO_PKG_VERSION"),"0.1.0"); } }
