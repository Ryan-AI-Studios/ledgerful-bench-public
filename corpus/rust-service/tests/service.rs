#[test] fn service_cross_dependency(){ assert_eq!(fixture_rust::beta::double_next(4),10); }
#[test] fn service_contract(){ assert!(fixture_rust::contracts::contract().contains("CONTRACT_OK")); }
#[test] fn service_template(){ assert!(fixture_rust::contracts::message().contains("WELCOME")); }
