use super::EventKind;
use clap::ValueEnum;

#[test]
fn kind_names_match_the_recorder() {
    for kind in EventKind::value_variants() {
        let name = kind.to_possible_value().unwrap();
        assert_eq!(name.get_name(), kind.as_str());
    }
}

#[test]
fn every_recorded_kind_can_be_filtered() {
    for recorded in qontain::state::events::EventKind::ALL {
        assert!(
            EventKind::value_variants()
                .iter()
                .any(|k| k.as_str() == recorded.as_str()),
            "--kind cannot select {recorded}"
        );
    }
}
