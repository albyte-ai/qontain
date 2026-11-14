use super::*;

#[test]
fn slots_are_capped_per_agent_and_freed_on_drop() {
    let in_flight = Arc::new(InFlight::default());
    let a1 = in_flight.acquire("a", 2).unwrap();
    let _a2 = in_flight.acquire("a", 2).unwrap();
    assert!(in_flight.acquire("a", 2).is_none());
    let _b = in_flight.acquire("b", 2).unwrap();
    assert_eq!(in_flight.count("a"), 2);
    drop(a1);
    assert_eq!(in_flight.count("a"), 1);
    assert!(in_flight.acquire("a", 2).is_some());
    assert_eq!(in_flight.count("nobody"), 0);
}
