use super::*;

#[tokio::test]
async fn jobs_run_on_one_long_lived_thread() {
    let a = on_spawner(|| std::thread::current().id()).await.unwrap();
    let b = on_spawner(|| std::thread::current().id()).await.unwrap();
    assert_eq!(a, b);
    assert_ne!(a, std::thread::current().id());
}

#[tokio::test]
async fn a_job_that_panics_panics_its_caller_and_the_thread_lives_on() {
    let caller = tokio::spawn(on_spawner(|| panic!("job failed")));
    let panic = caller.await.unwrap_err();
    assert!(panic.is_panic());
    assert_eq!(on_spawner(|| 7).await.unwrap(), 7);
}
