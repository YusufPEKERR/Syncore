use thiserror::Error;

#[derive(Debug, Error)]
pub enum RamHardeningError {
    #[error("cannot lock empty secret buffer")]
    EmptyBuffer,

    #[error("OS CSPRNG failure")]
    RngFailed,

    #[error("OS VirtualLock failed (code={0})")]
    VirtualLockFailed(u32),
}
