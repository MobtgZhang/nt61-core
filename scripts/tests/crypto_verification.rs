//! Run the production RSA unit tests independently of kernel test linking.
//! Entropy is supplied by the host only for these disposable test keys.
#![allow(dead_code)]
extern crate alloc;
#[path = "../../crates/crypto/src/crypto/hash.rs"]
pub mod hash;
#[path = "../../crates/crypto/src/crypto/rsa.rs"]
pub mod rsa;
mod crypto {
    pub use crate::hash;
    pub mod csprng {
        pub fn fill(bytes: &mut [u8]) -> bool {
            use std::io::Read;
            std::fs::File::open("/dev/urandom")
                .and_then(|mut file| file.read_exact(bytes))
                .is_ok()
        }
    }
}
