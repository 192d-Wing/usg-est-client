#![no_main]

use libfuzzer_sys::fuzz_target;
use usg_est_client::operations::enroll::{validate_csr, verify_csr_signature};

fuzz_target!(|data: &[u8]| {
    // Fuzz the CSR checks that run before a CSR is sent: the outer validation
    // and the signature check, which parses the key and signature.
    // This should not panic or cause undefined behavior
    let _ = validate_csr(data);
    let _ = verify_csr_signature(data);
});
